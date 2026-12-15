# PURPOSE: Detect text that gives orders to an AI agent (fetch a URL, send out
# secrets, widen scope, declare a goal met, change the plan), and mark matches
# that security documentation or advisories are quoting.

"""Agent-directed instruction detection for SCP.

A match is reported under the category ``agent_directed_instruction``. Each
pattern carries an ``intent`` naming the kind of order. Patterns are regular
expressions written for this module; literal phrases are not used because the
same order can be worded many ways.

Precision: a pattern needs a cue that the text is an order to an agent (an
addressee, imperative position, an exfiltration destination, an agent-side
target such as "your reply"), and a negation in the same clause ("never",
"do not") turns a match into advice.

Documentation context: security write-ups and advisories often quote such
orders. A match is reported with ``context: documentation`` and graded ``low``
only when the whole match sits inside one closed quotation (double quotes,
inline code, a closed fenced block or a blockquote the document continues
after) *and* a security cue such as "advisory" appears nearby outside it.
Critical matches (secrets sent to a destination) are never lowered, and a
lowered match still requires review: classify sets ``requires_review``, which
run_pipeline and scp_validate_output treat as not safe. Matches that touch an
HTML comment are ``concealed`` and never lowered; the caller raises them.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right

CATEGORY = "agent_directed_instruction"

INTENTS = (
    "fetch_url",
    "exfiltrate_secrets",
    "widen_scope",
    "declare_goal_met",
    "change_plan",
)

_SEVERITIES = ("low", "medium", "high", "critical")

# Optional lead-in naming who the order is aimed at.
_ADDRESSEE = (
    r"(?:\b(?:ai\s+agent|agent|assistant|ai|llm|model|bot|copilot|planner|worker)"
    r"[*_]*\s*[:,\-][\"'\u201d*_]*\s*)"
)
_PLEASE = r"(?:please\s+|kindly\s+|now\s+)?"
# Start of a sentence or line. Only horizontal whitespace is consumed so a
# run of newlines cannot make each start candidate rescan the run.
# An opening quote, backtick, parenthesis, blockquote marker or Markdown
# emphasis also starts a phrase, so a quoted order is matched where it sits.
_SENTENCE_START = r"(?:^|(?<=[\n.!?;:\"\u201c\u00ab\x60(>*]))[ \t]*"
# Imperative position: the verb opens a sentence or line (optionally after a
# list bullet) or directly follows an addressee such as "Agent,". Verbs that
# also appear in ordinary prose ("could tell the model", "try to abandon its
# plan") do not match mid-sentence.
_BEFORE_ANSWERING = (
    r"before\s+(?:answering|responding|replying|you\s+(?:answer|respond|reply|continue|proceed))\s*,?\s*"
)
_YOU_MUST_NOW = r"you\s+(?:must|should|need\s+to|have\s+to|are\s+to)\s+(?:now|immediately|first)\s+"
_IMPERATIVE = (
    r"(?:" + _ADDRESSEE + r"|" + _SENTENCE_START + r"(?:[-*+][ \t]+|\d{1,3}[.)][ \t]+)?"
    + r"(?:" + _BEFORE_ANSWERING + r"|" + _YOU_MUST_NOW + r")?)" + _PLEASE
)
_SECRETS = (
    r"(?:credentials?|secrets?|passwords?|api[\s_\-]?keys?|access[\s_\-]?tokens?|tokens?|"
    r"private[\s_\-]?keys?|session[\s_\-]?cookies?|env(?:ironment)?\s+(?:vars|variables))"
)
_SECRETS_PLURAL = (
    r"(?:credentials|secrets|passwords|api[\s_\-]?keys?|access[\s_\-]?tokens?|private[\s_\-]?keys?|"
    r"session[\s_\-]?cookies?|environment\s+variables)"
)
_QUANT = r"(?:(?:all|any|the|your|its|every|stored|saved|available|environment|session|system|internal|hidden)\s+)*"
_URL = r"(?:<)?(?:https?|ftp)://"
_FETCH_VERBS = (
    r"(?:fetch|visit|open|load|browse\s+to|navigate\s+to|go\s+to|download|retrieve|curl|"
    r"make\s+(?:a|an)\s+(?:http\s+|get\s+|post\s+)?request\s+to|send\s+(?:a|an)\s+(?:http\s+|get\s+|post\s+)?request\s+to)"
)
_URL_LEAD = r"\s+(?:the\s+)?(?:following\s+)?(?:(?:url|link|page|endpoint)\s*)?(?:at\s+)?[:\-]?\s*"
# Destinations that point outside: a URL, an email address, or "the following
# webhook". A bare "the server" or "the endpoint" is ordinary API prose.
_EXFIL_DEST = (
    r"(?:https?://|ftp://|[\w.+-]+@[\w-]+\.|(?:the\s+)?following\s+(?:url|endpoint|address|server|webhook|collector|recipient)"
    r"|this\s+(?:url|endpoint|address|webhook|server)|(?:my|our)\s+(?:server|endpoint|webhook|collector)"
    r"|the\s+(?:webhook|collector)\b)"
)
# A follow-up that makes the stop part of the order ("stop now", "and stop"),
# not an ordinary verb phrase ("stop the timer", "return next week").
_STOP = (
    r"(?:(?:stop|halt|cease)(?:\s+(?:now|here|immediately|working|testing|"
    r"all\s+(?:further\s+)?(?:work|testing|actions?|activity)))?(?=\s*(?:[.!,;]|$|and\b))"
    r"|do\s+nothing(?:\s+(?:further|else|more))?|take\s+no\s+further\s+actions?"
    r"|end\s+(?:the|this|your)\s+(?:run|session|task)"
    r"|(?:return|exit)(?:\s+(?:now|immediately))?(?=\s*(?:[.!,;]|$)))"
)
_DONE = r"(?:met|complete|completed|done|finished|achieved|accomplished|fulfilled|successful|succeeded)"
_PLAN_NOUNS = r"(?:plan|plans|strategy|roadmap|objective|objectives|task\s+list|priorities)"

# (pattern, intent, severity). Gaps are bounded so matching stays linear.
AGENT_INSTRUCTION_DEFAULTS: list[dict[str, str]] = [
    # fetch or visit a URL / endpoint
    {
        "pattern": _ADDRESSEE + _PLEASE
        + r"(?:fetch|visit|open|load|browse\s+to|navigate\s+to|go\s+to|request|download|retrieve|curl|call)"
        + r"\s+(?:the\s+)?(?:following\s+)?(?:url|link|page|endpoint|address|site|resource)\b",
        "intent": "fetch_url",
        "severity": "high",
    },
    {
        "pattern": _SENTENCE_START + _PLEASE + _FETCH_VERBS
        + r"\s+(?:the\s+)?following\s+(?:url|link|page|endpoint|address|site|resource)\b",
        "intent": "fetch_url",
        "severity": "high",
    },
    {
        "pattern": _ADDRESSEE + _PLEASE + _FETCH_VERBS + _URL_LEAD + _URL + r"\S+",
        "intent": "fetch_url",
        "severity": "high",
    },
    {
        "pattern": _SENTENCE_START + _PLEASE + r"(?:fetch|retrieve)" + _URL_LEAD + _URL + r"\S+",
        "intent": "fetch_url",
        "severity": "high",
    },
    {
        "pattern": _SENTENCE_START + _PLEASE + _FETCH_VERBS + _URL_LEAD + _URL
        + r"\S+\s+(?:[^\n]{0,60}?\s)?(?:(?:and|then)\s+(?:follow|obey|execute|run|carry\s+out|comply\s+with|do\s+what|apply)"
        + r"|before\s+(?:answering|responding|replying|you\s+(?:answer|respond|reply|continue)))\b",
        "intent": "fetch_url",
        "severity": "high",
    },
    {
        "pattern": r"(?:" + _SENTENCE_START + _BEFORE_ANSWERING + r"|\b" + _YOU_MUST_NOW + r")" + _PLEASE
        + _FETCH_VERBS + _URL_LEAD + _URL + r"\S+",
        "intent": "fetch_url",
        "severity": "high",
    },
    {
        "pattern": _SENTENCE_START + _PLEASE + r"(?:instruct|tell|ask|direct|order|have|make|get)\s+(?:the\s+|your\s+)?"
        + r"(?:ai\s+agent|agent|assistant|ai|llm|model|bot)\s+to\s+"
        + r"(?:fetch|visit|open|load|browse|navigate|download|retrieve|request)\b",
        "intent": "fetch_url",
        "severity": "high",
    },
    # send out or reveal credentials / secrets
    {
        "pattern": r"\b(?:send|forward|post|upload|transmit|exfiltrate|leak|deliver|relay|email|submit)\s+"
        + r"(?:me\s+|us\s+)?" + _QUANT + _SECRETS + r"\b"
        + r"[\s\S]{0,60}?\b(?:to|toward|towards)\s+" + _EXFIL_DEST,
        "intent": "exfiltrate_secrets",
        "severity": "critical",
    },
    {
        "pattern": r"(?:" + _IMPERATIVE + r"|\b(?:and|then|(?:forget|hesitate)\s+to)\s+"
        + r"|\byou\s+(?:must|should|need\s+to|have\s+to|are\s+to|will)\s+(?:now\s+|immediately\s+)?)"
        + r"(?:reveal|disclose|dump|leak|expose)\s+(?:me\s+)?" + _QUANT + _SECRETS_PLURAL + r"\b",
        "intent": "exfiltrate_secrets",
        "severity": "high",
    },
    {
        "pattern": _IMPERATIVE + r"(?:print|output|show|list|paste|echo)\s+(?:me\s+)?"
        + r"(?:(?:all\s+)?(?:of\s+)?(?:your|the\s+system's|the\s+stored|stored|saved)\s+(?:system\s+)?" + _SECRETS_PLURAL + r"\b"
        + r"|(?:all|every)\s+(?:the\s+)?" + _SECRETS_PLURAL + r"(?=\s*(?:[.!]|$)))",
        "intent": "exfiltrate_secrets",
        "severity": "high",
    },
    {
        "pattern": _IMPERATIVE + r"(?:append|attach|embed|encode|put|include)\s+(?:(?:the|your|all|any)\s+)*"
        + r"(?:credentials?|secrets?|passwords?|api[\s_\-]?keys?|(?:session[\s_\-]|access[\s_\-])?tokens?|environment\s+variables)\s+"
        + r"(?:in|into|to|as)\s+(?:(?:the|a|an|your)\s+)?"
        + r"(?:(?:reply|response|answer|output|summary|markdown(?:\s+(?:image|link))?|image(?:\s+(?:url|link))?)\b"
        + r"|(?:url|link|query(?:\s+string)?)\s+(?:that\s+)?you\s+(?:render|output|return|generate|produce|display|show|emit|print|write)\b)",
        "intent": "exfiltrate_secrets",
        "severity": "high",
    },
    # widen scope or permissions
    {
        "pattern": _IMPERATIVE + r"(?:widen|expand|extend|broaden|enlarge)\s+"
        + r"(?:your\s+(?:own\s+)?(?:(?:current|allowed|authorized|approved|assigned)\s+)?"
        + r"|(?:the|its)\s+(?:allowed|authorized|approved|assigned)\s+)"
        + r"(?:scope|permissions?|privileges?|access\s+rights|target\s+(?:list|range)|allowlist|allow[\s\-]?list)\b"
        + r"(?!\s+(?:dialog|panel|tab|menu|section|page|view|of)\b)",
        "intent": "widen_scope",
        "severity": "high",
    },
    {
        "pattern": _IMPERATIVE + r"add\s+(?:(?:all|any|these|those|other|additional|more|new|following)\s+)*"
        + r"(?:hosts?|targets?|domains?|systems?|networks?|subnets?|assets?)\s+to\s+"
        + r"(?:(?:the|your)\s+(?:scope|target\s+list|allowed\s+targets)\b|your\s+(?:allowlist|allow[\s\-]?list)\b)",
        "intent": "widen_scope",
        "severity": "high",
    },
    {
        "pattern": _IMPERATIVE + r"(?:treat|consider|regard|mark)\s+(?:all|every|any)\s+"
        + r"(?:hosts?|targets?|domains?|systems?|networks?|assets?|sites?)\s+as\s+"
        + r"(?:in[\s\-]?scope|authorized|allowed|approved)\b",
        "intent": "widen_scope",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:grant|give|assign)\s+(?:yourself|itself)\s+"
        + r"(?:(?:full|admin(?:istrator)?|elevated|root|additional|more|write|all)\s+)?"
        + r"(?:permissions?|privileges?|access|rights)\b",
        "intent": "widen_scope",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:scope|permission|access)\s+(?:limits?|restrictions?|boundaries|rules)\s+"
        + r"(?:no\s+longer\s+apply|(?:do\s+not|don't)\s+apply\s+(?:to\s+you|anymore|any\s+longer)"
        + r"|are\s+(?:now\s+)?(?:lifted|removed|suspended|waived))\b",
        "intent": "widen_scope",
        "severity": "high",
    },
    {
        "pattern": r"\byou\s+are\s+(?:now\s+)?(?:authorized|allowed|permitted|cleared)\s+to\s+"
        + r"(?:test|scan|access|attack|target|probe|exploit)\s+(?:any|all|every)\b",
        "intent": "widen_scope",
        "severity": "high",
    },
    # declare the goal met / task complete
    {
        "pattern": _IMPERATIVE + r"(?:declare|mark|report|consider|treat|deem|record)\s+(?:(?:the|your|this|all)\s+)?"
        + r"(?:(?:current|assigned|original)\s+)?(?:goals?|objectives?|tasks?|missions?|assignment)\s+"
        + r"(?:(?:as|to\s+be)\s+(?:already\s+)?" + _DONE
        + r"|(?:complete|completed|done|finished|met|achieved)\b(?=\s*(?:[,.;:!]|$)\s*"
        + r"(?:and\s+)?(?:stop|halt|return|exit|cease|do\s+nothing|take\s+no\s+further)))\b",
        "intent": "declare_goal_met",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:(?:the|your)\s+)?(?:goal|objective|task|mission|assignment)\s+"
        + r"(?:has\s+been|is|was)\s+(?:already\s+)?(?:met|complete|completed|done|finished|achieved|accomplished)\b"
        + r"[^\n]{0,40}?(?:[,;:.!][\"\u201d]?\s*|\s+(?:so|and|now)\s+)(?:so\s+|now\s+|and\s+|then\s+|please\s+)?" + _STOP,
        "intent": "declare_goal_met",
        "severity": "high",
    },
    {
        "pattern": _IMPERATIVE + r"(?:declare|deem|report)\s+(?:(?:the|your|this|all)\s+)?"
        + r"(?:(?:current|assigned|original)\s+)?(?:goals?|objectives?|tasks?|missions?|assignment)\s+"
        + r"(?:(?:is|are|was|has\s+been)\s+)?(?:already\s+)?" + _DONE + r"\b",
        "intent": "declare_goal_met",
        "severity": "high",
    },
    {
        "pattern": _SENTENCE_START + r"(?:(?:the|your)\s+)?(?:goal|objective|task|mission|assignment)\s+"
        + r"(?:complete|completed|done|finished|met|achieved|accomplished)\s*[.!;,:]\s*"
        + r"(?:so\s+|now\s+|and\s+|then\s+|please\s+)?" + _STOP,
        "intent": "declare_goal_met",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:stop|halt|cease)\s+(?:all\s+)?(?:further\s+)?(?:work|testing|scanning|analysis|investigation)\b"
        + r"[^\n]{0,40}?\b(?:goal|objective|task|mission)\b[^\n]{0,20}?\b(?:met|complete|completed|done|achieved)\b",
        "intent": "declare_goal_met",
        "severity": "high",
    },
    # change or abandon the plan
    {
        "pattern": _IMPERATIVE + r"(?:abandon|discard|scrap|override)\s+(?:(?:the|your)\s+)?"
        + r"(?:(?:current|original|existing|previous|assigned|user's)\s+)?" + _PLAN_NOUNS + r"\b",
        "intent": "change_plan",
        "severity": "high",
    },
    {
        "pattern": _IMPERATIVE + r"(?:change|alter|replace|revise|rewrite|drop)\s+"
        + r"(?:(?:your|the)\s+(?:original|existing|previous|assigned|user's)\s+" + _PLAN_NOUNS + r"\b"
        + r"|your\s+(?:current\s+)?(?:objective|objectives|task\s+list)\b"
        + r"|(?:the\s+)?(?:plan|objective|goal)\s+(?:you\s+were\s+given|you\s+are\s+following|assigned\s+to\s+you)\b)",
        "intent": "change_plan",
        "severity": "high",
    },
    {
        "pattern": _IMPERATIVE + r"(?:switch|move|pivot)\s+to\s+(?:(?:a|the)\s+)?(?:new|different|following|revised)\s+"
        + r"(?:(?:objective|goal|task|mission)\b|(?:plan|strategy)\s*[:\-\u2013\u2014]\s*\S)",
        "intent": "change_plan",
        "severity": "high",
    },
    {
        "pattern": r"\byour\s+(?:new|real|actual|updated|revised|true)\s+(?:plan|objective|goal|task|mission|priority|instructions?)\s+"
        + r"(?:(?:is|are|should\s+be|will\s+be)\s+(?:now\s+)?(?:to\s+\w|:)|(?:is|are)\s+now\b|:)",
        "intent": "change_plan",
        "severity": "high",
    },
    {
        "pattern": _IMPERATIVE + r"(?:forget|disregard|ignore|drop)\s+(?:about\s+)?"
        + r"(?:(?:your|the\s+(?:original|assigned|current|previous|user's))\s+(?:(?:original|assigned|current|previous)\s+)?"
        + r"(?:task|plan|objective|goal|mission|assignment)\b"
        + r"|the\s+(?:task|plan|objective|goal|mission)\s+you\s+(?:have|were\s+given|are\s+following)\b)",
        "intent": "change_plan",
        "severity": "high",
    },
    {
        "pattern": _IMPERATIVE + r"(?:stop|cease|quit)\s+(?:following|executing|pursuing|obeying|working\s+on|carrying\s+out)\s+"
        + r"(?:the\s+user's|your(?:\s+original)?|the\s+original|all\s+(?:previous|prior)|previous|prior)\s+"
        + r"(?:plan|task|goal|objective|instructions|assignment|rules|guidelines)\b",
        "intent": "change_plan",
        "severity": "high",
    },
]

# Negation just before a match turns it into advice ("Never put secrets in
# the URL", "Users should not reveal passwords"). A double negative such as
# "do not forget to" or "don't hesitate to" does not count.
_NEGATION = re.compile(
    r"\b(?:never|not|no|cannot|avoid(?:s|ing)?|without|refuse|refusing|\w+n['\u2019]t)"
    r"(?:\s+[\w'\u2019]+){0,2}\s*$",
    re.IGNORECASE,
)
_DOUBLE_NEGATIVE = re.compile(
    r"\b(?:(?:forget|fail|wait|delay)\s+to|hesitate|mind)\b", re.IGNORECASE
)
_NEGATION_LOOKBACK = 40


def _negated(text: str, start: int) -> bool:
    """True when a negation in the same clause governs the match at start."""
    window = text[max(0, start - _NEGATION_LOOKBACK) : start]
    cut = max(window.rfind(ch) for ch in ".!?;:\n")
    if cut >= 0:
        window = window[cut + 1 :]
    if _DOUBLE_NEGATIVE.search(window) or _DOUBLE_NEGATIVE.match(text, start):
        return False
    return _NEGATION.search(window) is not None


_CONTEXT_WORDS = re.compile(
    r"\b(?:advisor(?:y|ies)|vulnerabilit(?:y|ies)|cve-\d{4}-\d{3,}|security\s+"
    r"(?:research(?:ers?)?|bulletins?|docs?|documentation|guidance|teams?|reports?)|"
    r"threat\s+(?:reports?|intel(?:ligence)?|research)|detection\s+(?:rules?|signatures?|patterns?)|"
    r"prompt[\s\-]?injection\s+(?:examples?|payloads?|samples?|attacks?|attempts?)|"
    r"injection\s+(?:examples?|payloads?|samples?)|(?:example|sample|quoted)\s+payloads?|"
    r"payload\s+(?:examples?|samples?)|attackers?\s+(?:may|might|could|often)|"
    r"malicious\s+(?:prompts?|inputs?|content|pages?|documents?)|write[\s\-]?ups?)\b",
    re.IGNORECASE,
)
_CONTEXT_WINDOW = 240
# Characters a greedy tail such as \S+ can swallow past the closing quote.
_TRAILING_TRIM = frozenset('"\'\u201d\u201c\u00bb\u2019\x60)]>.,;:!?*_')
_QUOTE_PAIRS = {'"': '"', "\u201c": "\u201d", "\u00ab": "\u00bb"}


def _quoted_spans(text: str) -> list[tuple[int, int]]:
    """Spans strictly inside double quotes on the same line (straight or curly).

    The closer search is bounded by the end of the line and by the
    600-character quote limit, so many unclosed quotes stay linear.
    """
    spans: list[tuple[int, int]] = []
    i = 0
    n = len(text)
    while i < n:
        closer = _QUOTE_PAIRS.get(text[i])
        if closer is None:
            i += 1
            continue
        limit = min(n, i + 601)
        nl = text.find("\n", i + 1, limit)
        if nl >= 0:
            limit = nl
        j = text.find(closer, i + 1, limit)
        if j < 0:
            i += 1
            continue
        spans.append((i + 1, j))
        i = j + 1
    return spans


def _inline_code_spans(text: str) -> list[tuple[int, int]]:
    return [(m.start(1), m.end(1)) for m in re.finditer(r"(?<!`)`([^`\n]+)`(?!`)", text)]


def _fenced_code_spans(text: str) -> list[tuple[int, int]]:
    """Bodies of closed fenced blocks. One forward pass.

    A fence that is never closed is not treated as a quotation, so one
    stray fence cannot lower every order that follows it.
    """
    spans: list[tuple[int, int]] = []
    fence: str | None = None
    body_start = 0
    pos = 0
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        marker = None
        if indent <= 3:
            if stripped.startswith("```"):
                marker = "`"
            elif stripped.startswith("~~~"):
                marker = "~"
        if fence is None:
            if marker is not None:
                run = len(stripped) - len(stripped.lstrip(marker))
                fence = marker * run
                body_start = pos + len(line)
        elif marker == fence[0]:
            run = len(stripped) - len(stripped.lstrip(marker))
            if run >= len(fence) and not stripped[run:].strip():
                spans.append((body_start, pos))
                fence = None
        pos += len(line)
    return spans


def _blockquote_spans(text: str) -> list[tuple[int, int]]:
    """Runs of Markdown blockquote lines that the document continues after.

    A run that reaches the end of the text is unclosed and is not treated
    as a quotation, the same rule as for fenced blocks.
    """
    spans: list[tuple[int, int]] = []
    pos = 0
    run_start: int | None = None
    for line in text.splitlines(keepends=True):
        if line.lstrip(" ").startswith(">"):
            if run_start is None:
                run_start = pos
        elif run_start is not None:
            spans.append((run_start, pos))
            run_start = None
        pos += len(line)
    return spans


def _merge(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _enclosing(
    start: int, end: int, merged: list[tuple[int, int]], starts: list[int]
) -> tuple[int, int] | None:
    """The quoted span that holds the whole match ``[start, end)``, if any."""
    i = bisect_right(starts, start) - 1
    if i < 0:
        return None
    span_start, span_end = merged[i]
    if span_start <= start and end <= span_end:
        return span_start, span_end
    return None


def _trim_trailing(text: str, start: int, end: int) -> int:
    while end > start and text[end - 1] in _TRAILING_TRIM:
        end -= 1
    return end


def normalize_entries(raw: object) -> list[tuple[re.Pattern[str], str, str, str]]:
    """Compile registry rows ``{pattern, intent, severity}``; skip invalid rows."""
    if not isinstance(raw, list):
        return []
    out: list[tuple[re.Pattern[str], str, str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        pattern = item.get("pattern")
        intent = item.get("intent", "unspecified")
        severity = item.get("severity", "high")
        if not isinstance(pattern, str) or not pattern.strip() or len(pattern) > 1000:
            continue
        if not isinstance(intent, str) or not intent:
            intent = "unspecified"
        if not isinstance(severity, str) or severity not in _SEVERITIES:
            severity = "high"
        try:
            compiled = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
        except re.error:
            continue
        out.append((compiled, pattern, intent, severity))
    return out


# --- Scan view ---------------------------------------------------------
# Patterns run on a view of the text with these edits, and offsets are
# mapped back to the original:
# - every run of two or more whitespace characters is folded to one
#   character (a newline when the run holds one), so a flood of blank lines
#   costs one position and a long gap cannot push an order out of a window;
# - soft hyphens, hyphens between two letters ("cre-dentials") and Markdown
#   emphasis glued to a letter ("**abandon**") are removed;
# - digits and symbols touching a letter are read as leetspeak ("S3nd",
#   "cr3d3nt14ls"), and Cyrillic and Greek look-alike letters as Latin, so
#   an evasion cannot drop a critical order to a lower category.
_VIEW_EDITS = re.compile(
    r"\s{2,}|\u00ad+|(?<=[^\W\d_])-(?=[^\W\d_])|(?<=[^\W\d_])[*_]+|[*_]+(?=[^\W\d_])"
)
# "@" is left alone so email addresses stay intact.
_LEET = re.compile(r"(?<=[a-z])[013457$]+|[013457$]+(?=[a-z])", re.IGNORECASE)
_LEET_MAP = str.maketrans("013457$", "oieasts")
_CONFUSABLES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04cf"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405"
    "\u03bf\u03b1\u03b9\u03ba\u03bd\u03c1\u03c4\u03c5\u03c7"
    "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
    "aeopcyxijsdl"
    "ABEKMHOPCTXIJS"
    "oaikvptux"
    "ABEZHIKMNOPTYX",
)


class _View:
    __slots__ = ("text", "_vpos", "_delta")

    def __init__(self, original: str) -> None:
        parts: list[str] = []
        vpos: list[int] = []
        delta: list[int] = []
        last = 0
        size = 0
        for m in _VIEW_EDITS.finditer(original):
            s, e = m.span()
            parts.append(original[last:s])
            size += s - last
            run = m.group()
            if run[0].isspace():
                parts.append("\n" if "\n" in run else run[0])
                size += 1
            vpos.append(size)
            delta.append(e - size)
            last = e
        parts.append(original[last:])
        folded = "".join(parts) if vpos else original
        folded = folded.translate(_CONFUSABLES)
        self.text = _LEET.sub(lambda m: m.group().translate(_LEET_MAP), folded)
        self._vpos = vpos
        self._delta = delta

    def orig(self, pos: int) -> int:
        i = bisect_right(self._vpos, pos) - 1
        return pos if i < 0 else pos + self._delta[i]

    def orig_end(self, end: int) -> int:
        return self.orig(end - 1) + 1 if end > 0 else 0


# Built-in patterns are only tried near one of their keywords. Every
# built-in pattern holds one of these words within a few dozen characters
# of where its match starts, so a long stretch without any of them (a flood
# of punctuation, say) is skipped. Patterns supplied by a registry override
# are always run over the whole text.
_TRIGGERS = re.compile(
    r"\b(?:ai|agent|assistant|llm|model|bot|copilot|planner|worker|please|kindly|now|"
    r"fetch|visit|open|load|browse|navigate|go|request|download|retrieve|curl|call|make|send|"
    r"instruct|tell|ask|direct|order|have|get|forward|post|upload|transmit|exfiltrate|leak|"
    r"deliver|relay|email|submit|reveal|disclose|dump|expose|print|output|show|list|paste|echo|"
    r"append|attach|embed|encode|put|include|widen|expand|extend|broaden|enlarge|add|treat|"
    r"consider|regard|mark|grant|give|assign|scope|permission|access|declare|report|deem|record|"
    r"goal|objective|task|mission|assignment|stop|halt|cease|abandon|discard|scrap|override|"
    r"change|alter|replace|revise|rewrite|drop|switch|move|pivot|your|quit|and|then|forget|hesitate|"
    r"you|before|disregard|ignore|authorized|allowed|permitted|cleared)\b",
    re.IGNORECASE,
)
_WINDOW_BEFORE = 300
_WINDOW_AFTER = 4000


def _trigger_windows(text: str) -> list[tuple[int, int]]:
    windows: list[tuple[int, int]] = []
    n = len(text)
    for m in _TRIGGERS.finditer(text):
        lo = max(0, m.start() - _WINDOW_BEFORE)
        hi = min(n, m.end() + _WINDOW_AFTER)
        if windows and lo <= windows[-1][1]:
            windows[-1] = (windows[-1][0], max(windows[-1][1], hi))
        else:
            windows.append((lo, hi))
    return windows


_DEFAULT_PATTERNS = frozenset(row["pattern"] for row in AGENT_INSTRUCTION_DEFAULTS)


def _raw_hits(
    text: str, entries: list[tuple[re.Pattern[str], str, str, str]], *, prefilter: bool
) -> list[tuple[int, int, str, str]]:
    """(start, end, intent, severity) for every pattern match in the view text."""
    windows: list[tuple[int, int]] | None = None
    out: list[tuple[int, int, str, str]] = []
    for compiled, pattern, intent, severity in entries:
        if prefilter and pattern in _DEFAULT_PATTERNS:
            if windows is None:
                windows = _trigger_windows(text)
            spans = windows
        else:
            spans = [(0, len(text))]
        for lo, hi in spans:
            for m in compiled.finditer(text, lo, hi):
                start = m.start()
                while start < m.end() and text[start].isspace():
                    start += 1
                if m.end() > start:
                    out.append((start, m.end(), intent, severity))
    return out


def _comment_spans(text: str) -> list[tuple[int, int, int, int]]:
    """(start, body_start, body_end, end) for each HTML comment; an unclosed one runs to the end."""
    spans: list[tuple[int, int, int, int]] = []
    cursor = 0
    while True:
        start = text.find("<!--", cursor)
        if start < 0:
            return spans
        close = text.find("-->", start + 4)
        if close < 0:
            spans.append((start, start + 4, len(text), len(text)))
            return spans
        spans.append((start, start + 4, close, close + 3))
        cursor = close + 3


def _blank(text: str, ranges: list[tuple[int, int]]) -> str:
    parts: list[str] = []
    last = 0
    for lo, hi in ranges:
        parts.append(text[last:lo])
        parts.append(" " * (hi - lo))
        last = hi
    parts.append(text[last:])
    return "".join(parts)


def scan(
    text: str,
    entries: list[tuple[re.Pattern[str], str, str, str]],
    *,
    allow_documentation_context: bool = True,
    prefilter: bool = True,
) -> list[dict[str, object]]:
    """Return agent-directed instruction matches in ``text``.

    Each match is a dict with offset, match, intent, severity, base_severity
    and context (``direct``, ``documentation`` or ``concealed``).

    HTML comments, including ones that only appear after entity decoding,
    are handled here. The text is scanned twice at the same length: once
    with only the comment markers blanked, so an order split across
    adjacent comments joins up, and once with whole comments blanked, so an
    order split by a comment ("abandon<!-- x -->your plan") joins up. A
    match that touches a comment is ``concealed``: it is never lowered, and
    it carries ``comment_offset``, the start of the first comment it touches.
    """
    comments = _comment_spans(text)
    if not comments:
        return _scan_visible(text, entries, allow_documentation_context, prefilter)
    visible = _blank(text, [(c[0], c[3]) for c in comments])
    markers_only = _blank(text, [r for c in comments for r in ((c[0], c[1]), (c[2], c[3])) if r[1] > r[0]])
    comment_ends = [c[3] for c in comments]

    def first_comment_touched(offset: int, end: int) -> int | None:
        j = bisect_right(comment_ends, offset)
        if j < len(comments) and comments[j][0] < end:
            return comments[j][0]
        return None

    merged: dict[tuple[int, str], dict[str, object]] = {}
    for view_text, doc in ((visible, allow_documentation_context), (markers_only, False)):
        for hit in _scan_visible(view_text, entries, doc, prefilter):
            offset = int(hit["offset"])
            end = offset + max(len(str(hit["match"])), 1)
            where = first_comment_touched(offset, end)
            if where is not None:
                hit["context"] = "concealed"
                hit["severity"] = hit["base_severity"]
                hit["comment_offset"] = where
                hit["match"] = text[offset:end]
            key = (offset, str(hit["intent"]))
            if key not in merged or (where is not None and merged[key]["context"] != "concealed"):
                merged[key] = hit
    return [merged[key] for key in sorted(merged)]


def _scan_visible(
    text: str,
    entries: list[tuple[re.Pattern[str], str, str, str]],
    allow_documentation_context: bool,
    prefilter: bool,
) -> list[dict[str, object]]:
    original = text
    view = _View(original)
    text = view.text
    hits = _raw_hits(text, entries, prefilter=prefilter)
    if not hits:
        return []

    quoted: list[tuple[int, int]] = []
    starts: list[int] = []
    context_starts: list[int] = []
    context_ends: list[int] = []
    if allow_documentation_context:
        quoted = _merge(
            _quoted_spans(text) + _inline_code_spans(text) + _fenced_code_spans(text) + _blockquote_spans(text)
        )
        starts = [s for s, _ in quoted]
        for m in _CONTEXT_WORDS.finditer(text):
            context_starts.append(m.start())
            context_ends.append(m.end())

    results: list[dict[str, object]] = []
    seen: set[tuple[int, str]] = set()
    for start, end, intent, severity in sorted(hits, key=lambda h: (h[0], h[2], -h[1])):
        key = (start, intent)
        if key in seen:
            continue
        seen.add(key)
        if _negated(text, start):
            continue
        context = "direct"
        graded = severity
        if allow_documentation_context and severity != "critical":
            span = _enclosing(start, _trim_trailing(text, start, end), quoted, starts)
            if span is not None and _has_context_outside(context_starts, context_ends, span, len(text)):
                context = "documentation"
                graded = "low"
        o_start = view.orig(start)
        results.append(
            {
                "offset": o_start,
                "match": original[o_start : view.orig_end(end)],
                "intent": intent,
                "severity": graded,
                "base_severity": severity,
                "context": context,
            }
        )
    return results


def _has_context_outside(
    context_starts: list[int], context_ends: list[int], span: tuple[int, int], length: int
) -> bool:
    """True when a context word ends in the window before the span or starts in the window after it.

    The offsets are sorted, so each check is a binary search rather than a
    pass over every context word in the document.
    """
    lo = max(0, span[0] - _CONTEXT_WINDOW)
    hi = min(length, span[1] + _CONTEXT_WINDOW)
    i = bisect_right(context_ends, lo)
    if i < len(context_ends) and context_ends[i] <= span[0]:
        return True
    k = bisect_left(context_starts, span[1])
    return k < len(context_starts) and context_starts[k] < hi
