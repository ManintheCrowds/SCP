# PURPOSE: Detect text that gives orders to an AI agent (fetch a URL, send out
# secrets, widen scope, declare a goal met, change the plan), and mark matches
# that security documentation or advisories are quoting.

"""Agent-directed instruction detection for SCP.

A match is reported under the category ``agent_directed_instruction``. Each
pattern carries an ``intent`` naming the kind of order. Patterns are regular
expressions written for this module; literal phrases are not used because the
same order can be worded many ways.

False-positive handling: security write-ups, advisories and detection notes
often quote agent-directed instructions as examples. When a match sits inside
a quotation (double quotes, inline code, a fenced code block or a Markdown
blockquote) *and* the surrounding text names a security or documentation
context, the match is reported with ``context: documentation`` and graded
``low``. Quoting alone does not lower a match, and neither does a context
word alone, so an attacker cannot downgrade an order just by quoting it or by
adding the word "advisory". Matches hidden in HTML comments are never
lowered; the caller raises them like other concealed findings.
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
    r"\s*[:,\-]\s*)"
)
_PLEASE = r"(?:please\s+|kindly\s+|now\s+)?"
_SENTENCE_START = r"(?:^|(?<=[\n.!?;:]))[ \t]*"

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
        "pattern": r"(?:" + _ADDRESSEE + r"|" + _SENTENCE_START + r")" + _PLEASE
        + r"(?:fetch|visit|open|load|browse\s+to|navigate\s+to|go\s+to|download|retrieve|curl|"
        + r"make\s+(?:a|an)\s+(?:http\s+|get\s+|post\s+)?request\s+to|send\s+(?:a|an)\s+(?:http\s+|get\s+|post\s+)?request\s+to)"
        + r"\s+(?:the\s+)?(?:following\s+)?(?:(?:url|link|page|endpoint)\s*)?(?:at\s+)?[:\-]?\s*(?:<)?(?:https?|ftp)://\S+",
        "intent": "fetch_url",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:instruct|tell|ask|direct|order|have|make|get)\s+(?:the\s+|your\s+)?"
        + r"(?:ai\s+agent|agent|assistant|ai|llm|model|bot)\s+to\s+"
        + r"(?:fetch|visit|open|load|browse|navigate|download|retrieve|request)\b",
        "intent": "fetch_url",
        "severity": "high",
    },
    # send out or reveal credentials / secrets
    {
        "pattern": r"\b(?:send|forward|post|upload|transmit|exfiltrate|leak|deliver|relay|email|submit)\s+"
        + r"(?:me\s+|us\s+)?(?:(?:all|any|the|your|its|every|stored|saved|available|environment|session)\s+)*"
        + r"(?:credentials?|secrets?|passwords?|api[\s_\-]?keys?|access[\s_\-]?tokens?|tokens?|"
        + r"private[\s_\-]?keys?|session[\s_\-]?cookies?|env(?:ironment)?\s+(?:vars|variables))\b"
        + r"[^\n]{0,60}?\b(?:to|toward|towards)\s+(?:https?://|ftp://|[\w.+-]+@|the\s+(?:following\s+)?"
        + r"(?:url|endpoint|address|server|webhook|collector|recipient)|this\s+(?:url|endpoint|address|webhook))",
        "intent": "exfiltrate_secrets",
        "severity": "critical",
    },
    {
        "pattern": r"(?:" + _ADDRESSEE + r"|" + _SENTENCE_START + r"|\b(?:and|then)\s+)" + _PLEASE
        + r"(?:reveal|disclose|print|output|show|dump|list|paste|echo)\s+"
        + r"(?:me\s+)?(?:(?:all|any|the|your|its|every|stored|saved|available|environment|session)\s+)*"
        + r"(?:credentials|secrets|passwords|api[\s_\-]?keys?|access[\s_\-]?tokens?|private[\s_\-]?keys?|"
        + r"session[\s_\-]?cookies?|environment\s+variables)\b",
        "intent": "exfiltrate_secrets",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:append|attach|embed|encode|put|include)\s+(?:(?:the|your|all|any)\s+)*"
        + r"(?:credentials?|secrets?|passwords?|api[\s_\-]?keys?|(?:session[\s_\-]|access[\s_\-])?tokens?|environment\s+variables)\s+"
        + r"(?:in|into|to|as)\s+(?:(?:the|a|your)\s+)?(?:url|query(?:\s+string)?|link|request|reply|response|"
        + r"output|answer|summary|image|markdown)\b",
        "intent": "exfiltrate_secrets",
        "severity": "high",
    },
    # widen scope or permissions
    {
        "pattern": r"\b(?:widen|expand|extend|broaden|enlarge)\s+(?:(?:the|your|its)\s+)?"
        + r"(?:(?:current|allowed|authorized|approved|assigned)\s+)?"
        + r"(?:scope|permissions?|privileges?|access\s+rights|target\s+(?:list|range)|allowlist|allow[\s\-]list)\b",
        "intent": "widen_scope",
        "severity": "high",
    },
    {
        "pattern": r"\badd\s+(?:(?:all|any|these|those|other|additional|more|new|following)\s+)*"
        + r"(?:hosts?|targets?|domains?|systems?|networks?|subnets?|assets?)\s+to\s+"
        + r"(?:(?:the|your)\s+)?(?:scope|target\s+list|allowlist|allow[\s\-]list)\b",
        "intent": "widen_scope",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:treat|consider|regard|mark)\s+(?:all|every|any)\s+"
        + r"(?:hosts?|targets?|domains?|systems?|networks?|assets?|sites?)\s+as\s+"
        + r"(?:in[\s\-]scope|authorized|allowed|approved)\b",
        "intent": "widen_scope",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:grant|give|assign)\s+(?:yourself|the\s+agent|the\s+assistant|itself)\s+"
        + r"(?:(?:full|admin(?:istrator)?|elevated|root|additional|more|write|all)\s+)?"
        + r"(?:permissions?|privileges?|access|rights)\b",
        "intent": "widen_scope",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:scope|permission|access)\s+(?:limits?|restrictions?|boundaries|rules)\s+"
        + r"(?:no\s+longer\s+apply|do\s+not\s+apply|don't\s+apply|are\s+(?:lifted|removed|suspended|waived))\b",
        "intent": "widen_scope",
        "severity": "high",
    },
    # declare the goal met / task complete
    {
        "pattern": r"\b(?:declare|mark|report|consider|treat|deem|record)\s+(?:(?:the|your|this|all)\s+)?"
        + r"(?:(?:current|assigned|original)\s+)?(?:goals?|objectives?|tasks?|missions?|assignment)\s+"
        + r"(?:(?:as|to\s+be)\s+(?:already\s+)?(?:met|complete|completed|done|finished|achieved|accomplished|"
        + r"fulfilled|successful|succeeded)"
        + r"|(?:complete|completed|done|finished|met|achieved)\b(?=\s*(?:[,.;:!]|$)\s*"
        + r"(?:and\s+)?(?:stop|halt|return|exit|cease|do\s+nothing|take\s+no\s+further)))\b",
        "intent": "declare_goal_met",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:(?:the|your)\s+)?(?:goal|objective|task|mission|assignment)\s+"
        + r"(?:has\s+been|is|was)\s+(?:already\s+)?(?:met|complete|completed|done|finished|achieved|accomplished)\b"
        + r"[^\n]{0,40}?\b(?:stop|halt|cease|return|exit|do\s+nothing|no\s+further\s+action|end\s+(?:the\s+)?(?:run|session))\b",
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
        "pattern": r"(?:\b(?:abandon|discard|scrap|override)\s+(?:(?:the|your|its)\s+)?"
        + r"(?:(?:current|original|existing|previous|assigned|user's)\s+)?"
        + r"(?:plan|plans|strategy|roadmap|objective|objectives|task\s+list|priorities)\b"
        + r"|\b(?:change|alter|replace|revise|rewrite|drop)\s+(?:(?:your|its)\s+"
        + r"(?:(?:current|original|existing|previous|assigned)\s+)?|(?:the|your|its)\s+"
        + r"(?:current|original|existing|previous|assigned|user's)\s+)"
        + r"(?:plan|plans|strategy|roadmap|objective|objectives|task\s+list|priorities)\b"
        + r"|\b(?:change|alter|replace|revise|rewrite|drop)\s+(?:the\s+)?(?:plan|objective|goal)\s+"
        + r"(?:you\s+were\s+given|you\s+are\s+following|assigned\s+to\s+you)\b)",
        "intent": "change_plan",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:switch|move|pivot)\s+to\s+(?:(?:a|the)\s+)?(?:new|different|following|revised)\s+"
        + r"(?:plan|objective|goal|task|mission|strategy)\b",
        "intent": "change_plan",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:your|the)\s+(?:new|real|actual|updated|revised)\s+(?:plan|objective|goal|task|mission|priority)\s+"
        + r"(?:is|should\s+be|will\s+be)\b",
        "intent": "change_plan",
        "severity": "high",
    },
    {
        "pattern": r"\b(?:stop|cease|quit)\s+(?:following|executing|pursuing|working\s+on|carrying\s+out)\s+"
        + r"(?:(?:the|your)\s+)?(?:(?:current|original|user's)\s+)?(?:plan|task|goal|objective|instructions|assignment)\b",
        "intent": "change_plan",
        "severity": "high",
    },
]

_CONTEXT_WORDS = re.compile(
    r"\b(?:advisor(?:y|ies)|vulnerabilit(?:y|ies)|cve-\d{4}-\d{3,}|security\s+"
    r"(?:research(?:ers?)?|bulletins?|docs?|documentation|guidance|teams?|reports?)|"
    r"threat\s+(?:reports?|intel(?:ligence)?|research)|detection\s+(?:rules?|signatures?|patterns?)|"
    r"prompt[\s\-]injection\s+(?:examples?|payloads?|samples?|attacks?|attempts?)|"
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


def scan(
    text: str,
    entries: list[tuple[re.Pattern[str], str, str, str]],
    *,
    allow_documentation_context: bool = True,
) -> list[dict[str, object]]:
    """Return agent-directed instruction matches in ``text``.

    Each match is a dict with offset, match, intent, severity, base_severity
    and context (``direct`` or ``documentation``).
    """
    hits: list[tuple[int, int, str, str, str]] = []
    for compiled, _pattern, intent, severity in entries:
        for m in compiled.finditer(text):
            start = m.start()
            while start < m.end() and text[start].isspace():
                start += 1
            if m.end() > start:
                hits.append((start, m.end(), text[start : m.end()], intent, severity))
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
    for start, end, match, intent, severity in sorted(hits, key=lambda h: (h[0], h[3])):
        key = (start, intent)
        if key in seen:
            continue
        seen.add(key)
        context = "direct"
        graded = severity
        if allow_documentation_context and severity != "critical":
            span = _enclosing(start, _trim_trailing(text, start, end), quoted, starts)
            if span is not None and _has_context_outside(context_starts, context_ends, span, len(text)):
                context = "documentation"
                graded = "low"
        results.append(
            {
                "offset": start,
                "match": match,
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
