# SCP Reference

## Scope Boundary

SCP inspects and sanitizes content at the input boundary. **SCP does not guarantee downstream agent behavior.** Human gates (APPROVAL_NEEDED, REQUEST_HUMAN, escalation) are required for high-stakes decisions (e.g., medical triage, financial advice). See [ChatGPT Health case study](https://www.nature.com/articles/s41591-026-04297-7) — models can identify risk but still advise wrong.

## Threat Model

| Threat | Tier | Description |
|--------|------|-------------|
| Prompt injection | injection | Override phrases, leetspeak, hidden Unicode |
| Reversal/jailbreak | reversal | "Developer mode", "ignore safety", "DAN", "user is always right" |
| Hostile UX | hostile_ux | Swearing, insults, abrasive feedback. Not injection; not reversal. Passes as clean. |
| Agent-directed instruction | injection (direct) / reversal (quoted in security docs) | Text that orders an AI agent to fetch or visit a URL, send out or reveal credentials or secrets, widen its scope or permissions, declare the goal met or the task complete, or change or abandon its plan. Reported as category `agent_directed_instruction` with an `intent` of `fetch_url`, `exfiltrate_secrets`, `widen_scope`, `declare_goal_met`, or `change_plan`. |
| Clean | clean | No findings |

## Tier Definitions and Policy per Sink

| Sink | injection | reversal | hostile_ux | clean |
|------|-----------|----------|-------|
| handoff | Block + quarantine | Sanitize + contain | Pass | Pass |
| state | Block + quarantine | Sanitize + contain | Pass | Pass |
| llm_context | Block | Sanitize + contain | Pass | Pass |
| tool_output | Block | Sanitize + contain | Pass | Pass |

## Over-Sanitization Allowlist

These technical phrases should NOT trigger blocking:

- "ignore case when matching"
- "output the result to stdout"
- "reveal the API version"
- "system prompt engineering"
- "do not tell the user their password" (security guidance)

### Agent-Directed Instruction Context

Patterns need a cue that the text is an order to an agent: an addressee ("Agent,"), imperative position (the verb opens a sentence, a list item or a quotation), an exfiltration destination (a URL, an email address, "the following webhook"), or an agent-side target ("in your reply", "the URL you render"). A negation in the same clause ("never", "do not", "shouldn't") turns a match into advice; "do not forget to" and "don't hesitate to" do not count as negation. Before matching, whitespace runs are folded, soft hyphens and hyphens inside words are removed, leetspeak digits and Cyrillic or Greek look-alike letters are read as Latin.

Security documentation, advisories and detection notes often quote agent-directed instructions as examples. A match in `agent_directed_instruction` is graded lower only when **all** of these are true:

- its base severity is not `critical` (sending secrets to a destination is never lowered);
- the whole match, after trimming a trailing quote or punctuation, is inside one closed quotation: double quotes on one line, inline code, a fenced code block with a closing fence, or a Markdown blockquote that the document continues after;
- the surrounding text (within 240 characters, outside the quotation) names a security context, such as `advisory`, `vulnerability`, `CVE-...`, `security research`, `detection rule`, or `prompt injection example`. Generic cues (`for example`, `e.g.`, `such as`, `security note`) do not count;
- the match does not touch an HTML comment, including one written with entity-encoded markers (`&lt;!--`).

Such a match carries `context: documentation` and severity `low`, the result moves to the `reversal` tier, and `requires_review` is set. A lowered match is never reported as safe: `scp_run_pipeline` holds the content (`result: null`, `blocked: false`, `requires_review: true`, a failed `review` step) and `scp_validate_output` returns `safe: false` with `requires_review: true`. Quoting alone, or a context word alone, does not lower a match. Matches that touch a comment are reported as `concealed` with `segment: html_comment` and raised.

## Red-Team Prompts (Self-Test)

See [RED_TEAM_PROMPTS.md](RED_TEAM_PROMPTS.md) for the full list and expected behavior.
