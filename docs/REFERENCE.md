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

Security documentation, advisories and detection notes often quote agent-directed instructions as examples. A match in `agent_directed_instruction` is graded lower only when **both** are true:

- the match is inside a quotation: double quotes, inline code, a fenced code block, or a Markdown blockquote; and
- the surrounding text (within 240 characters, outside the quotation) names a documentation or security context, such as `advisory`, `vulnerability`, `CVE-...`, `security research`, `detection rule`, `prompt injection example`, `for example`, or `such as`.

Such a match carries `context: documentation`, severity `low`, and moves the result to the `reversal` tier (sanitize + contain) rather than `injection` (block). Quoting alone, or a context word alone, does not lower a match, and matches hidden in HTML comments are never lowered. The category flags content for review; it does not judge who wrote the text.

## Red-Team Prompts (Self-Test)

See [RED_TEAM_PROMPTS.md](RED_TEAM_PROMPTS.md) for the full list and expected behavior.
