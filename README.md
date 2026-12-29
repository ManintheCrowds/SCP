# SCP — Secure Contain Protect

**MCP server for agent-native content safety.** Inspect, sanitize, contain, and quarantine untrusted payloads before they reach an LLM or persistent storage—aligned with OWASP LLM01 (Prompt Injection) and LLM06 (Sensitive Information Disclosure).

[![CI](https://github.com/ManintheCrowds/SCP/actions/workflows/ci.yml/badge.svg)](https://github.com/ManintheCrowds/SCP/actions/workflows/ci.yml)

![SCP — Secure Contain Protect: MCP server for agent-native content safety](docs/assets/scp-opengraph-1280x640.png)

## Problem → Solution → Impact

- **Problem:** Untrusted tool output, web scrapes, and user input can smuggle prompt injections, override phrases, and credential leaks straight into LLM context.
- **Solution:** A tiered Python MCP server (**inspect → sanitize → contain → quarantine**) with an offline `promptfoo` eval harness (17 probes covering the `injection`, `reversal`, and `hostile_ux` tiers) and optional local Ollama semantic judge.
- **Impact:** Drop-in OWASP LLM01/LLM06 guardrail for MCP-compatible agent stacks; implements [OpenHarness](https://github.com/ManintheCrowds/OpenHarness) contract v1.

## How SCP Works

Untrusted content moves through **inspect → sanitize**, then branches to **contain** (safe data wrapper) or **quarantine** (isolated storage) before any LLM or handoff sink.

![SCP content pipeline: inspect, sanitize, contain or quarantine, then sinks](docs/diagrams/scp-pipeline.svg)

![SCP example: untrusted prompt-injection payload inspected, sanitized, and contained or quarantined](docs/assets/scp-payload-triptych.svg)

![SCP trust-boundary architecture](docs/assets/scp-architecture-trust-boundary.svg)

## Quick Start

**Requirements:** Python 3.10+, `mcp` (optional: Ollama for local semantic judge, Node 22 for offline `promptfoo` evals).

```bash
pip install -e .
python -m scp.scp_mcp
```

Add SCP to your MCP client (`mcp.json`):

```json
{
  "mcpServers": {
    "scp": {
      "command": "python",
      "args": ["-m", "scp.scp_mcp"]
    }
  }
}
```

Ensure `scp` is installed in the active environment (or set `PYTHONPATH`).

## Pipeline & Tier-Based Actions

1. **Inspect** — Classify content into `injection`, `reversal`, or `clean`.
2. **Sanitize** — Strip hidden Unicode (the pipeline's `reversal` path uses `strip_unicode`; override phrases are redacted only by an explicit `scp_sanitize` call with mode `redact_phrases` or `full`).
3. **Contain** — Wrap content so downstream models treat it strictly as data: Markdown fences use a backtick run longer than any in the payload (`scp` info string); XML wraps in a single `<data>` CDATA block (splitting `]]>` safely). Unknown `wrapper` values raise `ValueError`.
4. **Quarantine** — Isolate suspect payloads on disk (for `injection`), storing redacted HMAC metadata by default.

| Tier | Action |
|------|--------|
| `injection` | Block; do not persist or feed to LLM; optionally quarantine |
| `reversal` | Sanitize, then contain |
| `clean` | Pass through |

## MCP Tools

- `scp_inspect(content, context?)` — Classify without changing content
- `scp_sanitize(content, mode?)` — Strip/neutralize known bad patterns
- `scp_contain(content, wrapper?)` — Wrap content as data
- `scp_quarantine(content, reason, source)` — Isolate suspect content
- `scp_list_quarantine()` — List quarantine entries
- `scp_purge_quarantine(quarantine_id?, older_than_days?)` — Purge quarantine
- `scp_validate_output(content, tool_name?)` — Check tool output before use
- `scp_mask_secrets(content)` — Redact credentials/PII
- `scp_run_pipeline(content, sink, options?)` — One-shot guardrail for high-risk sinks
- `scp_registry_summary()` — Read-only threat registry path, fingerprint, and section sizes
- `scp_registry_section(section, max_chars?)` — Read-only excerpt of one allowlisted registry section

[OpenHarness](https://github.com/ManintheCrowds/OpenHarness) contract v1 requires the first nine tools; the registry tools are a documented superset.

## Verification & Red-Team Eval

GitHub Actions runs the `CI` workflow with `contract` (Python matrix, MCP contract `pytest`), `tests` (Python matrix, full `pytest` suite), and `promptfoo-eval` (Node 22, offline tier probes—no API keys required), gated by the `CI` job; a separate Secret Scan workflow runs `gitleaks`.

```bash
pip install -e .
cd examples/promptfoo && npm ci && cd ../..
npx promptfoo eval -c promptfoo-scp.yaml
```

| Suite | Command | What it validates |
|-------|---------|-------------------|
| Contract (CI) | `pytest tests/test_mcp_contract_v1.py` | MCP tool names vs. OpenHarness v1 set |
| Promptfoo eval (CI) | `npx promptfoo eval -c promptfoo-scp.yaml` | `scp_utils.inspect` tier labels (17 offline probes) |
| Contract hash (local) | `pytest tests/test_contract_document_hash.py` | Vendored [`docs/contracts/scp_mcp_v1.md`](docs/contracts/scp_mcp_v1.md) SHA-256 |

<details>
<summary><strong>Taxonomy, Scope &amp; Guardrail Notes</strong></summary>

- **Taxonomy:** **Guard** in the Guard–Guide–Build taxonomy (OWASP LLM01/LLM06).
- **Scope:** SCP covers the **Content** axis (payload safety into LLM sinks)—not moral **Patient**hood and not adversarial **Threat** classification. See [OpenHarness](https://github.com/ManintheCrowds/OpenHarness) for the broader contract.
- **Guardrail:** SCP has no shutdown, suicide, or self-termination commands. It inspects, sanitizes, contains, and quarantines content—it does not self-destruct.

</details>

<details>
<summary><strong>Environment Variables &amp; Quarantine Configuration</strong></summary>

| Variable | Description |
|----------|-------------|
| `SCP_QUARANTINE_DIR` | Quarantine storage path (default: `./scp_quarantine`) |
| `SCP_QUARANTINE_MAX_CONTENT_BYTES` | Max UTF-8 bytes per quarantined payload (default `1048576` = 1 MiB; hard cap 50 MiB) |
| `SCP_QUARANTINE_MAX_TOTAL_BYTES` | Max total on-disk bytes for all quarantine pairs under `SCP_QUARANTINE_DIR` (default `104857600` = 100 MiB). Only bytes actually written count: a redacted record counts its sidecar, not the payload size |
| `SCP_QUARANTINE_RETENTION_DAYS_ON_WRITE` | If set (positive int), delete quarantine entries whose `.json` is older than this many days before each new write |
| `SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE` | When `1` (default), delete oldest-by-mtime entries if a new write would exceed the total cap; set `0` to fail with an error instead |
| `SCP_QUARANTINE_RETAIN_FULL` | Off by default: quarantine stores a redacted record (keyed HMAC, tier, matched rules, no content preview unless `SCP_QUARANTINE_PREVIEWS=1`) and no payload file. Set `1` to also keep the full payload as `<id>.txt`. Internal registry fetch/contribution recovery paths retain their signed or staged payloads by design |
| `SCP_QUARANTINE_PREVIEWS` | Off by default: quarantine records, `scp_list_quarantine`, and the encounter log carry no content text. Set `1` to store and return a short masked preview of clean content. **Masking is best effort and can miss secrets**; see [docs/QUARANTINE_LIFECYCLE.md](docs/QUARANTINE_LIFECYCLE.md) |
| `SCP_QUARANTINE_PREVIEW_CHARS` | Length of the opt-in masked preview (default `64`, hard cap `256`) |
| `SCP_QUARANTINE_HMAC_KEY_FILE` | Local HMAC key file (default: `.<folder>.scp_quarantine_hmac.key` beside the quarantine folder; created owner-only, never logged) |
| `OLLAMA_BASE_URL` | For semantic judge: **origin only** (default `http://localhost:11434`). Allowed hosts: `localhost`, `127.0.0.1`, `::1`, plus comma-separated `OLLAMA_ALLOWED_HOSTS`. No path, query, or userinfo. HTTP redirects to another host are not followed |
| `OLLAMA_ALLOWED_HOSTS` | Optional extra hostnames/IPs (comma-separated, case-insensitive) allowed for `OLLAMA_BASE_URL` |
| `OLLAMA_URL_STRICT` | Set to `1` to reject names that resolve to private or link-local addresses (mitigates some SSRF/DNS cases) |
| `OLLAMA_MODEL` | For semantic judge (default: `llama3.2`) |
| `OLLAMA_API_KEY` | Optional bearer token for Ollama (sent as `Authorization: Bearer …`; never put secrets in the URL) |
| `SCP_SEMANTIC_JUDGE` | Set to `1` to enable semantic judge globally |
| `SCP_MAX_INPUT_CHARS` | Maximum string length for `inspect`, `classify`, `sanitize`, `contain`, and `mask_secrets` (default `2000000`; hard ceiling `50000000`) |
| `SCP_THREAT_REGISTRY_PATH` | Optional override path to the threat-registry JSON (default: packaged `src/scp/scp_threat_registry.json`) |

**Trust:** Point Ollama only at hosts you control. On shared runners or CI, keep the semantic judge off unless required; use firewall rules so the process cannot reach sensitive internal subnets unless intended.

**Quarantine directory:** `scp_quarantine/` (or `SCP_QUARANTINE_DIR`) must not be committed—it is listed in [`.gitignore`](.gitignore). See [docs/QUARANTINE_LIFECYCLE.md](docs/QUARANTINE_LIFECYCLE.md) for lifecycle details.

</details>

<details>
<summary><strong>Antigen MCP, Threat Registry &amp; PDF/Binary FAQ</strong></summary>

### Antigen MCP (registry fetch / contribute)

Second entrypoint for mycelium registry fetch, merge, and contribute flows:

```bash
python -m scp.antigen_mcp
```

Consent and host-allowlist env vars, tool list, and `mcp.json` example: [docs/INTEGRATION.md](docs/INTEGRATION.md).

### Threat Registry

Packaged patterns live in [`src/scp/scp_threat_registry.json`](src/scp/scp_threat_registry.json) (override with `SCP_THREAT_REGISTRY_PATH`): `power_words`, `multilingual_override`, `semantic_aliases`, `jailbreak_nicknames`, `mythic_framing`, `hostile_ux`, `bitcoin_inscription_override`, `bitcoin_tx_mempool_override`, and `tool_poisoning`. `tool_poisoning` entries are `{phrase, severity}` objects (`critical`, `high`, or `medium`). `scp_inspect` also splits HTML comments out and scans each comment body separately; matches hidden in comments are reported with `segment: html_comment` and elevated severity.

### FAQ: PDFs and Binary Files

SCP tools take **text** (`content: str`). **PDFs and other binaries are not scanned directly.** For documents:

1. Extract text (e.g. `pypdf`, `pdftotext`, `pymupdf`).
2. Run `scp_inspect` or `scp_run_pipeline` on the extracted text before LLM or handoff sinks.
3. Run OS antivirus or equivalent on the original files separately (malware scanning is out of scope for SCP).

</details>

## Documentation

- [docs/INTEGRATION.md](docs/INTEGRATION.md) — SCP as guardrail: verification before persist, high-risk sinks, Antigen MCP
- [docs/REFERENCE.md](docs/REFERENCE.md) — Threat model, tier definitions, over-sanitization allowlist
- [docs/QUARANTINE_LIFECYCLE.md](docs/QUARANTINE_LIFECYCLE.md) — Write → retain → purge lifecycle
- [docs/OPENHARNESS_CONTRACT.md](docs/OPENHARNESS_CONTRACT.md) — Normative MCP contract sync and `CONTRACT_HASH`
- [docs/contracts/scp_mcp_v1.md](docs/contracts/scp_mcp_v1.md) — Vendored OpenHarness contract
- [docs/RED_TEAM_PROMPTS.md](docs/RED_TEAM_PROMPTS.md) — Self-test prompts and expected behavior
- [docs/LEARNINGS_PROMPTFOO.md](docs/LEARNINGS_PROMPTFOO.md) — `promptfoo` integration, CI, and inspection results
- [examples/README.md](examples/README.md) · [examples/promptfoo/README.md](examples/promptfoo/README.md) — Integration and offline eval examples

## Roadmap

- [x] Shared threat registry — [scp-mycelium-registry](https://github.com/ManintheCrowds/scp-mycelium-registry) @ v0.2.0 ([R2 spec](docs/SCP_R2_REGISTRY_HOSTING.md))
- [ ] GitHub topics: `mcp`, `mcp-server`, `ai-security`, `prompt-injection`, `owasp-llm`, `llm-security`, `python`
- [ ] MCP Registry listing when governance doc is ready

## License

MIT — see [LICENSE](LICENSE).
