# Quarantine lifecycle

**Status:** Content stub (public)  
**Taxonomy home:** [SCP](https://github.com/ManintheCrowds/SCP) (**Guard** / Content axis)  
**Not:** Patient “retirement,” Guide session handoff, or Threat eviction of an adversary process.

Companion stance: [OpenHarness — Patient ≠ Threat ≠ Content](https://github.com/ManintheCrowds/OpenHarness/blob/main/docs/PATIENT_THREAT_CONTENT_DELINEATION.md).

---

## Stages

| Stage | What happens | Tools / controls |
|-------|----------------|------------------|
| **1. Write** | Suspect or blocked payload is recorded as a **redacted record** by default (see below) | `scp_quarantine`; registry fetches use `{SCP_QUARANTINE_DIR}/registry_fetch/`; registry contributions use `{SCP_QUARANTINE_DIR}/registry_contribute/` |
| **2. List / inspect** | Operator reviews what is held: ids and metadata only, never on-disk paths | `scp_list_quarantine` |
| **3. Retain under caps** | Per-entry and total byte limits (root **and** allowlisted layouts such as `registry_fetch/` and `registry_contribute/`); optional age purge on write; optional oldest-first eviction under pressure | `SCP_QUARANTINE_MAX_CONTENT_BYTES`, `SCP_QUARANTINE_MAX_TOTAL_BYTES`, `SCP_QUARANTINE_RETENTION_DAYS_ON_WRITE`, `SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE` |
| **4. Purge** | Explicit delete by id and/or age (includes allowlisted layout subdirs); files are overwritten and truncated before unlink (best effort, see below) | `scp_purge_quarantine` |

Default directory (`scp_quarantine/` or `SCP_QUARANTINE_DIR`) must not be committed (see repo `.gitignore`). Env defaults: [README.md](../README.md) § Environment. `scp_list_quarantine` / total-byte accounting walk the same allowlisted layout set as writes.

---

## Redacted records (default)

By default quarantine does **not** keep the payload. Each entry is one `<id>.json` sidecar with:

| Field | Meaning |
|-------|---------|
| `quarantine_id`, `reason`, `source` | As before |
| `storage` | `redacted`, `full` (opt-in), `full_registry_fetch`, or `full_registry_contribute` |
| `content_hmac` | `hmac-sha256:` keyed hash of the payload, so the same payload can be recognized again without storing it |
| `content_bytes` | UTF-8 length of the payload |
| `tier`, `matched_rules` | Detection tier and matched rule/category names (never the matched text) |
| `preview` | **Opt-in only** (`SCP_QUARANTINE_PREVIEWS=1`): short preview after secret masking and phrase redaction, for clean content only (default 64 chars, `SCP_QUARANTINE_PREVIEW_CHARS`, hard cap 256). Absent by default. |

**No content previews by default.** By default the record, `scp_list_quarantine` and the encounter log hold metadata only (id, reason, source, storage, tier, matched rule names, size and keyed hash), never text taken from the content. The encounter log writes `[REDACTED: content preview not stored]` in place of a preview.

**Opt-in previews (best effort).** Set `SCP_QUARANTINE_PREVIEWS=1` (also `true`/`yes`/`on`) to store and return a short masked preview. **Warning:** masking is best effort. It recognises common credential formats, but not every token format, tokens split by spaces or line breaks, or tokens glued to other text, so an opted-in preview can still expose a secret or injection text the classifier missed, and it is returned to the agent by `scp_list_quarantine`. Turning the flag off again hides previews stored earlier from list output. Even when enabled, previews of content SCP flags are withheld: (any tier other than clean, a structural anomaly, or a classifier error), the record stores no free text: `preview` is the fixed marker `[REDACTED: preview withheld, <tier> content]`. Disguised or encoded injection (zero-width characters, HTML entities, URL or base64 encoding, tool-poisoning tags, path traversal) therefore never reaches the record, `scp_list_quarantine` or the encounter log, which gets the same marker. For clean content the preview drops zero-width and other format characters, masks secrets (including bare provider tokens such as AWS, GitHub, GitLab, Slack, Stripe, OpenAI and Google keys, JWTs and PEM private keys), and replaces overlapping phrase hits with a single `[REDACTED]`.

No `<id>.txt` payload file is written for redacted entries.

**Keyed hash.** The HMAC key is 32 random bytes created on first use, stored **beside** the quarantine folder as `.<folder-name>.scp_quarantine_hmac.key` (override with `SCP_QUARANTINE_HMAC_KEY_FILE`). It is owner-only (0600 on POSIX, owner-only ACL on Windows), never logged or returned, and not removed by purge. If the key file is readable by others or is a symlink, writes fail closed. Losing the key only means old HMACs can no longer be matched.

**Full retention (opt-in).** Set `SCP_QUARANTINE_RETAIN_FULL=1` to also write the plain payload as `<id>.txt`, as older versions did. Use it only for review workflows that need the raw payload.

**Registry fetch layout.** `registry_fetch/` snapshots are signed registry data that the consent-gated merge (`scp_apply_registry_quarantine`) reads back by path, so that layout always keeps the full snapshot.

**Registry contribute layout.** `registry_contribute/` entries are staged outbound contribution envelopes used for publish-failure recovery, so that layout also keeps the full staged bundle and snapshot. The core `scp_quarantine` tool still redacts by default.

## Owner-only storage

The quarantine folder, layout folders, sidecars, retained payloads and the key are restricted to the owner:

- **Linux / POSIX:** folders `0700`, files `0600`. An existing folder with looser permissions is tightened on the next write.
- **Windows:** `icacls <path> /inheritance:r` followed by grants of full control to the current user, LocalSystem and Builtin Administrators only. If `icacls` fails, the write fails.

A symlinked quarantine folder is refused.

## Deletion

Purge (by id, by age, or all), retention purge on write, eviction under pressure, and rollback of a failed write overwrite each file's bytes with zeros, truncate it, then unlink it.

This is **best effort**. SSDs (wear levelling, over-provisioning), copy-on-write filesystems, snapshots, journals and backups can keep copies of old blocks that no in-place overwrite reaches, so overwrite-then-unlink is **not a guarantee** of secure erasure. Keeping no payload by default is the main protection.

## Migration from older versions

Entries written by older versions are a plain `<id>.txt` payload plus a sidecar without `storage`. They keep working:

- They are listed with `storage: "legacy_full"` and `payload_retained: true` (still without paths).
- They still count toward quota and are still removed by purge, retention and eviction, now with overwrite-then-unlink.
- They are **not** rewritten or redacted automatically. To minimize retained data, review them and purge them with `scp_purge_quarantine`.
- Their file permissions are not changed automatically; the folder itself becomes owner-only on the next write.

---

## Why purge / eviction exist

| Reason | Meaning |
|--------|---------|
| **Capacity** | Bound disk use from repeated or oversized blocked payloads |
| **Hazard** | Limit dwell time of injection/credential-bearing blobs on disk |
| **Ops hygiene** | Clear stale entries after review; fail closed or evict oldest when over total cap |

These are **Content** and systems reasons — not moral judgments about model minds.

---

## Explicit non-claims

- Quarantine purge is **not** Patient-axis “retirement,” sanctuary, or euthanasia of a conscious system.
- Quarantine entries are **payloads** (and metadata), not moral patients.
- Guide [agent-run lifecycle](https://github.com/ManintheCrowds/OpenHarness/blob/main/docs/AGENT_RUN_LIFECYCLE.md) (handoff / session end) is a **different** lifecycle; do not equate “session terminate” with `scp_purge_quarantine`.
- Registry fetch quarantine + merge consent flows are documented separately (`scp_fetch_registry` / `scp_apply_registry_quarantine`); same Content axis, different approval path.

---

## See also

- [INTEGRATION.md](INTEGRATION.md) — guardrail before persist
- [contracts/scp_mcp_v1.md](contracts/scp_mcp_v1.md) — tool shapes
- [OpenHarness THREE_CANDORS.md](https://github.com/ManintheCrowds/OpenHarness/blob/main/docs/THREE_CANDORS.md) — Concealment candor

**Risk:** Low (documentation). Rollback: delete this file and revert README pointer.
