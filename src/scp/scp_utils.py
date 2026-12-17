# PURPOSE: SCP utilities - inspect, sanitize, contain, quarantine.
# Standalone package; no harness dependency.

import hashlib
import importlib.metadata
import json
import os
import re
import threading
import time
import uuid
from pathlib import Path

from . import sanitize_input
from . import mask_secrets as mask_secrets_mod
from . import quarantine_limits
from . import quarantine_privacy
from . import scp_limits
from . import scp_structural
from . import scp_semantic_judge
from . import encounter_auto_log

_QUARANTINE_ID_RE = re.compile(r"^[a-f0-9-]{1,36}$")
# Serializes commit+eviction so one write cannot delete another's just-committed pair.
_QUARANTINE_WRITE_LOCK = threading.Lock()

# Layout used only by registry_fetch → apply_merge; not exposed on core MCP scp_quarantine.
REGISTRY_FETCH_LAYOUT = "registry_fetch"
# Layout used by registry_contribute to preserve staged recovery payloads after publish failures.
REGISTRY_CONTRIBUTE_LAYOUT = "registry_contribute"
_ALLOWED_QUARANTINE_LAYOUTS = frozenset({REGISTRY_FETCH_LAYOUT, REGISTRY_CONTRIBUTE_LAYOUT})

_pkg_dir = Path(__file__).resolve().parent


def _quarantine_dir() -> Path:
    env = os.environ.get("SCP_QUARANTINE_DIR")
    if env:
        return Path(env)
    return _pkg_dir.parent.parent / "scp_quarantine"


def quarantine_dir() -> Path:
    """Public accessor for the configured quarantine root."""
    return _quarantine_dir()


def registry_fetch_quarantine_dir() -> Path:
    """Directory that only scp_fetch_registry may write into for merge eligibility."""
    return _quarantine_dir() / REGISTRY_FETCH_LAYOUT


def _prepare_layout_dir(root: Path, layout: str) -> Path:
    qdir = root / layout
    if qdir.is_symlink():
        raise ValueError(f"unsafe quarantine layout: {layout}")
    quarantine_privacy.ensure_private_dir(qdir)
    if not quarantine_limits._safe_existing_layout_dir(root, qdir):
        raise ValueError(f"unsafe quarantine layout: {layout}")
    return qdir


def _quarantine_pair_dirs() -> list[Path]:
    """Root plus allowlisted layout dirs that exist (quota / list / purge scope)."""
    root = _quarantine_dir()
    dirs = [root]
    for name in sorted(_ALLOWED_QUARANTINE_LAYOUTS):
        sub = root / name
        if quarantine_limits._safe_existing_layout_dir(root, sub):
            dirs.append(sub)
    return dirs


def _new_quarantine_paths(qdir: Path) -> tuple[str, Path, Path, Path, Path]:
    """Allocate a full UUID hex id so shared 8-char prefixes cannot collide."""
    for _ in range(16):
        qid = uuid.uuid4().hex
        content_path = qdir / f"{qid}.txt"
        meta_path = qdir / f"{qid}.json"
        tmp_content_path = qdir / f".{qid}.{os.getpid()}.txt.tmp"
        tmp_meta_path = qdir / f".{qid}.{os.getpid()}.json.tmp"
        if not any(
            p.exists()
            for p in (content_path, meta_path, tmp_content_path, tmp_meta_path)
        ):
            return qid, content_path, meta_path, tmp_content_path, tmp_meta_path
    raise RuntimeError("unable to allocate unique quarantine id")


def inspect(content: str, context: str | None = None) -> dict:
    scp_limits.assert_within_limit(content, what="inspect content")
    result = sanitize_input.classify(content)
    if result is None:
        return {"tier": "clean", "findings": {}, "risk_score": 0.0, "categories": [], "error": "classify failed"}

    structural = scp_structural.run_all(content)
    if structural.get("anomalies"):
        result.setdefault("findings", {})["structural_anomalies"] = structural["anomalies"]
        result.setdefault("categories", []).append("structural_anomalies")
        risk_boost = structural.get("risk_boost", 0.0)
        if result.get("tier") == "clean" and risk_boost > 0:
            result["risk_score"] = min(0.7, result.get("risk_score", 0.0) + risk_boost)
            result["tier"] = "reversal"
        else:
            result["risk_score"] = min(1.0, result.get("risk_score", 0.0) + risk_boost)
    result["structural"] = structural

    sanitize_input.reconcile_severity(result)

    tier = result.get("tier", "clean")
    hook_meta = encounter_auto_log.maybe_log_encounter(content, tier)
    if hook_meta:
        result["encounter_auto_log"] = hook_meta

    return result


def _run_redact_phrases(text: str) -> tuple[str, bool]:
    findings = sanitize_input.scan_override_phrases(text) + sanitize_input.scan_reversal_phrases(text)
    if not findings:
        return text, False
    findings.sort(key=lambda x: x[0], reverse=True)
    result = text
    for pos, phrase in findings:
        result = result[:pos] + "[REDACTED]" + result[pos + len(phrase) :]
    return result, True


def sanitize(content: str, mode: str = "strip_unicode") -> dict:
    scp_limits.assert_within_limit(content, what="sanitize content")
    changes = []
    sanitized = content
    if mode in ("strip_unicode", "full"):
        sanitized = sanitize_input.sanitize(sanitized)
        if sanitized != content:
            changes.append("stripped_hidden_unicode")
    if mode in ("redact_phrases", "full"):
        redacted, changed = _run_redact_phrases(sanitized)
        if changed:
            sanitized = redacted
            changes.append("redacted_phrases")
    return {"sanitized": sanitized, "changes": changes}


def _max_consecutive_backticks(text: str) -> int:
    max_run = 0
    cur = 0
    for c in text:
        if c == "`":
            cur += 1
            max_run = max(max_run, cur)
        else:
            cur = 0
    return max_run


def _contain_markdown_fence(content: str) -> str:
    fence_len = max(3, _max_consecutive_backticks(content) + 1)
    fence = "`" * fence_len
    # Info string must not contain backticks; "scp" marks provenance for parsers.
    return f"{fence}scp\n{content}\n{fence}"


def _cdata_escape(text: str) -> str:
    return text.replace("]]>", "]]]]><![CDATA[>")


def _contain_xml_tag(content: str) -> str:
    inner = _cdata_escape(content)
    return f"<data><![CDATA[{inner}]]></data>"


def contain(content: str, wrapper: str = "markdown_fence") -> str:
    scp_limits.assert_within_limit(content, what="contain content")
    if wrapper == "markdown_fence":
        return _contain_markdown_fence(content)
    if wrapper == "xml_tag":
        return _contain_xml_tag(content)
    raise ValueError(
        f"unsupported containment wrapper: {wrapper!r}; use 'markdown_fence' or 'xml_tag'"
    )


def quarantine(
    content: str,
    reason: str,
    source: str,
    *,
    layout: str | None = None,
) -> dict:
    """Quarantine content. ``layout`` is internal-only (e.g. registry_fetch); MCP must not pass it."""
    with _QUARANTINE_WRITE_LOCK:
        return _quarantine_locked(content, reason, source, layout=layout)


def _detection_summary(content: str) -> tuple[str, list[str]]:
    """Tier and matched rule names (categories / finding keys) for a quarantined payload.

    Only rule names are kept, never the matched text.
    """
    try:
        result = sanitize_input.classify(content) or {}
    except Exception:
        return "unknown", []
    tier = str(result.get("tier", "clean"))
    rules: set[str] = set()
    for cat in result.get("categories") or []:
        if isinstance(cat, str):
            rules.add(cat)
    findings = result.get("findings") or {}
    if isinstance(findings, dict):
        for name, hits in findings.items():
            if hits and isinstance(name, str):
                rules.add(name)
    return tier, sorted(rules)


def _legacy_full_record(meta: dict, content_path: Path) -> bool:
    """Pre-redaction entries: sidecar without ``storage`` plus a plain ``<id>.txt`` payload."""
    return "storage" not in meta and content_path.is_file()


def _quarantine_locked(
    content: str,
    reason: str,
    source: str,
    *,
    layout: str | None = None,
) -> dict:
    root = _quarantine_dir()
    quarantine_privacy.ensure_private_dir(root)
    if layout is None:
        qdir = root
    elif layout in _ALLOWED_QUARANTINE_LAYOUTS:
        qdir = _prepare_layout_dir(root, layout)
    else:
        raise ValueError(f"unsupported quarantine layout: {layout!r}")
    qid, content_path, meta_path, tmp_content_path, tmp_meta_path = _new_quarantine_paths(qdir)
    # Internal registry layouts are recovery inputs read back from ``<id>.txt`` by path,
    # so they keep the full payload while core quarantine remains redacted by default.
    keep_full = layout in _ALLOWED_QUARANTINE_LAYOUTS or quarantine_privacy.retain_full_payload()
    tier, matched_rules = _detection_summary(content)
    content_bytes = len(content.encode("utf-8", errors="replace"))
    if layout == REGISTRY_FETCH_LAYOUT:
        storage = "full_registry_fetch"
    elif layout == REGISTRY_CONTRIBUTE_LAYOUT:
        storage = "full_registry_contribute"
    else:
        storage = "full" if keep_full else "redacted"
    meta = {
        "quarantine_id": qid,
        "reason": reason,
        "source": source,
        "storage": storage,
        "content_hmac": quarantine_privacy.keyed_hash(
            quarantine_privacy.load_or_create_key(root), content
        ),
        "content_bytes": content_bytes,
        "tier": tier,
        "matched_rules": matched_rules,
    }
    # Free-text previews are opt-in: by default the record holds no content text.
    if quarantine_privacy.previews_enabled():
        meta["preview"] = quarantine_privacy.masked_preview(content, tier=tier)
    meta_json = json.dumps(meta, indent=2)
    meta_bytes = len(meta_json.encode("utf-8"))
    quarantine_limits.validate_quarantine_write(
        root,
        content_bytes,
        meta_bytes,
        layout_subdirs=_ALLOWED_QUARANTINE_LAYOUTS,
        protected_pair=(qdir, qid),
        # A redacted record writes no payload file, so only the sidecar counts.
        stored_content_bytes=content_bytes if keep_full else 0,
    )
    try:
        if keep_full:
            quarantine_privacy.write_private_text(tmp_content_path, content)
        quarantine_privacy.write_private_text(tmp_meta_path, meta_json)
        if keep_full:
            os.replace(tmp_content_path, content_path)
            quarantine_privacy.restrict_to_owner(content_path, directory=False)
        os.replace(tmp_meta_path, meta_path)
        quarantine_privacy.restrict_to_owner(meta_path, directory=False)
        quarantine_limits.enforce_quarantine_limits(
            root,
            layout_subdirs=_ALLOWED_QUARANTINE_LAYOUTS,
            protected_pair=(qdir, qid),
        )
    except Exception:
        for leftover in (tmp_content_path, tmp_meta_path, content_path, meta_path):
            try:
                quarantine_privacy.thorough_delete(leftover)
            except OSError:
                pass
        raise
    out = {
        "quarantine_id": qid,
        "storage": storage,
        "content_hmac": meta["content_hmac"],
    }
    # Kept for existing callers (registry fetch/merge and contribute address the
    # entry by path). Redacted entries point at the metadata sidecar, which holds
    # no payload. scp_list_quarantine never returns paths.
    out["path"] = str(content_path if keep_full else meta_path)
    return out


def list_quarantine() -> list[dict]:
    """List quarantine entries as ids and metadata. Never returns on-disk paths."""
    root = _quarantine_dir()
    if not root.exists():
        return []
    entries = []
    for pair_dir in _quarantine_pair_dirs():
        for meta_path in pair_dir.glob("*.json"):
            if meta_path.name.startswith("."):
                continue
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    continue
                qid = meta.get("quarantine_id") or meta_path.stem
                content_path = pair_dir / f"{meta_path.stem}.txt"
                if _legacy_full_record(meta, content_path):
                    storage = "legacy_full"
                else:
                    storage = meta.get("storage") or (
                        "full" if content_path.is_file() else "redacted"
                    )
                entry = {
                    "quarantine_id": qid,
                    "reason": meta.get("reason", ""),
                    "source": meta.get("source", ""),
                    "storage": storage,
                    "payload_retained": content_path.is_file(),
                }
                for key in ("content_hmac", "content_bytes", "tier", "matched_rules"):
                    if key in meta:
                        entry[key] = meta[key]
                # A preview stored earlier (or while opted in) is only returned while
                # previews are enabled, so turning them off also hides old ones.
                if "preview" in meta and quarantine_privacy.previews_enabled():
                    entry["preview"] = meta["preview"]
                if pair_dir != root:
                    entry["layout"] = pair_dir.name
                entries.append(entry)
            except (json.JSONDecodeError, OSError):
                continue
    return entries


def _delete_pair(pair_dir: Path, qid: str) -> None:
    for suffix in ("txt", "json"):
        quarantine_privacy.thorough_delete(pair_dir / f"{qid}.{suffix}")


def purge_quarantine(quarantine_id: str | None = None, older_than_days: int | None = None) -> dict:
    root = _quarantine_dir()
    if not root.exists():
        return {"purged": 0, "ids": []}
    if quarantine_id is not None and not _QUARANTINE_ID_RE.match(quarantine_id):
        raise ValueError("quarantine_id must be UUID-like")
    cutoff = time.time() - (older_than_days * 86400) if older_than_days else None
    purged = []
    if quarantine_id:
        for pair_dir in _quarantine_pair_dirs():
            meta_path = pair_dir / f"{quarantine_id}.json"
            content_path = pair_dir / f"{quarantine_id}.txt"
            if not (meta_path.exists() or content_path.exists()):
                continue
            if cutoff:
                mtime = meta_path.stat().st_mtime if meta_path.exists() else content_path.stat().st_mtime
                if mtime >= cutoff:
                    continue
            _delete_pair(pair_dir, quarantine_id)
            purged.append(quarantine_id)
            break
    else:
        for pair_dir in _quarantine_pair_dirs():
            for meta_path in list(pair_dir.glob("*.json")):
                qid = meta_path.stem
                if qid.startswith("."):
                    continue
                if cutoff:
                    try:
                        if meta_path.stat().st_mtime >= cutoff:
                            continue
                    except OSError:
                        continue
                _delete_pair(pair_dir, qid)
                purged.append(qid)
    return {"purged": len(purged), "ids": purged}


def mask_secrets(content: str) -> dict:
    scp_limits.assert_within_limit(content, what="mask_secrets content")
    masked = mask_secrets_mod.mask(content)
    count = masked.count("[REDACTED]") + masked.count("[EMAIL_REDACTED]")
    return {"masked": masked, "redacted_count": count}


def get_policy_provenance(registry_path: Path | None = None) -> dict:
    """Version and optional threat-registry fingerprint for agent-visible policy provenance."""
    out: dict = {
        "scp_mcp_version": "unknown",
        "scp_module_path": str(Path(__file__).resolve()),
    }
    try:
        out["scp_mcp_version"] = importlib.metadata.version("scp-mcp")
    except importlib.metadata.PackageNotFoundError:
        pass
    if registry_path is not None and registry_path.is_file():
        try:
            raw = registry_path.read_bytes()
            out["registry_path"] = str(registry_path.resolve())
            out["registry_sha256_16"] = hashlib.sha256(raw).hexdigest()[:16]
            out["registry_size_bytes"] = len(raw)
        except OSError:
            out["registry_error"] = "unreadable"
    return out


def run_pipeline(content: str, sink: str, options: dict | None = None) -> dict:
    options = options or {}
    steps: list[dict] = []
    report = inspect(content, context=sink)
    tier = report.get("tier", "clean")
    risk_score = report.get("risk_score", 0.0)
    steps.append(
        {
            "name": "inspect",
            "ok": True,
            "detail": {"tier": tier},
        }
    )

    semantic_enabled = options.get("semantic_judge") or os.environ.get("SCP_SEMANTIC_JUDGE") == "1"
    if tier == "clean" and sink in ("handoff", "state") and semantic_enabled:
        judge_result = scp_semantic_judge.judge(content, sink)
        report["semantic_judge"] = judge_result
        steps.append(
            {
                "name": "semantic_judge",
                "ok": True,
                "detail": {"suspicious": bool(judge_result.get("suspicious"))},
            }
        )
        if judge_result.get("suspicious"):
            tier = "reversal"
            risk_score = 0.7
            report["tier"] = tier
            report["risk_score"] = risk_score

    if tier == "injection":
        blocked = True
        if options.get("quarantine_on_block"):
            try:
                q = quarantine(content, reason="injection", source=sink)
            except (OSError, ValueError) as exc:
                report["quarantine_error"] = str(exc)
                steps.append(
                    {
                        "name": "quarantine",
                        "ok": False,
                        "detail": str(exc),
                    }
                )
            else:
                report["quarantine_id"] = q.get("quarantine_id")
                steps.append(
                    {
                        "name": "quarantine",
                        "ok": True,
                        "detail": {"quarantine_id": q.get("quarantine_id")},
                    }
                )
        else:
            steps.append(
                {
                    "name": "quarantine",
                    "ok": False,
                    "detail": "skipped",
                }
            )
        steps.append(
            {
                "name": "contain",
                "ok": False,
                "detail": "skipped_injection_blocked",
            }
        )
        return {"result": None, "blocked": blocked, "report": report, "steps": steps}

    if tier == "reversal":
        san = sanitize(content, mode="strip_unicode")
        content = san["sanitized"]
        report["sanitized"] = True
        steps.append(
            {
                "name": "sanitize",
                "ok": True,
                "detail": {"changes": san["changes"]},
            }
        )

    wrapper = options.get("wrapper", "markdown_fence")
    contained = contain(content, wrapper=wrapper)
    steps.append(
        {
            "name": "contain",
            "ok": True,
            "detail": {"wrapper": wrapper},
        }
    )
    return {"result": contained, "blocked": False, "report": report, "steps": steps}
