# PURPOSE: Canary files and honeytokens - generate inert decoy credentials and detect them.
# GUARDRAIL: Canaries are synthetic markers, never working credentials. Logs record only canary ids.

"""Canary files and honeytokens for SCP.

Canary format (documented in docs/CANARIES.md)::

    mitc-canary-<id>-<w1>-<w2>-...-<w12>

* "mitc-canary-" is the distinctive prefix.
* <id> is 8 lowercase hex characters; the canary id is "cnry-<id>".
* the tail is 12 words drawn from a fixed 32-word list (5 bits each, 60 bits
  of CSPRNG entropy). Words keep the string obviously synthetic, so generic
  secret scanners do not treat it as a key, and it matches no provider format.

Registry format 2 maps canary id -> HMAC-SHA256(key, canary) where the key is
a per-install random 32-byte key kept in a separate owner-only key file. The
registry never stores the plaintext canary, and an unkeyed SHA-256 is no longer
used: without the key file an attacker who holds the registry cannot test
guesses offline, and with it they still face 2^60 guesses per canary.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import codecs
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import stat
import sys
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

CANARY_PREFIX = "mitc-canary-"
# 32 words, none a prefix of another, so a tail tokenizes one way only.
CANARY_WORDS: tuple[str, ...] = (
    "decoy", "canary", "inert", "sample", "notreal", "example", "honeytoken", "tripwire",
    "unused", "dummy", "mock", "stub", "fixture", "synthetic", "harmless", "bogus",
    "phony", "sentinel", "marker", "beacon", "lure", "bait", "fake", "null",
    "void", "blank", "filler", "spare", "ghost", "shadow", "echo", "inactive",
)
_TAIL_WORDS = 12
_ID_HEX = 8

_WORD_ALT = "|".join(sorted(CANARY_WORDS, key=len, reverse=True))
CANARY_RE = re.compile(
    r"(?<![a-z0-9-])"
    + re.escape(CANARY_PREFIX)
    + r"([0-9a-f]{" + str(_ID_HEX) + r"})"
    + r"((?:-(?:" + _WORD_ALT + r")){" + str(_TAIL_WORDS) + r"})"
    + r"(?![a-z0-9-])",
    re.IGNORECASE,
)
# Detection pattern without boundary lookarounds. Collapsing whitespace glues
# a split canary to the word before or after it ("token is <a> <b> was"), which
# the bounded CANARY_RE rejects. Only registered keyed hashes count as hits, so
# dropping the boundaries cannot add false positives from unregistered text.
CANARY_SCAN_RE = re.compile(
    re.escape(CANARY_PREFIX)
    + r"[0-9a-f]{" + str(_ID_HEX) + r"}"
    + r"(?:-(?:" + _WORD_ALT + r")){" + str(_TAIL_WORDS) + r"}",
    re.IGNORECASE,
)
# Any canary-shaped string, registered or not; used to keep strings out of logs.
CANARY_SHAPED_RE = re.compile(
    re.escape(CANARY_PREFIX) + r"[0-9a-f]{" + str(_ID_HEX) + r"}(?:-[a-z]+)+",
    re.IGNORECASE,
)

REGISTRY_ENV = "SCP_CANARY_REGISTRY"
# Policy: a hit is flagged (critical alert) and not blocked unless this is "1".
BLOCK_ENV = "SCP_CANARY_BLOCK"
# Human override for opted-in blocking: comma-separated canary ids an operator
# has acknowledged (e.g. a known backup job). Hits stay alerted, not blocked.
ALLOW_ENV = "SCP_CANARY_ALLOW"
ALERT_LOG_ENV = "SCP_CANARY_ALERT_LOG"
ALERT_LOG_NAME = "canary_alerts.jsonl"
KEY_ENV = "SCP_CANARY_KEY_FILE"
REGISTRY_VERSION = 2
REGISTRY_HASH = "hmac-sha256"
KEY_FILE_NAME = "canary.key"
_KEY_BYTES = 32
_MAX_REGISTRY_BYTES = 1_048_576
_MAX_SCAN_CHARS = 2_000_000

TEMPLATES = ("env-bak", "credentials-backup", "aws-credentials")
_TEMPLATE_FILES = {
    "env-bak": ".env.bak",
    "credentials-backup": "credentials-backup.txt",
    "aws-credentials": "aws-credentials-backup",
}


def canary_id_for(id_hex: str) -> str:
    return "cnry-" + id_hex.lower()


def mac_canary(key: bytes, value: str) -> str:
    """Keyed hash stored in the registry: HMAC-SHA256(key, lowercased canary)."""
    return hmac.new(key, value.lower().encode("utf-8"), hashlib.sha256).hexdigest()


def key_id_for(key: bytes) -> str:
    """Public fingerprint of the key, so a registry/key mismatch is detectable."""
    return hmac.new(key, b"scp-canary-key-id", hashlib.sha256).hexdigest()[:16]


def new_canary() -> tuple[str, str]:
    """Return (canary_id, canary_string)."""
    id_hex = secrets.token_hex(_ID_HEX // 2)
    tail = "-".join(secrets.choice(CANARY_WORDS) for _ in range(_TAIL_WORDS))
    return canary_id_for(id_hex), f"{CANARY_PREFIX}{id_hex}-{tail}"


def default_registry_path() -> Path:
    env = os.environ.get(REGISTRY_ENV)
    if env:
        return Path(env)
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")))
        return base / "scp" / "canary_registry.json"
    base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "scp" / "canary_registry.json"


def default_key_path(registry: Path | None = None) -> Path:
    env = os.environ.get(KEY_ENV)
    if env:
        return Path(env)
    return (registry or default_registry_path()).parent / KEY_FILE_NAME


def _restrict_owner_only(path: Path, *, directory: bool = False) -> None:
    """Best-effort owner-only permissions (POSIX mode; Windows chmod is limited)."""
    try:
        os.chmod(path, 0o700 if directory else 0o600)
    except OSError:
        pass


def _inside_git_worktree(path: Path) -> bool:
    for parent in [path] + list(path.parents):
        if (parent / ".git").exists():
            return True
    return False


def _unsafe_file(st: os.stat_result, *, private: bool) -> str | None:
    """Return a problem name for a file we are about to trust, or None."""
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    if not stat.S_ISREG(st.st_mode):
        return "not_regular_file"
    if os.name != "nt":
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            return "not_owner"
        if st.st_mode & (0o077 if private else 0o022):
            return "unsafe_permissions"
    return None


class CanaryKeyError(ValueError):
    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status = status


def read_key(path: Path) -> bytes:
    """Read and validate the per-install HMAC key. Raises CanaryKeyError."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise CanaryKeyError("key_missing", f"canary key file not found: {path}")
    except OSError as e:
        raise CanaryKeyError("key_unreadable", f"canary key file unreadable: {e}")
    problem = _unsafe_file(st, private=True)
    if problem:
        raise CanaryKeyError("key_" + problem, f"refusing canary key file ({problem}): {path}")
    try:
        text = path.read_text(encoding="ascii").strip()
        key = bytes.fromhex(text)
    except (OSError, ValueError):
        raise CanaryKeyError("key_corrupt", f"canary key file is not valid hex: {path}")
    if len(key) != _KEY_BYTES:
        raise CanaryKeyError("key_corrupt", f"canary key file has the wrong length: {path}")
    return key


def ensure_key(path: Path) -> bytes:
    """Return the key at path, creating a new random owner-only key if absent."""
    if os.path.lexists(path):
        return read_key(path)
    path = Path(os.path.abspath(path))
    if _inside_git_worktree(path.parent):
        raise ValueError("refusing to create the canary key inside a git work tree")
    path.parent.mkdir(parents=True, exist_ok=True)
    _restrict_owner_only(path.parent, directory=True)
    key = secrets.token_bytes(_KEY_BYTES)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(key.hex() + "\n")
    _restrict_owner_only(path)
    return key


@dataclass
class CanaryRegistry:
    """Loaded registry: {mac: canary_id} plus the key, and a load status."""

    path: Path
    status: str = "ok"
    detail: str = ""
    key: bytes | None = None
    macs: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def ids(self) -> list[str]:
        return sorted(set(self.macs.values()))

    def __bool__(self) -> bool:
        return self.ok and bool(self.macs) and self.key is not None


def load_registry(path: Path | None = None, key_path: Path | None = None) -> CanaryRegistry:
    """Load the registry and its key. Never raises; problems land in .status."""
    p = Path(path) if path else default_registry_path()
    reg = CanaryRegistry(path=p)

    def bad(status: str, detail: str) -> CanaryRegistry:
        reg.status, reg.detail, reg.macs, reg.key = status, detail, {}, None
        return reg

    try:
        st = os.lstat(p)
    except FileNotFoundError:
        if path is None and not os.environ.get(REGISTRY_ENV) and not os.path.lexists(default_key_path(p)):
            # Canaries were never set up here (no registry override, no key):
            # nothing to report on every inspect. "check" still exits non-zero.
            return bad("not_configured", f"no canary registry configured at {p}")
        return bad("missing", f"canary registry not found: {p}")
    except OSError as e:
        return bad("unreadable", f"canary registry unreadable: {e}")
    problem = _unsafe_file(st, private=False)
    if problem:
        return bad(problem, f"refusing canary registry ({problem}): {p}")
    if st.st_size > _MAX_REGISTRY_BYTES:
        return bad("oversize", f"canary registry is larger than {_MAX_REGISTRY_BYTES} bytes: {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return bad("corrupt", f"canary registry is not valid JSON: {p}")
    if not isinstance(data, dict) or not isinstance(data.get("canaries"), list):
        return bad("corrupt", f"canary registry has the wrong shape: {p}")
    if data.get("version") != REGISTRY_VERSION or data.get("hash") != REGISTRY_HASH:
        return bad(
            "unsupported_version",
            f"canary registry format {data.get('version')!r} is not supported (need {REGISTRY_VERSION}, "
            f"{REGISTRY_HASH}); format 1 used an unkeyed SHA-256. Move the old registry aside and "
            f"regenerate decoys with: python -m scp.canary generate",
        )
    try:
        key = read_key(key_path or default_key_path(p))
    except CanaryKeyError as e:
        return bad(e.status, str(e))
    if not hmac.compare_digest(str(data.get("key_id", "")), key_id_for(key)):
        return bad("key_mismatch", f"canary key does not match the registry's key_id: {p}")
    for e in data["canaries"]:
        if not isinstance(e, dict):
            continue
        cid, mac = e.get("id"), e.get("mac")
        if (
            isinstance(cid, str)
            and isinstance(mac, str)
            and re.fullmatch(r"cnry-[0-9a-f]{8}", cid)
            and re.fullmatch(r"[0-9a-f]{64}", mac)
        ):
            reg.macs[mac] = cid
    reg.key = key
    if not reg.macs:
        return bad("empty", f"canary registry has no valid entries: {p}")
    return reg


def _read_registry_doc(path: Path, key: bytes) -> dict:
    if os.path.lexists(path):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ValueError("existing canary registry is unreadable or invalid")
        if not (isinstance(data, dict) and isinstance(data.get("canaries"), list)):
            raise ValueError("existing canary registry is unreadable or invalid")
        if data.get("version") != REGISTRY_VERSION or data.get("hash") != REGISTRY_HASH:
            raise ValueError(
                "existing canary registry uses an old format (unkeyed SHA-256); move it aside "
                "and regenerate decoys"
            )
        if data.get("key_id") != key_id_for(key):
            raise ValueError("existing canary registry was made with a different key file")
        return data
    return {"version": REGISTRY_VERSION, "hash": REGISTRY_HASH, "key_id": key_id_for(key), "canaries": []}


def register_canary(
    canary_id: str,
    value: str,
    label: str,
    path: Path | None = None,
    key_path: Path | None = None,
) -> Path:
    """Append {id, mac, label, created} to the registry. Plaintext is not stored."""
    p = path or default_registry_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    _restrict_owner_only(p.parent, directory=True)
    key = ensure_key(key_path or default_key_path(p))
    doc = _read_registry_doc(p, key)
    doc["canaries"].append(
        {
            "id": canary_id,
            "mac": mac_canary(key, value),
            "label": label[:64],
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    )
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    _restrict_owner_only(tmp)
    os.replace(tmp, p)
    _restrict_owner_only(p)
    return p


# Base64 for canary scans. SCP's shared decoder skips blobs over 120 chars,
# which drops a base64-wrapped canary with a short prefix ("password=" + canary).
_B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_MAX_B64_BLOBS = 200
_MAX_B64_BLOB_CHARS = 16_384


def _decode_base64_blobs(text: str) -> str:
    """Append the UTF-8 text of base64/base64url blobs (no 120-char cap)."""
    extras: list[str] = []
    for i, m in enumerate(_B64_BLOB_RE.finditer(text)):
        if i >= _MAX_B64_BLOBS:
            break
        blob = m.group(0).rstrip("=")
        if len(blob) > _MAX_B64_BLOB_CHARS or len(blob) % 4 == 1:
            continue
        blob = blob.replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(blob + "=" * ((4 - len(blob) % 4) % 4))
        except (binascii.Error, ValueError):
            continue
        decoded = raw.decode("utf-8", errors="ignore")
        if decoded:
            extras.append(decoded)
    return text + "\n" + "\n".join(extras) if extras else text


def _scan_variants(text: str) -> list[str]:
    variants = [text]
    decoded = _decode_base64_blobs(text)
    if decoded != text:
        variants.append(decoded)
    try:
        from . import sanitize_input

        prepared = sanitize_input._prepare_text_for_scan(text)
        if prepared != text:
            variants.append(prepared)
    except Exception:
        pass
    # Rejoin pieces split by whitespace, quotes or JSON/CSV punctuation.
    for v in list(variants):
        collapsed = re.sub(r"[\s\"'+,\\]+", "", v)
        if collapsed != v:
            variants.append(collapsed)
    return variants


def find_canaries(text: str, registry: CanaryRegistry | None = None) -> list[str]:
    """Return sorted canary ids of registered canaries present in text."""
    if not isinstance(text, str) or not text:
        return []
    reg = load_registry() if registry is None else registry
    if not reg:
        return []
    found: set[str] = set()
    for variant in _scan_variants(text[:_MAX_SCAN_CHARS]):
        for m in CANARY_SCAN_RE.finditer(variant):
            cid = reg.macs.get(mac_canary(reg.key, m.group(0)))
            if cid:
                found.add(cid)
    return sorted(found)


def redact_canaries(text: str) -> str:
    """Replace plain canary-shaped strings with a marker."""
    if not isinstance(text, str):
        return text
    return CANARY_SHAPED_RE.sub("[CANARY]", text)


# --- Redaction for durable logs: normalize first, then decide -------------

WITHHELD = "[excerpt withheld: possible canary]"
_PREFIX_SKELETON = re.sub(r"[^a-z0-9]", "", CANARY_PREFIX)  # "mitccanary"
_PREFIX_MARKERS = (
    _PREFIX_SKELETON,
    _PREFIX_SKELETON[::-1],
    codecs.encode(_PREFIX_SKELETON, "rot13"),
    CANARY_PREFIX.encode().hex(),
)
_WORD_RUN_RE = re.compile(r"(?:" + _WORD_ALT + r"){4,}")
# Common Cyrillic/Greek look-alikes of the Latin letters in the prefix.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "і": "i", "т": "t", "м": "m", "н": "h",
    "α": "a", "ο": "o", "ι": "i", "τ": "t", "ν": "v",
    "Α": "a", "Μ": "m", "Τ": "t", "Ι": "i", "Ν": "n",
})
_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})|%u([0-9a-fA-F]{4})")
_HEX_RUN_RE = re.compile(r"(?:[0-9a-fA-F]{2}[\s:]?){8,}")
_MAX_LOG_VARIANTS = 64


def _skeleton(text: str) -> str:
    t = unicodedata.normalize("NFKC", text).translate(_HOMOGLYPHS)
    t = unicodedata.normalize("NFKD", t.casefold())
    return re.sub(r"[^a-z0-9]", "", t)


def _unescape(text: str) -> str:
    return _ESCAPE_RE.sub(lambda m: chr(int(m.group(1) or m.group(2) or m.group(3), 16)), text)


def _hex_runs(text: str) -> str:
    out = []
    for m in list(_HEX_RUN_RE.finditer(text))[:_MAX_B64_BLOBS]:
        digits = re.sub(r"[^0-9a-fA-F]", "", m.group(0))
        try:
            out.append(bytes.fromhex(digits[: len(digits) // 2 * 2]).decode("utf-8", errors="ignore"))
        except ValueError:
            continue
    return "\n".join(out)


def _base64_any_offset(text: str) -> str:
    """Decode base64 blobs at each start offset, so unaligned encodings show."""
    out = []
    for i, m in enumerate(_B64_BLOB_RE.finditer(text)):
        if i >= _MAX_B64_BLOBS:
            break
        blob = m.group(0).rstrip("=").replace("-", "+").replace("_", "/")
        if len(blob) > _MAX_B64_BLOB_CHARS:
            continue
        for off in range(4):
            part = blob[off:]
            part = part[: len(part) // 4 * 4]
            try:
                out.append(base64.b64decode(part).decode("utf-8", errors="ignore"))
            except (binascii.Error, ValueError):
                continue
    return "\n".join(out)


def _log_variants(text: str) -> list[str]:
    seen = [text]
    frontier = [text]
    for _ in range(3):
        nxt = []
        for v in frontier:
            cands = [
                html.unescape(v),
                urllib.parse.unquote(v),
                _unescape(v),
                _hex_runs(v),
                _base64_any_offset(v),
            ]
            try:
                from . import sanitize_input

                cands.append(sanitize_input._prepare_text_for_scan(v))
            except Exception:
                pass
            for c in cands:
                if c and c not in seen and len(seen) < _MAX_LOG_VARIANTS:
                    seen.append(c)
                    nxt.append(c)
        frontier = nxt
        if not frontier:
            break
    return seen


def possible_canary(text: str, registry: CanaryRegistry | None = None) -> bool:
    """True when text may still hold a recoverable canary in any form.

    Checks registered hits, then decodes (HTML, URL, \\u/\\x escapes, hex,
    base64 at any offset, SCP's scan normalization) and looks in a letters-
    and-digits skeleton (NFKC, homoglyphs, zero-width and punctuation
    removed) for the canary prefix (plain, reversed, rot13, hex) or a run of
    four or more canary words with at least three different words.
    """
    if not isinstance(text, str) or not text:
        return False
    text = text[:_MAX_SCAN_CHARS]
    try:
        reg = load_registry() if registry is None else registry
        if reg and find_canaries(text, reg):
            return True
    except Exception:
        return True
    for v in _log_variants(text):
        sk = _skeleton(v)
        if any(marker in sk for marker in _PREFIX_MARKERS):
            return True
        for m in _WORD_RUN_RE.finditer(sk):
            words = re.findall(_WORD_ALT, m.group(0))
            if len(set(words)) >= 3:
                return True
    return False


def redact_for_log(text: str) -> str:
    """Redact canaries for durable logs and storage.

    Plain canary-shaped strings become [CANARY]. If any trace of a possible
    canary remains in any decoded or normalized form, the whole excerpt is
    withheld rather than guessed at.
    """
    if not isinstance(text, str):
        return text
    redacted = redact_canaries(text)
    if possible_canary(redacted):
        return WITHHELD
    return redacted


def restrict_quarantine_pair(content_path: str | None) -> None:
    """Set a quarantine payload and its .json metadata to 0600 (best effort)."""
    if not content_path:
        return
    path = Path(content_path)
    for p in (path, path.with_suffix(".json")):
        if p.is_file() and not p.is_symlink():
            _restrict_owner_only(p)


def block_enabled() -> bool:
    """Blocking on a canary hit is opt-in: SCP_CANARY_BLOCK=1. Default is flag only."""
    return os.environ.get(BLOCK_ENV, "").strip() == "1"


def allowed_ids() -> set[str]:
    """Operator-acknowledged canary ids from SCP_CANARY_ALLOW (comma-separated)."""
    raw = os.environ.get(ALLOW_ENV, "")
    return {x.strip().lower() for x in raw.split(",") if re.fullmatch(r"cnry-[0-9a-f]{8}", x.strip().lower())}


def default_alert_log_path(registry: Path | None = None) -> Path:
    env = os.environ.get(ALERT_LOG_ENV)
    if env:
        return Path(env)
    return (registry or default_registry_path()).parent / ALERT_LOG_NAME


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def emit_alert(record: dict, registry: Path | None = None) -> None:
    """Raise an operator alert: one stderr line plus a 0600 JSONL record.

    Records hold canary ids and statuses only, never canary strings. Never raises.
    """
    line = json.dumps(record, sort_keys=True)
    try:
        print("SCP canary alert: " + line, file=sys.stderr, flush=True)
    except Exception:
        pass
    try:
        p = default_alert_log_path(registry)
        if not p.parent.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            _restrict_owner_only(p.parent, directory=True)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(p), flags, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


_HEALTH_REPORTED: set[tuple[str, str]] = set()


def report_registry_health(reg: CanaryRegistry) -> bool:
    """Make a disabled detector loud. Returns True when detection is unavailable.

    A missing, empty, corrupt, oversized, unsafe or mismatched registry (or key)
    used to return an empty map and switch detection off silently. Now each
    distinct problem raises one operator alert per process (stderr plus the
    alert log). "not_configured" (never set up) stays quiet here.
    """
    if reg.ok:
        return False
    if reg.status == "not_configured":
        return True
    marker = (str(reg.path), reg.status)
    if marker not in _HEALTH_REPORTED:
        _HEALTH_REPORTED.add(marker)
        emit_alert(
            {
                "event": "canary_detection_unavailable",
                "severity": "critical",
                "status": reg.status,
                "detail": reg.detail,
                "timestamp": _utc_now(),
            },
            reg.path,
        )
    return True


def check_content(result: dict, content: str, context: str | None = None) -> dict:
    """Annotate an inspect result when content contains a registered canary.

    Adds only canary ids, never the canary string. Policy (Andre, Dec 14 2026):
    flag by default - record canary_touched at critical severity and raise an
    operator alert, without blocking or changing the tier. Blocking is opt-in
    with SCP_CANARY_BLOCK=1, which raises the tier to "injection" so
    run_pipeline blocks and validate_output reports unsafe. An operator can
    release specific ids with SCP_CANARY_ALLOW (action "allowed", still alerted).
    """
    try:
        reg = load_registry()
        if report_registry_health(reg):
            return result
        ids = find_canaries(content, reg)
    except Exception:
        return result
    if not ids:
        return result
    action = "flag"
    if block_enabled():
        # Human override: ids an operator acknowledged are alerted but not blocked.
        action = "allowed" if set(ids) <= allowed_ids() else "block"
    result["canary"] = {"touched": True, "canary_ids": ids, "severity": "critical", "action": action}
    findings = result.setdefault("findings", {})
    if isinstance(findings, dict):
        findings["canary_touched"] = list(ids)
    cats = result.setdefault("categories", [])
    if isinstance(cats, list) and "canary_touched" not in cats:
        cats.append("canary_touched")
    result["severity"] = "critical"
    if action == "block":
        result["tier"] = "injection"
        try:
            result["risk_score"] = max(float(result.get("risk_score", 0.0) or 0.0), 1.0)
        except (TypeError, ValueError):
            result["risk_score"] = 1.0
    emit_alert(
        {
            "event": "canary_touched",
            "severity": "critical",
            "canary_ids": ids,
            "action": action,
            "context": context or "",
            "timestamp": _utc_now(),
        },
        reg.path,
    )
    return result


def render_decoy(template: str, value: str) -> str:
    note = (
        "# Synthetic decoy credential (canary). Not a working credential.\n"
        "# Any use of this value is reported as a decoy touch.\n"
    )
    if template == "env-bak":
        return note + f"APP_ENV=production\nSERVICE_API_KEY={value}\nSERVICE_API_SECRET={value}\n"
    if template == "credentials-backup":
        return note.replace("#", ";") + f"username=svc-backup\npassword={value}\n"
    if template == "aws-credentials":
        return note + f"[default]\naws_access_key_id={value}\naws_secret_access_key={value}\n"
    raise ValueError(f"unknown template: {template}")


def generate_decoy(
    out_dir: Path,
    template: str = "env-bak",
    label: str = "",
    registry: Path | None = None,
    allow_git: bool = False,
    key_path: Path | None = None,
) -> dict:
    if template not in TEMPLATES:
        raise ValueError(f"template must be one of {', '.join(TEMPLATES)}")
    out_dir = out_dir.resolve()
    if not allow_git and _inside_git_worktree(out_dir):
        raise ValueError("refusing to write a decoy inside a git work tree (use --allow-git to override)")
    out_dir.mkdir(parents=True, exist_ok=True)
    _restrict_owner_only(out_dir, directory=True)
    target = out_dir / _TEMPLATE_FILES[template]
    if target.exists():
        raise ValueError(f"refusing to overwrite existing file: {target.name}")
    cid, value = new_canary()
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(render_decoy(template, value))
    _restrict_owner_only(target)
    reg = register_canary(cid, value, label or template, registry, key_path)
    return {"canary_id": cid, "file": str(target), "registry": str(reg)}


EXIT_REGISTRY_UNAVAILABLE = 3


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scp.canary", description="Canary decoy files for SCP.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="write a decoy credential file and register its keyed canary hash")
    g.add_argument("--dir", required=True, help="directory to place the decoy in (outside git work trees)")
    g.add_argument("--template", choices=TEMPLATES, default="env-bak")
    g.add_argument("--label", default="")
    g.add_argument("--registry", default=None)
    g.add_argument("--key-file", default=None)
    g.add_argument("--allow-git", action="store_true")
    c = sub.add_parser("check", help="report canary ids found in a file ('-' for stdin)")
    c.add_argument("file")
    c.add_argument("--registry", default=None)
    c.add_argument("--key-file", default=None)
    ls = sub.add_parser("list", help="list registered canary ids (no canary strings)")
    ls.add_argument("--registry", default=None)
    ls.add_argument("--key-file", default=None)
    a = parser.parse_args(argv)
    reg = Path(a.registry) if a.registry else None
    key = Path(a.key_file) if a.key_file else None
    try:
        if a.cmd == "generate":
            out = generate_decoy(Path(a.dir), a.template, a.label, reg, a.allow_git, key)
        else:
            loaded = load_registry(reg, key)
            if not loaded.ok:
                # Never report "no canary" when detection could not run.
                report_registry_health(loaded)
                print(
                    json.dumps({"error": loaded.detail, "registry_status": loaded.status}),
                    file=sys.stderr,
                )
                return EXIT_REGISTRY_UNAVAILABLE
            if a.cmd == "check":
                text = sys.stdin.read() if a.file == "-" else Path(a.file).read_text(encoding="utf-8", errors="replace")
                ids = find_canaries(text, loaded)
                out = {"canary_touched": bool(ids), "canary_ids": ids}
            else:
                out = {"canary_ids": loaded.ids()}
    except (OSError, ValueError) as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        return 1
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
