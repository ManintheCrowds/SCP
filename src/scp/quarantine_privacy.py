# PURPOSE: Redacted-quarantine helpers - owner-only storage, local HMAC key, masked previews,
# and best-effort thorough deletion.
# DEPENDENCIES: stdlib only (hmac, secrets, stat, subprocess for Windows icacls).
# MODIFICATION NOTES: Added for redacted quarantine (default keeps no raw payload).

from __future__ import annotations

import getpass
import hmac
import json
import os
import re
import secrets
import stat
import subprocess
from hashlib import sha256
from pathlib import Path

IS_WINDOWS = os.name == "nt"

KEY_FILENAME = ".scp_quarantine_hmac.key"
KEY_BYTES = 32
_KEY_ENV = "SCP_QUARANTINE_HMAC_KEY_FILE"
_RETAIN_FULL_ENV = "SCP_QUARANTINE_RETAIN_FULL"
_PREVIEW_ENV = "SCP_QUARANTINE_PREVIEW_CHARS"
_PREVIEWS_ENV = "SCP_QUARANTINE_PREVIEWS"
_DEFAULT_PREVIEW_CHARS = 64
_HARD_MAX_PREVIEW_CHARS = 256
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_QUARANTINE_ID_RE = re.compile(r"^[a-f0-9-]{1,36}$")

# Well-known SIDs: LocalSystem and Builtin Administrators (same convention as OpenSSH on Windows).
_SYSTEM_SID = "*S-1-5-18"
_ADMINS_SID = "*S-1-5-32-544"


def retain_full_payload() -> bool:
    """Full payload retention is opt-in only (SCP_QUARANTINE_RETAIN_FULL=1)."""
    return (os.environ.get(_RETAIN_FULL_ENV) or "").strip().lower() in _TRUTHY


def preview_chars() -> int:
    raw = (os.environ.get(_PREVIEW_ENV) or "").strip()
    if not raw:
        return _DEFAULT_PREVIEW_CHARS
    try:
        n = int(raw)
    except ValueError:
        return _DEFAULT_PREVIEW_CHARS
    if n < 0:
        return _DEFAULT_PREVIEW_CHARS
    return min(n, _HARD_MAX_PREVIEW_CHARS)


# --- owner-only permissions -------------------------------------------------


def _windows_user() -> str:
    domain = os.environ.get("USERDOMAIN") or ""
    user = os.environ.get("USERNAME") or getpass.getuser()
    return f"{domain}\\{user}" if domain else user


def windows_acl_args(path: Path, *, directory: bool) -> list[str]:
    """icacls arguments that drop inherited ACEs and grant only the owner, SYSTEM, Administrators."""
    inherit = "(OI)(CI)" if directory else ""
    user = _windows_user()
    return [
        "icacls",
        str(path),
        "/inheritance:r",
        "/grant:r",
        f"{user}:{inherit}F",
        "/grant:r",
        f"{_SYSTEM_SID}:{inherit}F",
        "/grant:r",
        f"{_ADMINS_SID}:{inherit}F",
    ]


def _run_icacls(args: list[str]) -> None:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        raise PermissionError("could not restrict quarantine permissions with icacls")


def restrict_to_owner(path: Path, *, directory: bool) -> None:
    """Make ``path`` owner-only: 0700/0600 on POSIX, owner-only ACL on Windows.

    Never follows a symlink. Raises on failure so callers fail closed instead of
    writing quarantine data into a location other users can read.
    """
    if path.is_symlink():
        raise ValueError("refusing to change permissions of a symlink")
    if IS_WINDOWS:
        _run_icacls(windows_acl_args(path, directory=directory))
        return
    os.chmod(path, 0o700 if directory else 0o600)


def _check_private_dir(path: Path) -> None:
    if path.is_symlink():
        raise ValueError("quarantine directory must not be a symlink")
    if not path.is_dir():
        raise NotADirectoryError(f"quarantine path is not a directory: {path}")
    if IS_WINDOWS:
        raise PermissionError(
            "quarantine directory privacy cannot be verified; use a new dedicated directory"
        )
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise PermissionError(
            "quarantine directory is readable by others; use a dedicated 0700 directory"
        )


def _contains_quarantine_metadata(path: Path) -> bool:
    for meta_path in path.glob("*.json"):
        if meta_path.name.startswith(".") or meta_path.is_symlink():
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        if not isinstance(meta, dict):
            continue
        qid = meta.get("quarantine_id")
        if isinstance(qid, str) and qid == meta_path.stem and _QUARANTINE_ID_RE.match(qid):
            return True
    return False


def _ensure_existing_private_dir(path: Path) -> None:
    try:
        _check_private_dir(path)
        return
    except PermissionError:
        if not _contains_quarantine_metadata(path):
            raise
    restrict_to_owner(path, directory=True)


def ensure_private_dir(path: Path) -> None:
    if path.is_symlink():
        raise ValueError("quarantine directory must not be a symlink")
    if path.exists():
        _ensure_existing_private_dir(path)
        return
    try:
        path.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        _ensure_existing_private_dir(path)
        return
    restrict_to_owner(path, directory=True)


def write_private_text(path: Path, text: str) -> None:
    """Create path exclusively, owner-only, and write text.

    Uses Path.write_text so existing write-failure rollback and tests that
    inject write errors keep working. On POSIX the new file is chmod 0600 right
    after creation; on Windows the owner-only ACL is applied right after the write.
    """
    if path.exists() or path.is_symlink():
        raise FileExistsError(f"refusing to overwrite existing file: {path.name}")
    try:
        path.write_text(text, encoding="utf-8", errors="replace")
        if not IS_WINDOWS:
            os.chmod(path, 0o600)
        else:
            restrict_to_owner(path, directory=False)
    except BaseException:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


# --- local HMAC key -----------------------------------------------------------


def key_path(root: Path) -> Path:
    env = (os.environ.get(_KEY_ENV) or "").strip()
    if env:
        return Path(env)
    # Beside the quarantine folder, not inside it, so purge, listing and quota never touch it.
    return root.parent / f".{root.name}{KEY_FILENAME}"


def _check_key_file(path: Path) -> None:
    if path.is_symlink():
        raise ValueError("quarantine HMAC key file must not be a symlink")
    if not IS_WINDOWS and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise PermissionError(
            "quarantine HMAC key file is readable by others; restrict it to 0600"
        )


def load_or_create_key(root: Path) -> bytes:
    """Return the local HMAC key, creating it owner-only on first use. Never logs the key."""
    path = key_path(root)
    if path.exists() or path.is_symlink():
        _check_key_file(path)
        key = path.read_bytes()
        if len(key) < KEY_BYTES:
            raise ValueError("quarantine HMAC key file is too short")
        return key
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(KEY_BYTES)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        _check_key_file(path)
        return path.read_bytes()
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    if IS_WINDOWS:
        restrict_to_owner(path, directory=False)
    return key


def keyed_hash(key: bytes, content: str) -> str:
    digest = hmac.new(key, content.encode("utf-8", errors="replace"), sha256).hexdigest()
    return f"hmac-sha256:{digest}"


# --- previews -----------------------------------------------------------------


def previews_enabled() -> bool:
    """Free-text previews are opt-in (SCP_QUARANTINE_PREVIEWS=1/true/yes/on).

    Off by default: records, scp_list_quarantine and the encounter log carry
    metadata only (tier, rule names, size, keyed hash), never content text.
    Secret masking is best effort and cannot recognise every credential format,
    so a preview can still expose a secret. Even when enabled, previews of
    content SCP flags stay withheld.
    """
    return os.environ.get(_PREVIEWS_ENV, "").strip().lower() in _TRUTHY


def _strip_format_chars(text: str) -> str:
    import unicodedata

    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


PREVIEW_WITHHELD = "[REDACTED: preview withheld, {tier} content]"


def preview_tier(content: str, tier: str | None = None) -> str:
    """Tier that decides whether a free-text preview may be stored.

    tier is the caller's classify tier when it already has one. Clean content is
    also run through the structural checks, the same ones inspect uses. Any error
    counts as "unknown", which withholds the preview (fail closed).
    """
    from . import sanitize_input
    from . import scp_structural

    try:
        if tier is None:
            tier = str((sanitize_input.classify(content) or {}).get("tier", "unknown"))
        if tier == "clean" and scp_structural.run_all(content).get("anomalies"):
            tier = "reversal"
    except Exception:
        return "unknown"
    return tier


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def redact_phrase_spans(text: str, findings: list[tuple[int, str]]) -> str:
    """Replace each detected phrase with one [REDACTED], merging overlapping or nested hits.

    Replacing hits one by one at offsets taken from the original text garbles the
    output and can leave original characters behind, so overlapping and adjacent
    spans are merged first and each merged span is replaced once.
    """
    spans = [(pos, pos + len(phrase)) for pos, phrase in findings if phrase]
    out: list[str] = []
    last = 0
    for start, end in _merge_spans(spans):
        out.append(text[last:start])
        out.append("[REDACTED]")
        last = end
    out.append(text[last:])
    return "".join(out)


def masked_preview(content: str, limit: int | None = None, *, tier: str | None = None) -> str:
    """Short preview of clean content: secrets masked, phrases redacted, truncated.

    Content that SCP flags (any tier other than clean, including structural
    anomalies and classifier errors) gets no free-text preview at all, only a
    fixed marker naming the tier. Category names, size and the keyed hash stay in
    the record. This keeps disguised or encoded injection text (zero-width
    characters, HTML entities, URL or base64 encoding, tool poisoning, path
    traversal) out of the record, scp_list_quarantine and the encounter log,
    instead of trying to blank every disguise.
    """
    from . import mask_secrets
    from . import sanitize_input

    if limit is None:
        limit = preview_chars()
    effective = preview_tier(content, tier)
    if effective != "clean":
        return PREVIEW_WITHHELD.format(tier=effective)
    # Drop zero-width and other format characters first, so a token split with them
    # is still one token when the secret patterns run.
    text = _strip_format_chars(content)
    text = mask_secrets.mask(text)
    findings = sanitize_input.scan_override_phrases(text) + sanitize_input.scan_reversal_phrases(text)
    text = redact_phrase_spans(text, findings)
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(text.split())
    if len(text) > limit:
        return text[:limit] + "..."
    return text


# --- thorough deletion --------------------------------------------------------


def thorough_delete(path: Path) -> None:
    """Best-effort overwrite, truncate, then unlink.

    Overwrites the file's current bytes with zeros and truncates it before the
    unlink so the payload is not left intact in the directory entry's blocks.
    This is best effort only: SSDs (wear levelling, over-provisioning),
    copy-on-write filesystems, snapshots, journals and backups can keep copies
    that no in-place overwrite reaches. It is not a guarantee of secure erasure.
    Symlinks are unlinked without touching their target.
    """
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISREG(st.st_mode) and st.st_size > 0:
        try:
            flags = os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags)
            try:
                remaining = st.st_size
                chunk = b"\x00" * min(remaining, 65536)
                while remaining > 0:
                    written = os.write(fd, chunk[: min(len(chunk), remaining)])
                    if written <= 0:
                        break
                    remaining -= written
                os.fsync(fd)
                os.ftruncate(fd, 0)
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            # Read-only or locked file: still try the unlink below.
            pass
    path.unlink(missing_ok=True)

