#!/usr/bin/env python3
# PURPOSE: Scan a tree with the installed masker.
# CI runs this file from the base revision so a pull request cannot approve
# itself by replacing the checker.

from __future__ import annotations

import hashlib
import os
import stat
import sys
from pathlib import Path

from scp import mask_secrets

_SKIP_PARTS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "build",
    "dist",
}

# Trees the checker used to skip. Source modules stay out of the scan
# because assignment patterns also match ordinary `key = name` code; Markdown
# is scanned anywhere because gitleaks intentionally allowlists documentation.
_CHECK_PARTS = frozenset({"docs", "fixtures", "tests", ".cursor"})


def _skipped(path: Path, root: Path) -> bool:
    parts = path.relative_to(root).parts
    if ".git" in parts or "__pycache__" in parts:
        return True
    # A checked tree wins over build, dist, node_modules, .venv, and egg-info.
    if any(part in _CHECK_PARTS for part in parts):
        return False
    if any(part in _SKIP_PARTS for part in parts):
        return True
    return any(part.endswith(".egg-info") for part in parts)


def iter_targets(root: Path) -> list[Path]:
    """Handoff and state files. Source modules are left to gitleaks.

    The assignment patterns also match ordinary `key = name` code, so a
    whole-tree scan would fail on this repository.
    """
    chosen: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file() or _skipped(path, root):
            continue
        rel_parts = path.relative_to(root).parts
        name = path.name.lower()
        in_checked_tree = any(part in _CHECK_PARTS for part in rel_parts)
        in_state = "state" in rel_parts
        if (
            name.startswith(".env")
            or name.endswith(".md")
            or name in {"handoff.txt"}
            or in_state
            or in_checked_tree
        ):
            chosen.append(path)
    return chosen


def _allowlist_path() -> Path:
    override = os.environ.get("SCP_MASK_ALLOWLIST")
    if override:
        return Path(override)
    return Path(__file__).resolve().parent / "mask_check_allow.txt"


def _line_digest(line: str) -> str:
    body = line[:-1] if line.endswith("\n") else line
    if body.endswith("\r"):
        body = body[:-1]
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _load_allowlist() -> dict[tuple[str, str], int]:
    """path + line digest -> how many copies of that line may be ignored."""
    path = _allowlist_path()
    if not path.is_file():
        return {}
    rows: dict[tuple[str, str], int] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        rel, digest, count = stripped.split(":")
        rows[(rel, digest)] = int(count)
    return rows


def _without_allowed_lines(text: str, rel: str, allowed: dict[tuple[str, str], int]) -> str:
    if not allowed:
        return text
    used: dict[tuple[str, str], int] = {}
    kept: list[str] = []
    for line in text.splitlines(keepends=True):
        key = (rel, _line_digest(line))
        if key in allowed and used.get(key, 0) < allowed[key]:
            used[key] = used.get(key, 0) + 1
            kept.append("\n" if line.endswith("\n") else "")
            continue
        kept.append(line)
    return "".join(kept)


def _loaded_from_head(root: Path) -> bool:
    """True when this process imported the masker from the tree under scan."""
    loaded = Path(mask_secrets.__file__).resolve()
    try:
        loaded.relative_to(root)
    except ValueError:
        return False
    return True


# Reviewed binary assets: exact relative path -> SHA-256 of the exact bytes.
# A new or changed binary asset fails closed until it is reviewed and pinned here.
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PINNED_BINARY_ASSETS = {
    "docs/assets/scp-opengraph-1280x640.png": (
        "c3f3ca3fbd78314dd8b6a08b82cc90a35578be92a0e958921672d20f8fa163dc"
    ),
}


def _is_pinned_binary_asset(path: Path, root: Path) -> bool:
    """True only for an unchanged, reviewed image at its approved path."""
    try:
        if ".." in path.parts:
            return False
        absolute = path if path.is_absolute() else Path.cwd() / path
        rel_path = absolute.relative_to(root)
        expected = _PINNED_BINARY_ASSETS.get(rel_path.as_posix())
        if expected is None:
            return False
        if any(part.lower().startswith(".env") for part in path.parts):
            return False
        current = root
        for part in rel_path.parts:
            current = current / part
            if current.is_symlink():
                return False
        if absolute.resolve() != root / rel_path:
            return False
        if not stat.S_ISREG(absolute.lstat().st_mode):
            return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(absolute, flags | getattr(os, "O_BINARY", 0)), "rb") as handle:
            data = handle.read()
        return (
            data.startswith(_PNG_SIGNATURE)
            and hashlib.sha256(data).hexdigest() == expected
        )
    except (OSError, ValueError, RuntimeError):
        return False


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    raw_root = os.environ.get("SCP_MASK_CHECK_ROOT")
    root = Path(raw_root).resolve() if raw_root else Path(".").resolve()
    if raw_root and _loaded_from_head(root):
        print(
            "mask-check refuses a masker loaded from the tree it is scanning",
            file=sys.stderr,
        )
        return 2
    targets = [Path(arg) for arg in args] if args else iter_targets(root)
    allowed = _load_allowlist()
    failed = False
    for path in targets:
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            if _is_pinned_binary_asset(path, root):
                continue
            print(f"unreadable {path}", file=sys.stderr)
            failed = True
            continue
        except OSError:
            print(f"unreadable {path}", file=sys.stderr)
            failed = True
            continue
        try:
            rel = path.resolve().relative_to(root).as_posix()
        except ValueError:
            rel = path.as_posix()
        visible = _without_allowed_lines(text, rel, allowed)
        if mask_secrets.has_secrets(visible):
            print(f"secret-like text in {path}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
