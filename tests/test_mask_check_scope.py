# PURPOSE: docs, fixtures, tests, and .cursor are in the mask-check scan.

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_mask_check.py"


def _token() -> str:
    return "".join(("gh", "p_")) + ("A" * 36)


def test_checked_trees_are_scanned_and_source_is_not(tmp_path: Path) -> None:
    token = _token()
    roots = {
        tmp_path / "docs" / "note.md": token,
        tmp_path / "fixtures" / "sample.json": token,
        tmp_path / "tests" / "note.py": token,
        tmp_path / ".cursor" / "note.md": token,
        tmp_path / "src" / "app.py": "key = name\n" + token,
        tmp_path / "docs" / "clean.md": "Thanks for the note.\n",
    }
    for path, text in roots.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(_SCRIPT)],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 1
    reported = proc.stderr
    assert "docs/note.md" in reported
    assert "fixtures/sample.json" in reported
    assert "tests/note.py" in reported
    assert ".cursor/note.md" in reported
    assert "src/app.py" not in reported
    assert "docs/clean.md" not in reported
    assert token not in proc.stdout
    assert token not in proc.stderr


def test_zero_width_split_secret_in_checked_tree_fails(tmp_path: Path) -> None:
    token = _token()
    split = token[:8] + "\u200b" + token[8:]
    path = tmp_path / "tests" / "hidden.py"
    path.parent.mkdir(parents=True)
    path.write_text("value = " + split + "\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(_SCRIPT)],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    )

    assert proc.returncode == 1
    assert "tests/hidden.py" in proc.stderr
    assert token not in proc.stdout
    assert token not in proc.stderr
    assert split not in proc.stdout
    assert split not in proc.stderr


def test_markdown_outside_docs_is_scanned(tmp_path: Path) -> None:
    token = _token()
    roots = {
        tmp_path / "README.md": token,
        tmp_path / "examples" / "README.md": token,
        tmp_path / "src" / "README.md": token,
        tmp_path / "src" / "app.py": token,
    }
    for path, text in roots.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(_SCRIPT)],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    )

    assert proc.returncode == 1
    assert "README.md" in proc.stderr
    assert "examples/README.md" in proc.stderr
    assert "src/README.md" in proc.stderr
    assert "src/app.py" not in proc.stderr
    assert token not in proc.stdout
    assert token not in proc.stderr


def test_build_dirs_inside_checked_trees_are_scanned(tmp_path: Path) -> None:
    token = _token()
    nested = {
        tmp_path / "docs" / "build" / "note.md": token,
        tmp_path / "tests" / "dist" / "note.py": token,
        tmp_path / "fixtures" / "build" / "note.txt": token,
        tmp_path / ".cursor" / "node_modules" / "note.js": token,
        tmp_path / ".cursor" / ".venv" / "note.py": token,
        tmp_path / "docs" / "pkg.egg-info" / "note.txt": token,
        tmp_path / "build" / "note.md": token,
    }
    for path, text in nested.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(_SCRIPT)],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    )
    reported = proc.stderr
    assert "docs/build/note.md" in reported
    assert "tests/dist/note.py" in reported
    assert "fixtures/build/note.txt" in reported
    assert ".cursor/node_modules/note.js" in reported
    assert ".cursor/.venv/note.py" in reported
    assert "docs/pkg.egg-info/note.txt" in reported
    assert str(tmp_path / "build" / "note.md") not in reported
    assert token not in proc.stdout
    assert token not in proc.stderr
