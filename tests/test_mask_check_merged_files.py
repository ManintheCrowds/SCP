# PURPOSE: Only reviewed fixture lines and one pinned image are exempt.

from __future__ import annotations

import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_SCRIPT = _REPO / "scripts" / "run_mask_check.py"
_IMAGE = "docs/assets/scp-opengraph-1280x640.png"
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_FIXTURE_LINES = [
    ("tests/test_redacted_quarantine.py", 23),
    ("tests/test_redacted_quarantine.py", 76),
    ("tests/test_redacted_quarantine.py", 416),
    ("tests/test_mask_bare_secrets.py", 77),
]


def _token() -> str:
    return "".join(("gh", "p_")) + ("D" * 36)


def _env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("SCP_MASK_ALLOWLIST", None)
    env.pop("SCP_MASK_CHECK_ROOT", None)
    return env


def _run(root: Path, *args: str, isolated: bool = False) -> subprocess.CompletedProcess[str]:
    env = _env()
    if isolated:
        env["SCP_MASK_CHECK_ROOT"] = str(root)
    return subprocess.run(
        [sys.executable, str(_SCRIPT), *args],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def _write(root: Path, rel: str, data: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    return path


def _fixture(rel: str, number: int) -> str:
    return (_REPO / rel).read_text(encoding="utf-8").splitlines(keepends=True)[number - 1]


def _copy_image(root: Path, rel: str = _IMAGE) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(_REPO / _IMAGE, path)
    return path


def _load_checker():
    spec = importlib.util.spec_from_file_location("run_mask_check_regression", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("rel", ["tests/test_redacted_quarantine.py", "tests/test_mask_bare_secrets.py"])
def test_reviewed_fixture_files_pass(tmp_path: Path, rel: str) -> None:
    _write(tmp_path, rel, (_REPO / rel).read_bytes())
    proc = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""


@pytest.mark.parametrize("rel,number", _FIXTURE_LINES)
@pytest.mark.parametrize("change", ["edited", "duplicated", "copied", "appended_secret"])
def test_fixture_allowlist_does_not_cover_changes(
    tmp_path: Path, rel: str, number: int, change: str
) -> None:
    line = _fixture(rel, number)
    token = _token()
    if change == "edited":
        content = line.rstrip("\n") + "  \n"
    elif change == "duplicated":
        content = line + line
    elif change == "copied":
        content = line
        rel = "tests/copied_fixture.py"
    else:
        content = line + "value = " + token + "\n"
    _write(tmp_path, rel, content)
    proc = _run(tmp_path)
    assert proc.returncode == 1
    assert "secret-like text in" in proc.stderr
    assert rel in proc.stderr
    assert token not in proc.stdout + proc.stderr
    assert line.strip() not in proc.stdout + proc.stderr


def test_merged_fixture_allowlist_is_limited_to_reviewed_lines() -> None:
    checker = _load_checker()
    allowed = checker._load_allowlist()
    expected = {
        (rel, hashlib.sha256(_fixture(rel, number).rstrip("\n").encode("utf-8")).hexdigest()): 1
        for rel, number in _FIXTURE_LINES
    }
    files = {rel for rel, _number in _FIXTURE_LINES}
    assert {key: count for key, count in allowed.items() if key[0] in files} == expected


@pytest.mark.parametrize("mode", ["default", "separate_root", "explicit"])
def test_pinned_image_passes(tmp_path: Path, mode: str) -> None:
    _copy_image(tmp_path)
    if mode == "explicit":
        proc = _run(tmp_path, _IMAGE, isolated=True)
    else:
        proc = _run(tmp_path, isolated=mode == "separate_root")
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""


@pytest.mark.parametrize(
    "rel",
    [
        "docs/assets/another.png",
        "docs/another/" + Path(_IMAGE).name,
        "tests/" + Path(_IMAGE).name,
        "fixtures/" + Path(_IMAGE).name,
        "state/" + Path(_IMAGE).name,
        ".env",
        ".env.local",
        ".env.png",
        ".ENV",
        "docs/assets/.env.local",
        _IMAGE + ".env",
    ],
)
def test_same_image_at_another_path_fails(tmp_path: Path, rel: str) -> None:
    _copy_image(tmp_path, rel)
    proc = _run(tmp_path)
    assert proc.returncode == 1
    assert "unreadable " in proc.stderr
    assert rel in proc.stderr


@pytest.mark.parametrize(
    "change", ["changed_byte", "truncated", "appended_data", "appended_secret", "not_png"]
)
def test_changed_pinned_image_fails(tmp_path: Path, change: str) -> None:
    path = _copy_image(tmp_path)
    data = path.read_bytes()
    token = _token().encode("ascii")
    if change == "changed_byte":
        data = data[:-1] + bytes([data[-1] ^ 1])
    elif change == "truncated":
        data = data[:-1]
    elif change == "appended_data":
        data += b"\x00"
    elif change == "appended_secret":
        data += b" " + token + b" "
    else:
        data = b"\xff\xfe" + token
    path.write_bytes(data)
    proc = _run(tmp_path)
    assert proc.returncode == 1
    assert "unreadable " in proc.stderr
    assert token.decode("ascii") not in proc.stdout + proc.stderr


def test_text_secret_at_pinned_image_path_fails(tmp_path: Path) -> None:
    token = _token()
    _write(tmp_path, _IMAGE, token + "\n")
    proc = _run(tmp_path)
    assert proc.returncode == 1
    assert "secret-like text in" in proc.stderr
    assert token not in proc.stdout + proc.stderr


@pytest.mark.parametrize(
    "rel",
    [
        "docs/assets/fake.png",
        "tests/binary.dat",
        "fixtures/binary.bin",
        "state/binary.bin",
        ".env",
        ".env.production",
        ".env.png",
        "docs/assets/.env",
    ],
)
def test_other_non_utf8_files_fail(tmp_path: Path, rel: str) -> None:
    _write(tmp_path, rel, _PNG_SIGNATURE + b"\xff\xfe\x00")
    proc = _run(tmp_path)
    assert proc.returncode == 1
    assert "unreadable " in proc.stderr
    assert rel in proc.stderr


@pytest.mark.parametrize("rel", [".env", ".env.local", ".ENV", "nested/.env.production"])
def test_env_text_secrets_fail(tmp_path: Path, rel: str) -> None:
    token = _token()
    _write(tmp_path, rel, "value=" + token + "\n")
    proc = _run(tmp_path)
    assert proc.returncode == 1
    assert "secret-like text in" in proc.stderr
    assert rel in proc.stderr
    assert token not in proc.stdout + proc.stderr


@pytest.mark.parametrize(
    "alias",
    [_IMAGE, "tests/alias.png", ".env", "docs/assets/.env.local"],
)
def test_symlinked_image_fails(tmp_path: Path, alias: str) -> None:
    if alias == _IMAGE:
        original = _copy_image(tmp_path, "outside/image.png")
    else:
        original = _copy_image(tmp_path)
    link = tmp_path / alias
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(original)
    proc = _run(tmp_path, str(link), isolated=True)
    assert proc.returncode == 1
    assert "unreadable " in proc.stderr


def test_image_under_symlinked_directory_fails(tmp_path: Path) -> None:
    original = _copy_image(tmp_path, "outside/scp-opengraph-1280x640.png")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "assets").symlink_to(original.parent, target_is_directory=True)
    proc = _run(tmp_path, _IMAGE, isolated=True)
    assert proc.returncode == 1
    assert "unreadable " in proc.stderr


@pytest.mark.parametrize(
    "rel", [_IMAGE, "docs/note.md", "tests/note.py", ".env", ".env.local"]
)
def test_read_errors_fail_closed(
    tmp_path: Path, rel: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _copy_image(tmp_path, rel)
    checker = _load_checker()

    original = Path.read_text

    def deny(self: Path, *args, **kwargs):
        if self == path:
            raise PermissionError("read denied")
        return original(self, *args, **kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SCP_MASK_CHECK_ROOT", raising=False)
    monkeypatch.setattr(Path, "read_text", deny)
    assert checker.main([str(path)]) == 1
    assert "unreadable " in capsys.readouterr().err


@pytest.mark.parametrize(
    "rel", [_IMAGE, "docs/note.md", "tests/note.py", ".env", ".env.local"]
)
def test_permission_denied_files_fail_closed(tmp_path: Path, rel: str) -> None:
    path = _copy_image(tmp_path, rel)
    if rel != _IMAGE:
        path.write_text("clean text\n", encoding="utf-8")
    path.chmod(0)
    try:
        if os.access(path, os.R_OK):
            pytest.skip("this user can read files without permission bits")
        proc = _run(tmp_path)
        assert proc.returncode == 1
        assert "unreadable " in proc.stderr
    finally:
        path.chmod(0o600)


def test_missing_explicit_file_fails(tmp_path: Path) -> None:
    proc = _run(tmp_path, str(tmp_path / _IMAGE))
    assert proc.returncode == 1
    assert "unreadable " in proc.stderr


def test_masker_loaded_from_scanned_tree_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    checker = _load_checker()
    fake = _write(tmp_path, "src/scp/mask_secrets.py", "")
    monkeypatch.setattr(checker.mask_secrets, "__file__", str(fake))
    monkeypatch.setenv("SCP_MASK_CHECK_ROOT", str(tmp_path))
    assert checker.main([]) == 2
    assert "mask-check refuses" in capsys.readouterr().err
