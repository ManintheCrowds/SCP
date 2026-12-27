# PURPOSE: Default (redacted) mode coverage for quarantine quota paths that round 1 only
# exercised with SCP_QUARANTINE_RETAIN_FULL=1: eviction, failed writes, concurrent writes,
# never overwriting an existing id, cleanup failures and retention making room.
# New entries here are a single <id>.json record; seeded old entries are legacy pairs.

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import pytest

from scp import quarantine_limits, quarantine_privacy, scp_utils


@pytest.fixture(autouse=True)
def _default_mode(tmp_path, monkeypatch):
    monkeypatch.delenv("SCP_QUARANTINE_RETAIN_FULL", raising=False)
    monkeypatch.delenv("SCP_QUARANTINE_RETENTION_DAYS_ON_WRITE", raising=False)
    monkeypatch.delenv("SCP_QUARANTINE_PREVIEW_CHARS", raising=False)
    # Key beside tmp_path, outside the quarantine folder, so it never counts toward quota.
    monkeypatch.setenv("SCP_QUARANTINE_HMAC_KEY_FILE", str(tmp_path.parent / f".{tmp_path.name}.key"))
    monkeypatch.setenv("SCP_QUARANTINE_DIR", str(tmp_path))


def _seed(directory: Path, qid: str, body: str, *, mtime: float | None = None) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    txt = directory / f"{qid}.txt"
    meta = directory / f"{qid}.json"
    txt.write_text(body, encoding="utf-8")
    meta.write_text(json.dumps({"quarantine_id": qid, "reason": "old", "source": "t"}), encoding="utf-8")
    if mtime is not None:
        os.utime(txt, (mtime, mtime))
        os.utime(meta, (mtime, mtime))
    return txt, meta


def _pair_bytes(txt: Path, meta: Path) -> int:
    return txt.stat().st_size + meta.stat().st_size


def _record_bytes(content: str, *, reason: str = "r", source: str = "s") -> int:
    """Size of the redacted sidecar the writer produces (ids and HMACs are fixed length)."""
    tier, rules = scp_utils._detection_summary(content)
    meta = {
        "quarantine_id": "a" * 32,
        "reason": reason,
        "source": source,
        "storage": "redacted",
        "content_hmac": "hmac-sha256:" + "0" * 64,
        "content_bytes": len(content.encode("utf-8")),
        "tier": tier,
        "matched_rules": rules,
    }
    if quarantine_privacy.previews_enabled():
        meta["preview"] = quarantine_privacy.masked_preview(content, tier=tier)
    return len(json.dumps(meta, indent=2).encode("utf-8"))


def _quota(root: Path) -> int:
    return quarantine_limits.total_quarantine_bytes(root, layout_subdirs=scp_utils._ALLOWED_QUARANTINE_LAYOUTS)


def _staged(path: Path, qid: str) -> bool:
    return path.name.startswith(f".{qid}.") and path.name.endswith(".delete")


def _new_record(root: Path, qid: str) -> bool:
    return (root / f"{qid}.json").is_file() and not (root / f"{qid}.txt").exists()


def test_record_size_helper_matches_writer(tmp_path):
    out = scp_utils.quarantine("n" * 40, reason="r", source="s")
    assert (tmp_path / f"{out['quarantine_id']}.json").stat().st_size == _record_bytes("n" * 40)


# --- eviction ------------------------------------------------------------------


def test_eviction_with_future_mtimes_keeps_the_new_record(tmp_path, monkeypatch):
    future = time.time() + 86400
    a = _seed(tmp_path, "aaaaaaaa", "a" * 400, mtime=future)
    b = _seed(tmp_path, "bbbbbbbb", "b" * 400, mtime=future)
    limit = _pair_bytes(*a) + _pair_bytes(*b) + _record_bytes("new" * 30) - 1
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", "500")
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(limit))
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "1")
    out = scp_utils.quarantine("new" * 30, reason="r", source="s")
    assert _new_record(tmp_path, out["quarantine_id"])
    assert sum((tmp_path / f"{q}.txt").is_file() for q in ("aaaaaaaa", "bbbbbbbb")) == 1
    assert _quota(tmp_path) <= limit


def test_eviction_with_equal_mtime_keeps_the_new_record(tmp_path, monkeypatch):
    stamp = 1_700_000_000.0
    old_txt, old_json = _seed(tmp_path, "aaaaaaaa", "a" * 500, mtime=stamp)
    limit = _record_bytes("n" * 150) + 20
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", str(limit))
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(limit))
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "1")
    real_replace = os.replace

    def stamped_replace(src, dst):
        real_replace(src, dst)
        os.utime(dst, (stamp, stamp))

    monkeypatch.setattr(os, "replace", stamped_replace)
    out = scp_utils.quarantine("n" * 150, reason="r", source="s")
    assert _new_record(tmp_path, out["quarantine_id"])
    assert not old_txt.exists() and not old_json.exists()


def test_eviction_cleanup_failure_does_not_fail_committed_write(tmp_path, monkeypatch):
    now = time.time()
    _seed(tmp_path, "aaaaaaaa", "a" * 300, mtime=now - 20)
    _seed(tmp_path, "bbbbbbbb", "b" * 300, mtime=now - 10)
    incoming = _record_bytes("n" * 40)
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", str(incoming))
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(incoming))
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "1")
    real_unlink = Path.unlink

    def fail_second(self, missing_ok=False):
        if _staged(self, "bbbbbbbb"):
            raise OSError("unlink failed")
        return real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", fail_second)
    out = scp_utils.quarantine("n" * 40, reason="r", source="s")
    assert _new_record(tmp_path, out["quarantine_id"])
    assert _quota(tmp_path) <= incoming
    assert any(_staged(p, "bbbbbbbb") for p in tmp_path.iterdir())


# --- failed writes ---------------------------------------------------------------


def _seed_two_old(tmp_path):
    for qid, ts in (("aaaaaaaa", 1_700_000_000), ("bbbbbbbb", 1_700_000_100)):
        _seed(tmp_path, qid, qid[0] * 400, mtime=ts)


def _old_intact(tmp_path) -> bool:
    return all((tmp_path / f"{q}.{s}").is_file() for q in ("aaaaaaaa", "bbbbbbbb") for s in ("txt", "json"))


def test_failed_record_write_does_not_evict(tmp_path, monkeypatch):
    _seed_two_old(tmp_path)
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", "500")
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(_quota(tmp_path) + 100))
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "1")
    real_open = quarantine_privacy.os.open

    def fail_new_record(path, flags, mode=0o777, *args, **kwargs):
        p = Path(path)
        if p.parent == tmp_path and p.name.endswith(".json.tmp"):
            raise OSError("disk full")
        return real_open(path, flags, mode, *args, **kwargs)

    monkeypatch.setattr(quarantine_privacy.os, "open", fail_new_record)
    with pytest.raises(OSError, match="disk full"):
        scp_utils.quarantine("new" * 80, reason="r", source="s")
    assert _old_intact(tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir() if not p.name.startswith(("aaaaaaaa", "bbbbbbbb"))) == []


def test_failed_record_commit_does_not_evict(tmp_path, monkeypatch):
    _seed_two_old(tmp_path)
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", "500")
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(_quota(tmp_path) + 100))
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "1")
    real_replace = os.replace

    def fail_commit(src, dst):
        if str(dst).endswith(".json"):
            raise OSError("rename failed")
        return real_replace(src, dst)

    monkeypatch.setattr(scp_utils.os, "replace", fail_commit)
    with pytest.raises(OSError, match="rename failed"):
        scp_utils.quarantine("new" * 80, reason="r", source="s")
    assert _old_intact(tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir() if not p.name.startswith(("aaaaaaaa", "bbbbbbbb"))) == []


# --- concurrency -----------------------------------------------------------------


def test_concurrent_retention_writes_stay_within_quota(tmp_path, monkeypatch):
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "0")
    monkeypatch.setenv("SCP_QUARANTINE_RETENTION_DAYS_ON_WRITE", "1")
    now = time.time()
    _seed(tmp_path, "aaaaaaaa", "a" * 500, mtime=now - 4 * 86400)
    fresh = _seed(tmp_path, "bbbbbbbb", "b" * 120, mtime=now)
    content = "c" * 40
    incoming = _record_bytes(content, source="00")
    limit = _pair_bytes(*fresh) + incoming
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", str(limit))
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(limit))
    results: list[str] = []
    errors: list[str] = []
    gate = threading.Lock()

    def worker(idx: int) -> None:
        try:
            out = scp_utils.quarantine(content, reason="r", source=f"{idx:02d}")
            with gate:
                results.append(out["quarantine_id"])
        except Exception as exc:  # noqa: BLE001 - recorded and asserted below
            with gate:
                errors.append(str(exc))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert all(not t.is_alive() for t in threads)
    assert len(results) == 1
    assert len(errors) == 3
    assert all(e.startswith("quarantine storage full (") for e in errors)
    assert fresh[0].is_file()
    assert not (tmp_path / "aaaaaaaa.txt").exists()
    assert _new_record(tmp_path, results[0])
    assert _quota(tmp_path) <= limit
    assert list(tmp_path.glob("*.tmp")) == []


def test_concurrent_writes_do_not_overlap_eviction(tmp_path, monkeypatch):
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", "500")
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", "5000")
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "1")
    active = {"n": 0, "max": 0}
    gate = threading.Lock()
    real_enforce = quarantine_limits.enforce_quarantine_limits

    def tracking(*args, **kwargs):
        with gate:
            active["n"] += 1
            active["max"] = max(active["max"], active["n"])
        try:
            time.sleep(0.05)
            return real_enforce(*args, **kwargs)
        finally:
            with gate:
                active["n"] -= 1

    monkeypatch.setattr(quarantine_limits, "enforce_quarantine_limits", tracking)
    errors: list[str] = []
    ids: list[str] = []

    def worker(idx: int) -> None:
        try:
            ids.append(scp_utils.quarantine("c" * 40, reason="r", source=str(idx))["quarantine_id"])
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert not errors
    assert active["max"] == 1
    assert len(ids) == 4 and all(_new_record(tmp_path, q) for q in ids)


# --- ids, retention and staged cleanup ---------------------------------------------


def test_does_not_overwrite_existing_id(tmp_path, monkeypatch):
    taken = "deadbeef" + "0" * 24
    next_id = "feedface" + "0" * 24
    existing = json.dumps({"quarantine_id": taken, "reason": "old", "source": "t", "storage": "redacted"})
    (tmp_path / f"{taken}.json").write_text(existing, encoding="utf-8")

    class _FakeUUID:
        def __init__(self, hex_value: str) -> None:
            self.hex = hex_value

    ids = iter([_FakeUUID(taken), _FakeUUID(next_id)])
    monkeypatch.setattr(scp_utils.uuid, "uuid4", lambda: next(ids))
    out = scp_utils.quarantine("new evidence", reason="r", source="s")
    assert out["quarantine_id"] == next_id
    assert (tmp_path / f"{taken}.json").read_text(encoding="utf-8") == existing
    assert _new_record(tmp_path, next_id)


def test_retention_makes_room_when_eviction_disabled(tmp_path, monkeypatch):
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "0")
    monkeypatch.setenv("SCP_QUARANTINE_RETENTION_DAYS_ON_WRITE", "1")
    now = time.time()
    stale = _seed(tmp_path, "aaaaaaaa", "a" * 300, mtime=now - 4 * 86400)
    fresh = _seed(tmp_path, "bbbbbbbb", "b" * 100, mtime=now)
    limit = _pair_bytes(*fresh) + _record_bytes("kept") + 10
    assert _pair_bytes(*stale) + _pair_bytes(*fresh) + _record_bytes("kept") > limit
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", str(limit))
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(limit))
    out = scp_utils.quarantine("kept", reason="r", source="s")
    assert _new_record(tmp_path, out["quarantine_id"])
    assert not stale[0].exists() and not stale[1].exists()
    assert fresh[0].is_file()
    assert _quota(tmp_path) <= limit


def test_retention_cleanup_failure_does_not_fail_committed_write(tmp_path, monkeypatch):
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "0")
    monkeypatch.setenv("SCP_QUARANTINE_RETENTION_DAYS_ON_WRITE", "1")
    stale = time.time() - 4 * 86400
    _seed(tmp_path, "aaaaaaaa", "a" * 300, mtime=stale)
    _seed(tmp_path, "bbbbbbbb", "b" * 300, mtime=stale)
    incoming = _record_bytes("n" * 40)
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", str(incoming))
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(incoming))
    real_unlink = Path.unlink

    def fail_second(self, missing_ok=False):
        if _staged(self, "bbbbbbbb"):
            raise OSError("unlink failed")
        return real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", fail_second)
    out = scp_utils.quarantine("n" * 40, reason="r", source="s")
    assert _new_record(tmp_path, out["quarantine_id"])
    assert _quota(tmp_path) <= incoming
    assert any(_staged(p, "bbbbbbbb") for p in tmp_path.iterdir())


def test_staged_cleanup_failure_blocks_future_writes(tmp_path, monkeypatch):
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "0")
    monkeypatch.setenv("SCP_QUARANTINE_RETENTION_DAYS_ON_WRITE", "1")
    _seed(tmp_path, "bbbbbbbb", "b" * 300, mtime=time.time() - 4 * 86400)
    incoming = _record_bytes("n" * 40)
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", str(incoming))
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(incoming * 2))
    real_unlink = Path.unlink

    def fail_staged(self, missing_ok=False):
        if _staged(self, "bbbbbbbb"):
            raise OSError("unlink failed")
        return real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", fail_staged)
    first = scp_utils.quarantine("n" * 40, reason="r", source="s")
    assert _new_record(tmp_path, first["quarantine_id"])
    assert any(_staged(p, "bbbbbbbb") for p in tmp_path.iterdir())
    visible = sorted(p.name for p in tmp_path.glob("*.json"))
    with pytest.raises(ValueError, match="staged quarantine cleanup failed"):
        scp_utils.quarantine("n" * 40, reason="r", source="s")
    assert sorted(p.name for p in tmp_path.glob("*.json")) == visible


def test_storage_full_message_is_distinct_from_never_fits(tmp_path, monkeypatch):
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "0")
    _seed(tmp_path, "aaaaaaaa", "a" * 300)
    used = _quota(tmp_path)
    incoming = _record_bytes("n" * 40)
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", str(incoming))
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(used + incoming - 1))
    with pytest.raises(ValueError, match=r"^quarantine storage full \("):
        scp_utils.quarantine("n" * 40, reason="r", source="s")
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", "40")
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(incoming - 1))
    with pytest.raises(ValueError, match=r"^quarantine entry \(\d+ bytes\) exceeds SCP_QUARANTINE_MAX_TOTAL_BYTES"):
        scp_utils.quarantine("n" * 40, reason="r", source="s")
