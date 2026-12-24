# PURPOSE: The quota check counts only the bytes a quarantine write actually stores.
# Redacted records write no payload file, so the payload size must not count against
# SCP_QUARANTINE_MAX_TOTAL_BYTES (it still counts against MAX_CONTENT_BYTES).

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from scp import quarantine_limits, scp_utils


def _seed_pair(root: Path, qid: str, body: str) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / f"{qid}.txt").write_text(body, encoding="utf-8")
    (root / f"{qid}.json").write_text(
        json.dumps({"quarantine_id": qid, "reason": "old", "source": "t"}), encoding="utf-8"
    )
    stamp = time.time() - 60
    os.utime(root / f"{qid}.txt", (stamp, stamp))
    os.utime(root / f"{qid}.json", (stamp, stamp))


def _quota(root: Path) -> int:
    return quarantine_limits.total_quarantine_bytes(
        root, layout_subdirs=scp_utils._ALLOWED_QUARANTINE_LAYOUTS
    )


@pytest.fixture
def tight(tmp_path, monkeypatch):
    root = tmp_path / "q"
    monkeypatch.setenv("SCP_QUARANTINE_DIR", str(root))
    monkeypatch.setenv("SCP_QUARANTINE_HMAC_KEY_FILE", str(tmp_path / "hmac.key"))
    monkeypatch.delenv("SCP_QUARANTINE_RETAIN_FULL", raising=False)
    monkeypatch.delenv("SCP_QUARANTINE_RETENTION_DAYS_ON_WRITE", raising=False)
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "0")
    _seed_pair(root, "aaaaaaaa", "a" * 1000)
    used = _quota(root)
    # Room for a redacted record (about 0.5 KB) but not for a 1400-byte payload plus record.
    limit = used + 1200
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", "1500")
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(limit))
    return root, limit


CONTENT = "plain words " * 116 + "zz"  # 1394 bytes, classified clean


def test_redacted_write_fits_when_only_the_record_is_stored(tight):
    root, limit = tight
    out = scp_utils.quarantine(CONTENT, reason="r", source="s")
    assert out["storage"] == "redacted"
    assert (root / f"{out['quarantine_id']}.json").is_file()
    assert not (root / f"{out['quarantine_id']}.txt").exists()
    assert (root / "aaaaaaaa.txt").is_file()
    assert _quota(root) <= limit


def test_full_retention_still_counts_the_payload(tight, monkeypatch):
    root, _limit = tight
    monkeypatch.setenv("SCP_QUARANTINE_RETAIN_FULL", "1")
    before = sorted(p.name for p in root.iterdir())
    with pytest.raises(ValueError, match=r"^quarantine storage full \("):
        scp_utils.quarantine(CONTENT, reason="r", source="s")
    assert sorted(p.name for p in root.iterdir()) == before


def test_redacted_write_still_respects_max_content_bytes(tight, monkeypatch):
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", "100")
    with pytest.raises(ValueError, match=r"exceeds SCP_QUARANTINE_MAX_CONTENT_BYTES"):
        scp_utils.quarantine("x" * 200, reason="r", source="s")


def test_redacted_record_too_big_for_free_space_is_refused(tight, monkeypatch):
    root, _limit = tight
    used = _quota(root)
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", str(used + 50))
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", str(used + 50))
    with pytest.raises(ValueError, match=r"^quarantine storage full \("):
        scp_utils.quarantine("plain words", reason="r", source="s")


def test_validate_counts_stored_bytes(tmp_path, monkeypatch):
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", "1000")
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", "1000")
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "0")
    layouts = scp_utils._ALLOWED_QUARANTINE_LAYOUTS
    # 900 content bytes + 200 meta bytes would never fit, but none of the content is stored.
    quarantine_limits.validate_quarantine_write(
        tmp_path, 900, 200, layout_subdirs=layouts, stored_content_bytes=0
    )
    with pytest.raises(ValueError, match=r"quarantine entry \(1100 bytes\) exceeds"):
        quarantine_limits.validate_quarantine_write(tmp_path, 900, 200, layout_subdirs=layouts)


def test_prepare_quarantine_write_counts_full_payload_by_default(tmp_path, monkeypatch):
    monkeypatch.setenv("SCP_QUARANTINE_MAX_CONTENT_BYTES", "1000")
    monkeypatch.setenv("SCP_QUARANTINE_MAX_TOTAL_BYTES", "1000")
    monkeypatch.setenv("SCP_QUARANTINE_EVICT_OLDEST_ON_PRESSURE", "0")

    quarantine_limits.prepare_quarantine_write(
        tmp_path,
        400,
        100,
        layout_subdirs=frozenset(),
    )
