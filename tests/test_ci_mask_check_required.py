# PURPOSE: The required aggregate CI gate must include the base mask checker.

from __future__ import annotations

import re
from pathlib import Path


_WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"


def test_required_ci_aggregate_waits_for_mask_check() -> None:
    workflow = _WORKFLOW.read_text(encoding="utf-8")

    assert re.search(r"(?m)^    needs:\s*\[[^\]]*\bmask-check\b[^\]]*\]", workflow)
    assert "needs.mask-check.result" in workflow
