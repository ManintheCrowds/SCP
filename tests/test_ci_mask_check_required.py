# PURPOSE: The required CI aggregate must enforce the mask-check job.

from __future__ import annotations

from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]
_WORKFLOW = _REPO / ".github" / "workflows" / "ci.yml"


def test_required_ci_aggregate_gates_mask_check() -> None:
    workflow = _WORKFLOW.read_text(encoding="utf-8")
    ci_job = workflow.split("\n  CI:\n", maxsplit=1)[1]
    assert "needs: [contract, tests, promptfoo-eval, mask-check]" in ci_job
    assert "needs.mask-check.result" in ci_job
