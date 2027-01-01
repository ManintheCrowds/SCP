from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def _ci_job_body() -> str:
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    match = re.search(r"(?ms)^  CI:\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", text)
    assert match is not None
    return match.group("body")


def test_required_ci_gate_depends_on_mask_check():
    body = _ci_job_body()
    needs = re.search(r"^\s+needs:\s*\[(?P<jobs>[^\]]+)\]", body, re.MULTILINE)
    assert needs is not None
    required_jobs = {job.strip() for job in needs.group("jobs").split(",")}

    assert "mask-check" in required_jobs
    assert "needs['mask-check'].result" in body
