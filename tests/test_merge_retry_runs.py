import json
import importlib.util
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "mas_patch_postprocess" / "scripts" / "merge_retry_runs.py"
spec = importlib.util.spec_from_file_location("merge_retry_runs", SCRIPT_PATH)
merge_retry_runs = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(merge_retry_runs)
build_synthetic_retry_run = merge_retry_runs.build_synthetic_retry_run


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_build_synthetic_retry_run_prefers_first_nonempty_retry(tmp_path):
    root = tmp_path
    cve_list = tmp_path / "cves.txt"
    cve_list.write_text("CVE-A\nCVE-B\nCVE-C\n", encoding="utf-8")

    old = root / "outputs" / "old" / "repair_agent"
    new = root / "outputs" / "new" / "repair_agent"

    _write(old / "candidate_patches" / "CVE-A.patch", "old A\n")
    _write(old / "candidate_patches" / "CVE-B.patch", "old B\n")
    _write(old / "candidate_patches" / "CVE-C.patch", "")
    _write(new / "candidate_patches" / "CVE-A.patch", "")
    _write(new / "candidate_patches" / "CVE-B.patch", "new B\n")

    _write(old / "repair_plans" / "CVE-A.json", '{"run":"old"}\n')
    _write(new / "repair_plans" / "CVE-B.json", '{"run":"new"}\n')
    _write(old / "process_logs" / "CVE-A.process.json", '{"cve_id":"CVE-A","is_success":true}\n')
    _write(new / "process_logs" / "CVE-B.process.json", '{"cve_id":"CVE-B","is_success":true}\n')

    summary = build_synthetic_retry_run(
        outputs_root=root / "outputs",
        retry_runs=["new", "old"],
        destination_run="synthetic",
        cve_list_path=cve_list,
    )

    synthetic = root / "outputs" / "synthetic" / "repair_agent"
    assert (synthetic / "candidate_patches" / "CVE-A.patch").read_text(encoding="utf-8") == "old A\n"
    assert (synthetic / "candidate_patches" / "CVE-B.patch").read_text(encoding="utf-8") == "new B\n"
    assert (synthetic / "candidate_patches" / "CVE-C.patch").read_text(encoding="utf-8") == ""
    assert (synthetic / "repair_plans" / "CVE-A.json").read_text(encoding="utf-8") == '{"run":"old"}\n'
    assert (synthetic / "repair_plans" / "CVE-B.json").read_text(encoding="utf-8") == '{"run":"new"}\n'

    assert summary["success"] == 2
    assert summary["failed"] == 1
    assert summary["provenance"]["sources"]["CVE-A"]["selected_run"] == "old"
    assert summary["provenance"]["sources"]["CVE-B"]["selected_run"] == "new"
    assert summary["provenance"]["unresolved"] == ["CVE-C"]

    written_summary = json.loads((synthetic / "repair_batch_summary.json").read_text(encoding="utf-8"))
    assert written_summary["count"] == 3
    assert written_summary["success"] == 2
