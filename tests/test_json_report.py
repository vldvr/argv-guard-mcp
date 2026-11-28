"""The JSON report the ecosystem harness consumes."""
import json
from pathlib import Path

from argvguard.report import json_report
from argvguard.static.python_backend import scan_file

FIX = Path(__file__).parent / "fixtures"


def _cands(name):
    return scan_file(FIX / name).candidates


def test_schema_and_shape():
    cands = _cands("vuln_git_server.py")
    rep = json_report.build_report(cands, analyzed=1, failed=0, root="x")
    assert rep["argv_guard_schema"] == json_report.SCHEMA_VERSION
    assert rep["complete"] is True
    assert rep["finding_count"] == len(rep["findings"])
    assert rep["finding_count"] > 0
    # serializes cleanly
    json.loads(json_report.render(cands, 1, 0, root="x"))


def test_finding_fields_present():
    cands = _cands("vuln_git_server.py")
    rep = json_report.build_report(cands, 1, 0)
    f = rep["findings"][0]
    for k in ("tool", "param", "exec_site", "binary", "dangerous_options",
              "effect", "role", "confidence", "severity", "review_bucket",
              "is_mcp_tool", "taint_path", "cwe"):
        assert k in f, f"missing {k}"
    assert f["cwe"] == "CWE-88"
    assert f["review_bucket"] in ("finding", "unproven", "review")


def test_exec_binary_histogram_flags_git_covered():
    cands = _cands("vuln_git_server.py")
    rep = json_report.build_report(cands, 1, 0)
    by_bin = {b["binary"]: b for b in rep["exec_binaries"]}
    assert "git" in by_bin
    assert by_bin["git"]["kb_covered"] is True
    assert by_bin["git"]["sites"] >= 1


def test_failed_marks_incomplete():
    # a file that fails to parse must NOT be reported as complete/clean
    rep = json_report.build_report([], analyzed=1, failed=1)
    assert rep["complete"] is False
    assert rep["finding_count"] == 0


def test_safe_server_has_no_findings_but_may_have_sites():
    cands = _cands("safe_server.py")
    rep = json_report.build_report(cands, 1, 0)
    assert rep["finding_count"] == 0
    # 'no findings' is distinct from 'no exec sites' — both are valid; just assert
    # the report distinguishes them via explicit counts rather than silence.
    assert "exec_binaries" in rep
