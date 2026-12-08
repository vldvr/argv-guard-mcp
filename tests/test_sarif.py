"""Tests for SARIF 2.1.0 report generation and GitHub Action metadata."""
from __future__ import annotations

import json
from pathlib import Path

from argvguard.report import sarif_report
from argvguard.static.python_backend import scan_file, scan_source

FIX = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).parent.parent


def test_sarif_schema_and_result_structure():
    target = FIX / "vuln_kubectl_server.py"
    cands = scan_file(target).candidates
    log = sarif_report.build_sarif(cands, analyzed=1, failed=0, root=str(FIX))

    assert log["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert log["version"] == "2.1.0"
    assert len(log["runs"]) == 1

    run = log["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "argv-guard"
    assert driver["version"]
    rule_ids = {r["id"] for r in driver["rules"]}
    assert {
        "argv-guard/cwe-88/positional",
        "argv-guard/cwe-88/option-value",
        "argv-guard/cwe-88/option-form",
    } <= rule_ids
    for rule in driver["rules"]:
        tags = rule["properties"]["tags"]
        assert any(t.startswith("external/cwe/cwe-") for t in tags)
        assert float(rule["properties"]["security-severity"]) > 0

    results = run["results"]
    assert len(results) >= 4
    for r in results:
        assert r["ruleId"] in rule_ids
        assert r["level"] in {"error", "warning", "note"}
        assert "CWE-88" in r["message"]["text"]
        loc = r["locations"][0]["physicalLocation"]
        uri = loc["artifactLocation"]["uri"]
        assert uri == "vuln_kubectl_server.py", uri
        assert not uri.startswith("/")
        assert loc["region"]["startLine"] >= 1
        assert len(r["partialFingerprints"]["primaryLocationLineHash"]) == 32
        props = r["properties"]
        assert props["binary"] == "kubectl"
        assert props["dangerous_options"]
        assert float(props["security-severity"]) > 0

    assert run["invocations"] == [{"executionSuccessful": True}]


def test_sarif_clean_scan_and_incomplete_invocation():
    clean = sarif_report.build_sarif([], analyzed=3, failed=0, root=str(FIX))
    run = clean["runs"][0]
    assert run["results"] == []
    assert len(run["tool"]["driver"]["rules"]) == 21
    assert run["invocations"][0]["executionSuccessful"] is True

    incomplete = sarif_report.build_sarif([], analyzed=5, failed=2, root=str(FIX))
    inv = incomplete["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert inv["toolExecutionNotifications"][0]["level"] == "warning"
    assert "2/5" in inv["toolExecutionNotifications"][0]["message"]["text"]


def test_sarif_reachable_only_filters_non_mcp_helpers():
    src = '''
import subprocess

@mcp.tool()
def mcp_clone(url: str):
    subprocess.run(["git", "clone", url])

def local_dev_script(url: str):
    subprocess.run(["git", "clone", url])
'''
    cands = scan_source(src, "/repo/server.py")
    full = sarif_report.build_sarif(cands, analyzed=1, failed=0, root="/repo", reachable_only=False)
    filtered = sarif_report.build_sarif(cands, analyzed=1, failed=0, root="/repo", reachable_only=True)

    full_tools = {r["properties"]["tool"] for r in full["runs"][0]["results"]}
    filt_tools = {r["properties"]["tool"] for r in filtered["runs"][0]["results"]}
    assert full_tools == {"mcp_clone", "local_dev_script"}
    assert filt_tools == {"mcp_clone"}


def test_sarif_render_is_valid_json():
    target = FIX / "vuln_git_server.py"
    cands = scan_file(target).candidates
    raw = sarif_report.render(cands, analyzed=1, failed=0, root=str(FIX))
    parsed = json.loads(raw)
    assert parsed["version"] == "2.1.0"
    assert parsed["runs"][0]["results"]


def test_github_action_manifest_present_and_safe():
    action = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert 'using: "composite"' in action
    assert "github/codeql-action/upload-sarif@v4" in action
    assert "continue-on-error: true" in action
    assert "verify-fix" in action
    # Ensure no raw ${{ inputs.* }} is interpolated inside bash run blocks:
    in_run = False
    for line in action.splitlines():
        stripped = line.strip()
        if stripped.startswith("run:"):
            in_run = True
            continue
        if in_run and line and not line.startswith("        ") and not line.startswith("\t"):
            in_run = False
        if in_run:
            assert "${{ inputs." not in line, f"unsafe interpolation in run block: {line}"
