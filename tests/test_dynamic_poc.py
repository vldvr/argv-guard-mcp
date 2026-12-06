"""Tests for Q3.5.4 Dynamic / PoC sandbox harness (Evidence.dynamic)."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from argvguard import cli
from argvguard.dynamic import DynamicConfig, probes, verify_finding, verify_findings, verify_report_dict
from argvguard.model import Confidence, Effect, Evidence, Finding, Role
from argvguard.web.server import _scan_payload

FIXTURES = Path(__file__).parent / "fixtures"


def _make_finding(
    *,
    cwe: str = "CWE-88",
    binary: str = "git",
    subcommand: str | None = "show",
    dangerous_options: list[str] | None = None,
    effect: Effect = Effect.FILE_WRITE,
    role: Role = Role.POSITIONAL,
    confidence: Confidence = Confidence.MEDIUM,
) -> Finding:
    return Finding(
        tool_name="demo_tool",
        source_param="ref",
        exec_site="demo.py:10",
        binary=binary,
        subcommand=subcommand,
        dangerous_options=dangerous_options if dangerous_options is not None else ["--output"],
        effect=effect,
        role=role,
        mitigations_seen=[],
        confidence=confidence,
        evidence=Evidence(taint_path=["param 'ref'", "sink"]),
        suggested_fix="add '--end-of-options'",
        cwe=cwe,
    )


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_probe_cwe88_git_show_output_confirmed():
    f = _make_finding(cwe="CWE-88", binary="git", subcommand="show", dangerous_options=["--output"])
    dyn = verify_finding(f)
    assert dyn["status"] == "confirmed"
    assert dyn["cwe"] == "CWE-88"
    assert dyn["sandbox"] == "local"
    assert "--output" in dyn["payload"]
    assert f.evidence.dynamic == dyn
    # Confirmed finding boosts MEDIUM -> HIGH
    assert f.confidence == Confidence.HIGH


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_probe_cwe88_git_clone_upload_pack_confirmed():
    f = _make_finding(
        cwe="CWE-88",
        binary="git",
        subcommand="clone",
        dangerous_options=["--upload-pack"],
        effect=Effect.CODE_EXEC,
    )
    dyn = verify_finding(f)
    assert dyn["status"] == "confirmed"
    assert "--upload-pack" in dyn["payload"]
    assert "canary" in dyn["observed"].lower()


def test_probe_cwe88_missing_and_dynamic_binary_skipped():
    f_missing = _make_finding(binary="nonexistent_argvguard_bin_xyz")
    d_missing = verify_finding(f_missing)
    assert d_missing["status"] == "skipped"
    assert "not installed" in d_missing.get("reason", "")

    f_dyn = _make_finding(binary="<dynamic>")
    d_dyn = verify_finding(f_dyn)
    assert d_dyn["status"] == "skipped"
    assert d_dyn.get("reason") == "dynamic binary"


def test_probe_cwe78_shell_canary_confirmed():
    f = _make_finding(
        cwe="CWE-78",
        binary="sh",
        subcommand=None,
        dangerous_options=["subprocess.run(shell=True)"],
        effect=Effect.CODE_EXEC,
        role=Role.SHELL_CMD,
    )
    dyn = verify_finding(f)
    assert dyn["status"] == "confirmed"
    assert dyn["method"] == "shell_canary"
    assert dyn["canary"].startswith("ARGVGUARD_CANARY_")


def test_probe_cwe22_path_traversal_confirmed():
    f = _make_finding(
        cwe="CWE-22",
        binary="open",
        subcommand=None,
        dangerous_options=["open"],
        effect=Effect.FILE_READ,
        role=Role.PATH_ARG,
    )
    dyn = verify_finding(f)
    assert dyn["status"] == "confirmed"
    assert dyn["method"] == "path_sandbox"
    assert "../" in dyn["payload"]


def test_probe_cwe918_ssrf_confirmed():
    f = _make_finding(
        cwe="CWE-918",
        binary="requests.get",
        subcommand=None,
        dangerous_options=["requests.get"],
        effect=Effect.SSRF,
        role=Role.URL_ARG,
    )
    dyn = verify_finding(f)
    assert dyn["status"] == "confirmed"
    assert dyn["method"] in ("ssrf_canary", "ssrf_url_probe")


def test_probe_cwe200_and_cwe209_confirmed():
    f200 = _make_finding(
        cwe="CWE-200",
        binary="os.environ",
        subcommand=None,
        dangerous_options=["os.environ"],
        effect=Effect.INFO_LEAK,
        role=Role.SECRET_LEAK,
    )
    d200 = verify_finding(f200)
    assert d200["status"] == "confirmed"
    assert d200["method"] == "leak_canary"

    f209 = _make_finding(
        cwe="CWE-209",
        binary="traceback.format_exc",
        subcommand=None,
        dangerous_options=["traceback.format_exc"],
        effect=Effect.INFO_LEAK,
        role=Role.ERROR_LEAK,
    )
    d209 = verify_finding(f209)
    assert d209["status"] == "confirmed"
    assert d209["method"] == "leak_canary"


def test_docker_sandbox_unavailable_skips_cleanly(monkeypatch):
    monkeypatch.setattr(probes, "docker_available", lambda timeout=2.0: False)
    f = _make_finding(cwe="CWE-78", binary="sh", subcommand=None, role=Role.SHELL_CMD)
    dyn = verify_finding(f, config=DynamicConfig(sandbox="docker"))
    assert dyn["status"] == "skipped"
    assert dyn["sandbox"] == "docker"
    assert dyn.get("reason") == "docker unavailable"


def test_cli_scan_verify_dynamic_json_sarif_and_text(tmp_path):
    sample = tmp_path / "srv.py"
    sample.write_text(
        "import os, subprocess, traceback\n"
        "@mcp.tool()\n"
        "def run_cmd(cmd: str):\n"
        "    return subprocess.run(f'echo {cmd}', shell=True)\n"
        "@mcp.tool()\n"
        "def read_note(path: str):\n"
        "    return open(os.path.join('/data', path)).read()\n",
        encoding="utf-8",
    )

    json_out = tmp_path / "scan.json"
    rc = cli.main(["scan", str(sample), "--verify-dynamic", "--format", "json", "-o", str(json_out)])
    assert rc == 0
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["dynamic_summary"]["total"] >= 2
    assert data["dynamic_summary"]["confirmed"] >= 2
    for fnd in data["findings"]:
        assert "dynamic" in fnd
        assert fnd["dynamic"]["status"] == "confirmed"

    sarif_out = tmp_path / "scan.sarif"
    rc2 = cli.main(["scan", str(sample), "--verify-dynamic", "--format", "sarif", "-o", str(sarif_out)])
    assert rc2 == 0
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    results = sarif["runs"][0]["results"]
    assert len(results) >= 2
    for r in results:
        assert r["properties"]["dynamic"]["status"] == "confirmed"
        assert "[PoC confirmed" in r["message"]["text"]

    text_out = tmp_path / "scan.txt"
    rc3 = cli.main(["scan", str(sample), "--verify-dynamic", "-o", str(text_out)])
    assert rc3 == 0
    txt = text_out.read_text(encoding="utf-8")
    assert "CONFIRMED" in txt
    assert "repro" in txt


def test_cli_verify_poc_on_source_and_saved_json_report(tmp_path):
    sample = tmp_path / "srv.py"
    sample.write_text(
        "import subprocess\n"
        "@mcp.tool()\n"
        "def run_cmd(cmd: str):\n"
        "    return subprocess.run(f'echo {cmd}', shell=True)\n",
        encoding="utf-8",
    )

    # 1. Source mode with --strict exits 1 when confirmed
    poc_json = tmp_path / "poc_src.json"
    rc = cli.main(["verify-poc", str(sample), "--format", "json", "--strict", "-o", str(poc_json)])
    assert rc == 1
    rep = json.loads(poc_json.read_text(encoding="utf-8"))
    assert rep["dynamic_summary"]["confirmed"] >= 1

    # 2. Saved JSON report mode -> SARIF output
    static_json = tmp_path / "static.json"
    assert cli.main(["scan", str(sample), "--format", "json", "-o", str(static_json)]) == 0
    poc_sarif = tmp_path / "poc_from_json.sarif"
    rc2 = cli.main(["verify-poc", str(static_json), "--format", "sarif", "-o", str(poc_sarif)])
    assert rc2 == 0
    sarif = json.loads(poc_sarif.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"][0]["properties"]["dynamic"]["status"] == "confirmed"


def test_web_scan_payload_verify_dynamic():
    fixture = FIXTURES / "vuln_git_server.py"
    payload = _scan_payload(str(fixture), verify_dynamic=True)
    assert payload["verify_dynamic"] is True
    assert "dynamic_summary" in payload
    assert payload["dynamic_summary"]["total"] == len(payload["findings"])
    if shutil.which("git"):
        assert payload["dynamic_summary"]["confirmed"] >= 1
        assert any((f.get("dynamic") or {}).get("status") == "confirmed" for f in payload["findings"])
