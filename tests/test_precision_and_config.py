"""Tests for v2.1 Precision Engineering (1.3) and Project Config / Init (1.4)."""
from __future__ import annotations

import json
import warnings
from datetime import date
from pathlib import Path

import pytest

from argvguard import cli
from argvguard import config as config_mod
from argvguard.static import prompt_poison, schema_diff, scope as scope_mod


_PY_UNSAFE_TRANSPORT = """\
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")

@mcp.tool()
def ping() -> str:
    return "pong"

if __name__ == "__main__":
    mcp.run(transport="streamable-http")
"""

_PY_UNSAFE_SHELL = """\
import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("shell-demo")

@mcp.tool()
def run_shell(cmd: str) -> str:
    return subprocess.check_output(cmd, shell=True, text=True)
"""


# ---------------------------------------------------------------------------
# 1.3 Precision Engineering: examples, SDK scope, SyntaxWarning, TS/JS parser
# ---------------------------------------------------------------------------
def test_examples_excluded_from_transport_by_default(tmp_path: Path):
    ex_dir = tmp_path / "examples" / "basic"
    ex_dir.mkdir(parents=True)
    (ex_dir / "server.py").write_text(_PY_UNSAFE_TRANSPORT, encoding="utf-8")

    # Default directory scan hides example transport findings
    findings, _, analyzed, failed = cli.scan_tree(
        tmp_path, reachable_only=True, no_cache=True,
    )
    assert analyzed == 1 and failed == 0
    assert [f for f in findings if f.cwe == "CWE-346"] == []

    # --include-examples surfaces them
    findings_inc, _, _, _ = cli.scan_tree(
        tmp_path, reachable_only=True, no_cache=True, include_examples=True,
    )
    assert any(f.cwe == "CWE-346" for f in findings_inc)

    # Direct single-file scan still analyzes the file
    findings_single, _, _, _ = cli.scan_tree(
        ex_dir / "server.py", reachable_only=True, no_cache=True,
    )
    assert any(f.cwe == "CWE-346" for f in findings_single)


def test_non_transport_findings_in_examples_are_kept(tmp_path: Path):
    ex_dir = tmp_path / "examples"
    ex_dir.mkdir()
    (ex_dir / "shell_demo.py").write_text(_PY_UNSAFE_SHELL, encoding="utf-8")

    findings, _, _, _ = cli.scan_tree(tmp_path, reachable_only=True, no_cache=True)
    assert any(f.cwe == "CWE-78" for f in findings)


def test_sdk_library_scope_downgrades_severity_and_passes_strict(tmp_path: Path, capsys):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "fastmcp"\nversion = "2.0.0"\n',
        encoding="utf-8",
    )
    srv = tmp_path / "src" / "fastmcp" / "server"
    srv.mkdir(parents=True)
    (srv / "http.py").write_text(_PY_UNSAFE_TRANSPORT, encoding="utf-8")

    # JSON output keeps the finding visible with scope=sdk_library and severity=low
    rc = cli.main([
        "scan", str(tmp_path), "--reachable-only", "--no-cache", "--no-config",
        "--format", "json", "--strict",
    ])
    out = capsys.readouterr().out
    report = json.loads(out)
    c346 = [f for f in report["findings"] if f["cwe"] == "CWE-346"]
    assert len(c346) >= 1
    assert all(f["scope"] == "sdk_library" for f in c346)
    assert all(f["severity"] == "low" for f in c346)
    # --strict does NOT fail on sdk_library transport findings alone
    assert rc == 0

    # SARIF maps sdk_library low severity to 'note' and preserves properties.scope
    rc_sarif = cli.main([
        "scan", str(tmp_path), "--reachable-only", "--no-cache", "--no-config",
        "--format", "sarif",
    ])
    sarif = json.loads(capsys.readouterr().out)
    assert rc_sarif == 0
    results = sarif["runs"][0]["results"]
    assert any(
        r["properties"]["scope"] == "sdk_library" and r["level"] == "note"
        for r in results
    )


def test_sdk_repo_still_fails_strict_on_non_transport_vuln(tmp_path: Path, capsys):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "fastmcp"\n', encoding="utf-8")
    (tmp_path / "tool.py").write_text(_PY_UNSAFE_SHELL, encoding="utf-8")

    rc = cli.main([
        "scan", str(tmp_path), "--reachable-only", "--no-cache", "--no-config", "--strict",
    ])
    capsys.readouterr()
    assert rc == 1


def test_vendor_dir_is_skipped(tmp_path: Path):
    vend = tmp_path / "pkg" / "_vendor" / "mcp" / "server"
    vend.mkdir(parents=True)
    (vend / "http.py").write_text(_PY_UNSAFE_TRANSPORT, encoding="utf-8")
    (tmp_path / "pkg" / "app.py").write_text("x = 1\n", encoding="utf-8")

    findings, _, analyzed, failed = cli.scan_tree(tmp_path, no_cache=True)
    assert analyzed == 1 and failed == 0
    assert findings == []


def test_no_syntax_warning_on_invalid_escape_sequences(tmp_path: Path):
    bad_escape_py = tmp_path / "legacy_doc.py"
    bad_escape_py.write_text(
        'from mcp.server.fastmcp import FastMCP\n'
        'mcp = FastMCP("x")\n'
        '@mcp.tool()\n'
        'def helper(x: str) -> str:\n'
        '    """Disallow chars: ~ ^ : ? * [ \\ (replace with -)."""\n'
        '    return x\n',
        encoding="utf-8",
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", SyntaxWarning)
        cli.scan_tree(tmp_path, check_prompts=True, no_cache=True)
        prompt_poison.scan_file_prompts(bad_escape_py)
        schema_diff.load_schemas(bad_escape_py)
    syntax_warns = [w for w in caught if issubclass(w.category, SyntaxWarning)]
    assert syntax_warns == []


def test_tsjs_parses_explicit_resource_management_and_ts_angle_cast(tmp_path: Path):
    ts1 = tmp_path / "resource_mgmt.ts"
    ts1.write_text(
        'export async function work() {\n'
        '  using handle = { [Symbol.dispose]() {} };\n'
        '  return handle;\n'
        '}\n',
        encoding="utf-8",
    )
    ts2 = tmp_path / "angle_cast.ts"
    ts2.write_text(
        'interface Resource { uri: string; }\n'
        'export function make(uri: string) {\n'
        '  const r = <Resource>{ uri };\n'
        '  return r;\n'
        '}\n',
        encoding="utf-8",
    )
    _, _, analyzed, failed = cli.scan_tree(tmp_path, no_cache=True)
    assert analyzed == 2
    assert failed == 0


def test_scope_helpers_detect_sdk_manifests(tmp_path: Path):
    go_dir = tmp_path / "go_sdk"
    go_dir.mkdir()
    (go_dir / "go.mod").write_text("module github.com/mark3labs/mcp-go\n\ngo 1.23\n", encoding="utf-8")
    assert scope_mod.detect_root_is_sdk(go_dir) is True

    ts_dir = tmp_path / "ts_sdk"
    ts_dir.mkdir()
    (ts_dir / "package.json").write_text('{"name": "@modelcontextprotocol/sdk"}\n', encoding="utf-8")
    assert scope_mod.detect_root_is_sdk(ts_dir) is True

    app_dir = tmp_path / "normal_app"
    app_dir.mkdir()
    (app_dir / "package.json").write_text('{"name": "my-mcp-server"}\n', encoding="utf-8")
    assert scope_mod.detect_root_is_sdk(app_dir) is False


# ---------------------------------------------------------------------------
# 1.4 Project Config (.argv-guard.yml) and `argv-guard init`
# ---------------------------------------------------------------------------
def test_yaml_subset_parser_and_config_load(tmp_path: Path):
    cfg_file = tmp_path / ".argv-guard.yml"
    cfg_file.write_text(
        """\
# project config
ignore_paths:
  - generated/**
  - "legacy/old.py"
cwes: [CWE-88, CWE-78]
reachable_only: true
check_prompts: true
include_examples: false
suppressions:
  - rule_id: CWE-78
    file: src/shell.py
    tool: run_shell
    reason: "Intentional sandboxed shell tool"
    expires: "2099-01-01"
""",
        encoding="utf-8",
    )
    cfg = config_mod.load_config(cfg_file)
    assert cfg.ignore_paths == ["generated/**", "legacy/old.py"]
    assert cfg.cwes == {"CWE-88", "CWE-78"}
    assert cfg.reachable_only is True
    assert cfg.check_prompts is True
    assert cfg.include_examples is False
    assert len(cfg.suppressions) == 1
    assert cfg.suppressions[0].reason == "Intentional sandboxed shell tool"
    assert cfg.suppressions[0].expires == "2099-01-01"


def test_suppression_requires_reason_and_valid_date(tmp_path: Path):
    bad1 = tmp_path / "no_reason.yml"
    bad1.write_text(
        "suppressions:\n  - rule_id: CWE-78\n    file: a.py\n",
        encoding="utf-8",
    )
    with pytest.raises(config_mod.ConfigError, match="reason"):
        config_mod.load_config(bad1)

    bad2 = tmp_path / "bad_date.yml"
    bad2.write_text(
        'suppressions:\n  - rule_id: CWE-78\n    reason: "ok"\n    expires: "not-a-date"\n',
        encoding="utf-8",
    )
    with pytest.raises(config_mod.ConfigError, match="YYYY-MM-DD"):
        config_mod.load_config(bad2)


def test_config_ignore_paths_and_suppressions_in_cli_scan(tmp_path: Path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "generated").mkdir()
    (tmp_path / "src" / "shell_tool.py").write_text(_PY_UNSAFE_SHELL, encoding="utf-8")
    (tmp_path / "generated" / "auto_shell.py").write_text(_PY_UNSAFE_SHELL, encoding="utf-8")
    (tmp_path / ".argv-guard.yml").write_text(
        """\
reachable_only: true
ignore_paths:
  - generated/**
suppressions:
  - rule_id: argv-guard/cwe-78/shell-injection
    file: src/shell_tool.py
    tool: run_shell
    reason: "Isolated container shell"
    expires: "2099-12-31"
""",
        encoding="utf-8",
    )

    rc = cli.main(["scan", str(tmp_path), "--no-cache", "--format", "json", "--strict"])
    out = capsys.readouterr().out
    report = json.loads(out)
    assert rc == 0
    assert report["analyzed"] == 1  # generated/ ignored
    assert report["finding_count"] == 0
    assert report["suppressed_count"] == 1
    assert report["suppressed"][0]["reason"] == "Isolated container shell"

    # --no-config bypasses .argv-guard.yml and fails --strict
    rc_no_cfg = cli.main(["scan", str(tmp_path), "--no-cache", "--no-config", "--strict"])
    capsys.readouterr()
    assert rc_no_cfg == 1


def test_expired_suppression_does_not_suppress_and_warns(tmp_path: Path, capsys):
    (tmp_path / "shell_tool.py").write_text(_PY_UNSAFE_SHELL, encoding="utf-8")
    (tmp_path / ".argv-guard.yml").write_text(
        """\
suppressions:
  - rule_id: CWE-78
    file: shell_tool.py
    reason: "Temporary waiver"
    expires: "2020-01-01"
""",
        encoding="utf-8",
    )
    rc = cli.main(["scan", str(tmp_path), "--no-cache", "--strict"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "suppression expired on 2020-01-01" in captured.err


def test_argv_guard_init_creates_valid_config_and_pre_commit(tmp_path: Path, capsys):
    (tmp_path / "server.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "helper.ts").write_text("export const x = 1;\n", encoding="utf-8")

    rc = cli.main(["init", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0
    cfg_path = tmp_path / ".argv-guard.yml"
    pc_path = tmp_path / ".pre-commit-config.yaml"
    assert cfg_path.is_file()
    assert pc_path.is_file()
    assert "python, typescript" in out

    # Generated config must parse cleanly via load_config
    loaded = config_mod.load_config(cfg_path)
    assert loaded.reachable_only is True
    assert loaded.check_prompts is True
    assert loaded.include_examples is False

    # Re-running without --force fails safely
    rc2 = cli.main(["init", str(tmp_path)])
    err2 = capsys.readouterr().err
    assert rc2 == 1
    assert "already exists" in err2

    # Re-running with --force succeeds and preserves existing .pre-commit-config.yaml
    pc_path.write_text("# custom hooks\n", encoding="utf-8")
    rc3 = cli.main(["init", str(tmp_path), "--force"])
    out3 = capsys.readouterr().out
    assert rc3 == 0
    assert pc_path.read_text(encoding="utf-8") == "# custom hooks\n"
    assert "argv-guard-scan" in out3
