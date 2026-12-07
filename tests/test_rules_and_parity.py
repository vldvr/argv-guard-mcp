"""Tests for Q3.5.6 SARIF rules catalog, CLI UX (`rules`, `--version`), and Python vs TS/JS parity."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from argvguard import __version__, cli
from argvguard.report import sarif_report

ROOT = Path(__file__).resolve().parents[1]
RULES_DOC = ROOT / "docs" / "rules.md"


def test_rules_doc_in_sync_with_sarif_rules():
    assert RULES_DOC.is_file(), "docs/rules.md must exist"
    doc = RULES_DOC.read_text(encoding="utf-8")
    rules = sarif_report.list_rules()
    assert len(rules) == 21
    for r in rules:
        rid = r["id"]
        assert f"## `{rid}`" in doc, f"missing section heading for {rid} in docs/rules.md"
        assert r["helpUri"].startswith(sarif_report.RULES_DOC_URI + "#")
        # Each rule section must document both Python and TypeScript/JavaScript
        section = doc.split(f"## `{rid}`", 1)[1].split("\n---\n", 1)[0]
        assert "### Python" in section, f"{rid} missing Python example"
        assert "### TypeScript / JavaScript" in section, f"{rid} missing TypeScript/JS example"


def test_cli_rules_text_and_json(tmp_path):
    out_json = tmp_path / "rules.json"
    rc = cli.main(["rules", "--format", "json", "-o", str(out_json)])
    assert rc == 0
    rows = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(rows) == 21
    ids = {r["id"] for r in rows}
    assert "argv-guard/cwe-74/tool-poisoning" in ids
    assert "argv-guard/cwe-88/positional" in ids
    assert "argv-guard/cwe-78/shell-injection" in ids
    assert "argv-guard/cwe-22/path-traversal" in ids
    assert "argv-guard/cwe-918/ssrf" in ids
    assert "argv-guard/cwe-200/sensitive-data-leak" in ids
    assert "argv-guard/cwe-209/error-info-leak" in ids
    assert "argv-guard/cwe-306/transport-auth" in ids
    assert "argv-guard/cwe-346/dns-rebinding-origin" in ids
    assert "argv-guard/cwe-942/permissive-cors" in ids
    assert "argv-guard/cwe-89/sql-injection" in ids
    assert "argv-guard/cwe-943/nosql-cypher-injection" in ids
    for r in rows:
        assert r["help_uri"].startswith("https://")

    out_txt = tmp_path / "rules.txt"
    rc2 = cli.main(["rules", "-o", str(out_txt)])
    assert rc2 == 0
    txt = out_txt.read_text(encoding="utf-8")
    assert "21 canonical SARIF rules" in txt
    assert "argv-guard/cwe-88/positional" in txt


def test_cli_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert f"argv-guard {__version__}" in out


def _scan_sarif_rules(path: Path) -> set[tuple[str, str]]:
    _findings, cands, analyzed, failed = cli.scan_tree(path, no_cache=True)
    assert failed == 0 and analyzed == 1
    sarif = sarif_report.build_sarif(cands, analyzed, failed, root=str(path.parent))
    return {(r["ruleId"], r["properties"]["cwe"]) for r in sarif["runs"][0]["results"]}


def test_python_and_typescript_emit_identical_sarif_rules_across_all_8_rules(tmp_path):
    """Every canonical SARIF rule must fire identically in Python and TypeScript."""
    py_vuln = tmp_path / "parity_vuln.py"
    py_vuln.write_text(
        "import os, subprocess, traceback\n"
        "import requests\n"
        "@mcp.tool()\n"
        "def p_pos(rev: str):\n"
        "    return subprocess.run(['git', 'show', rev])\n"
        "@mcp.tool()\n"
        "def p_optval(dst: str):\n"
        "    return subprocess.run(['git', 'diff', '--output', dst])\n"
        "@mcp.tool()\n"
        "def p_optform(dst: str):\n"
        "    return subprocess.run(['git', 'diff', f'--output={dst}'])\n"
        "@mcp.tool()\n"
        "def p_shell(cmd: str):\n"
        "    return subprocess.run(f'echo {cmd}', shell=True)\n"
        "@mcp.tool()\n"
        "def p_path(rel: str):\n"
        "    return open(os.path.join('/data', rel)).read()\n"
        "@mcp.tool()\n"
        "def p_ssrf(url: str):\n"
        "    return requests.get(url).text\n"
        "@mcp.tool()\n"
        "def p_secret():\n"
        "    return dict(os.environ)\n"
        "@mcp.tool()\n"
        "def p_err():\n"
        "    return traceback.format_exc()\n",
        encoding="utf-8",
    )

    ts_vuln = tmp_path / "parity_vuln.ts"
    ts_vuln.write_text(
        'import { exec, execFileSync } from "child_process";\n'
        'import * as fs from "fs";\n'
        'import * as path from "path";\n'
        'declare const server: any;\n'
        'server.tool("t_pos", {}, async ({ rev }: any) => execFileSync("git", ["show", rev]));\n'
        'server.tool("t_optval", {}, async ({ dst }: any) => execFileSync("git", ["diff", "--output", dst]));\n'
        'server.tool("t_optform", {}, async ({ dst }: any) => execFileSync("git", ["diff", `--output=${dst}`]));\n'
        'server.tool("t_shell", {}, async ({ cmd }: any) => exec(`echo ${cmd}`));\n'
        'server.tool("t_path", {}, async ({ rel }: any) => fs.readFileSync(path.join("/data", rel), "utf8"));\n'
        'server.tool("t_ssrf", {}, async ({ url }: any) => fetch(url));\n'
        'server.tool("t_secret", {}, async () => JSON.stringify(process.env));\n'
        'server.tool("t_err", {}, async () => { try { JSON.parse("{"); } catch (e: any) { return e.stack; } });\n',
        encoding="utf-8",
    )

    py_rules = _scan_sarif_rules(py_vuln)
    ts_rules = _scan_sarif_rules(ts_vuln)
    expected = {
        ("argv-guard/cwe-88/positional", "CWE-88"),
        ("argv-guard/cwe-88/option-value", "CWE-88"),
        ("argv-guard/cwe-88/option-form", "CWE-88"),
        ("argv-guard/cwe-78/shell-injection", "CWE-78"),
        ("argv-guard/cwe-22/path-traversal", "CWE-22"),
        ("argv-guard/cwe-918/ssrf", "CWE-918"),
        ("argv-guard/cwe-200/sensitive-data-leak", "CWE-200"),
        ("argv-guard/cwe-209/error-info-leak", "CWE-209"),
    }
    assert py_rules == expected, f"Python rule mismatch: {py_rules ^ expected}"
    assert ts_rules == expected, f"TypeScript rule mismatch: {ts_rules ^ expected}"
    assert py_rules == ts_rules
