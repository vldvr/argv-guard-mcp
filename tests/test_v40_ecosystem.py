"""Tests for v4.0 Ecosystem features: SVG badges, Security Index v2, Issue templates, VS Code extension."""
from __future__ import annotations

import json
from pathlib import Path

from argvguard import cli
from argvguard.report import badges, security_index

ROOT = Path(__file__).resolve().parents[1]


def test_svg_badge_rendering_and_cli(tmp_path: Path):
    svg = badges.render_grade_badge("A")
    assert svg.startswith("<svg ")
    assert "Grade A" in svg
    assert "#22c55e" in svg

    svg_f = badges.render_grade_badge("F", findings=3)
    assert "Grade F (3 findings)" in svg_f
    assert "#ef4444" in svg_f

    # CLI `argv-guard badge` on a clean local server
    srv = tmp_path / "clean_srv.py"
    srv.write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('clean')\n"
        "@mcp.tool()\n"
        "def ping() -> str:\n"
        "    return 'pong'\n",
        encoding="utf-8",
    )
    out_svg = tmp_path / "badge.svg"
    rc = cli.main(["badge", str(srv), "-o", str(out_svg), "--markdown"])
    assert rc == 0
    assert out_svg.is_file()
    assert "<svg " in out_svg.read_text(encoding="utf-8")


def test_security_index_v2_outputs_history_badges_and_verified_fixes(tmp_path: Path):
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text(
        json.dumps({"id": "demo-clean-mcp", "repo_url": "https://github.com/demo/clean-mcp", "language": "python", "category": "dev"}) + "\n",
        encoding="utf-8",
    )
    bench = tmp_path / "bench.json"
    bench.write_text(
        json.dumps({
            "repositories": [
                {
                    "id": "demo-clean-mcp",
                    "repo_url": "https://github.com/demo/clean-mcp",
                    "language": "python",
                    "files_analyzed": 4,
                    "parse_failures": 0,
                    "reachable_findings": 0,
                    "cwe_counts": {},
                }
            ]
        }),
        encoding="utf-8",
    )
    out_dir = tmp_path / "site"
    payload = security_index.write_security_index(
        corpus_path=corpus,
        benchmark_json_path=bench,
        out_dir=out_dir,
    )
    assert (out_dir / "data.json").is_file()
    assert (out_dir / "index.html").is_file()
    assert (out_dir / "history.json").is_file()
    assert (out_dir / "verified-fixes.json").is_file()
    assert (out_dir / "verified-fixes.html").is_file()
    assert (out_dir / "badges" / "grade-A.svg").is_file()
    assert (out_dir / "badges" / "demo" / "clean-mcp.svg").is_file()
    assert len(payload["history"]) == 1
    assert payload["history"][0]["grade_ab_pct"] == 100.0
    assert payload["verified_fixes_count"] >= 3
    assert "Verified Fixes" in (out_dir / "verified-fixes.html").read_text(encoding="utf-8")


def test_maintainer_issue_templates_and_vscode_extension_manifest():
    rescan = ROOT / ".github" / "ISSUE_TEMPLATE" / "rescan-after-fix.yml"
    dispute = ROOT / ".github" / "ISSUE_TEMPLATE" / "dispute-fp.yml"
    assert rescan.is_file() and "verify-fix" in rescan.read_text(encoding="utf-8")
    assert dispute.is_file() and "CWE" in dispute.read_text(encoding="utf-8")

    subs = ROOT / "docs" / "ecosystem-submissions.md"
    assert subs.is_file() and "awesome-mcp-servers" in subs.read_text(encoding="utf-8")

    pkg_json = ROOT / "editors" / "vscode" / "package.json"
    ext_ts = ROOT / "editors" / "vscode" / "src" / "extension.ts"
    assert pkg_json.is_file() and ext_ts.is_file()
    pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
    cmds = {c["command"] for c in pkg["contributes"]["commands"]}
    assert {"argvGuard.scanFile", "argvGuard.scanWorkspace", "argvGuard.auditSurface", "argvGuard.auditWorkspace"} <= cmds
    assert "ArgvGuardCodeActionProvider" in ext_ts.read_text(encoding="utf-8")
