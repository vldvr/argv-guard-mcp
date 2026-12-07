"""Tests for v3.2 `--suggest-fix`, `--apply-fix`, SARIF `fixes`, and `verify-fix` validation."""
from __future__ import annotations

import json
from pathlib import Path
import shutil

from argvguard import cli
from argvguard.report import fix_suggest, sarif_report


def test_python_cwe88_git_patch_passes_verify_fix(tmp_path: Path):
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    before_dir.mkdir()
    src = (
        "import subprocess\n"
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('demo')\n\n"
        "@mcp.tool()\n"
        "def git_diff(branch: str) -> str:\n"
        "    return subprocess.check_output(['git', 'diff', branch], text=True)\n"
    )
    (before_dir / "server.py").write_text(src, encoding="utf-8")
    shutil.copytree(before_dir, after_dir)

    findings, cands, analyzed, failed = cli.scan_tree(after_dir)
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-88"

    # SARIF 2.1.0 includes `fixes`
    sarif = sarif_report.build_sarif(cands, analyzed, failed, root=str(after_dir))
    res0 = sarif["runs"][0]["results"][0]
    assert "fixes" in res0 and len(res0["fixes"]) == 1
    rep = res0["fixes"][0]["artifactChanges"][0]["replacements"][0]
    assert '"--end-of-options", branch' in rep["insertedContent"]["text"]

    # Apply fix and verify via `argv-guard verify-fix --strict`
    fixes = fix_suggest.generate_fixes_from_findings(findings)
    assert len(fixes) == 1
    apply_res = fix_suggest.apply_fixes(fixes)
    assert apply_res["applied"] == 1

    # verify-fix must exit 0 (FIXED) under --strict!
    out_json = tmp_path / "verify.json"
    rc = cli.main(["verify-fix", str(before_dir), str(after_dir), "--strict", "--format", "json", "-o", str(out_json)])
    assert rc == 0
    vdoc = json.loads(out_json.read_text(encoding="utf-8"))
    assert vdoc["summary"]["fixed"] == 1
    assert vdoc["summary"]["remaining"] == 0


def test_python_cwe88_psql_uses_dash_guard_and_passes_verify_fix(tmp_path: Path):
    """psql does NOT support `--` as end-of-options; fix must insert startswith('-') guard."""
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    before_dir.mkdir()
    src = (
        "import subprocess\n"
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('pg')\n\n"
        "@mcp.tool()\n"
        "def run_psql(db: str) -> str:\n"
        "    return subprocess.check_output(['psql', db], text=True)\n"
    )
    (before_dir / "server.py").write_text(src, encoding="utf-8")
    shutil.copytree(before_dir, after_dir)

    rc = cli.main(["scan", str(after_dir), "--apply-fix"])
    assert rc == 0
    patched = (after_dir / "server.py").read_text(encoding="utf-8")
    assert 'if db.startswith("-"):' in patched

    rc_vf = cli.main(["verify-fix", str(before_dir), str(after_dir), "--strict"])
    assert rc_vf == 0


def test_python_cwe22_tarfile_and_path_patches_pass_verify_fix(tmp_path: Path):
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    before_dir.mkdir()
    src = (
        "from pathlib import Path\n"
        "import tarfile\n"
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('fs')\n\n"
        "@mcp.tool()\n"
        "def read_doc(rel_path: str) -> str:\n"
        "    return Path(rel_path).read_text()\n\n"
        "@mcp.tool()\n"
        "def unpack(archive: str) -> None:\n"
        "    with tarfile.open(archive) as tf:\n"
        "        tf.extractall('/tmp/out')\n"
    )
    (before_dir / "server.py").write_text(src, encoding="utf-8")
    shutil.copytree(before_dir, after_dir)

    findings, _, _, _ = cli.scan_tree(after_dir, cwes={"CWE-22"})
    assert len(findings) >= 1
    fixes = fix_suggest.generate_fixes_from_findings(findings)
    assert fixes
    apply_res = fix_suggest.apply_fixes(fixes)
    assert apply_res["applied"] >= 1

    patched = (after_dir / "server.py").read_text(encoding="utf-8")
    assert "is_relative_to" in patched or 'filter="data"' in patched

    rc_vf = cli.main(["verify-fix", str(before_dir), str(after_dir), "--cwe", "CWE-22", "--strict"])
    assert rc_vf == 0


def test_ts_cwe88_patch_passes_verify_fix(tmp_path: Path):
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    before_dir.mkdir()
    src = (
        'import { execFileSync } from "child_process";\n'
        'server.tool("git_diff", { branch: z.string() }, async ({ branch }) => {\n'
        '  return execFileSync("git", ["diff", branch], { encoding: "utf8" });\n'
        '});\n'
    )
    (before_dir / "index.ts").write_text(src, encoding="utf-8")
    shutil.copytree(before_dir, after_dir)

    out_json = tmp_path / "scan.json"
    rc = cli.main(["scan", str(after_dir), "--suggest-fix", "--format", "json", "-o", str(out_json)])
    assert rc == 0
    sdoc = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(sdoc.get("suggested_fixes") or []) == 1

    rc_apply = cli.main(["scan", str(after_dir), "--apply-fix"])
    assert rc_apply == 0
    assert '"--end-of-options", branch' in (after_dir / "index.ts").read_text(encoding="utf-8")

    rc_vf = cli.main(["verify-fix", str(before_dir), str(after_dir), "--strict"])
    assert rc_vf == 0


def test_go_cwe88_patch_generates_valid_diff(tmp_path: Path):
    go_file = tmp_path / "main.go"
    go_file.write_text(
        'package main\n'
        'import "os/exec"\n'
        'func gitDiff(branch string) ([]byte, error) {\n'
        '\treturn exec.Command("git", "diff", branch).Output()\n'
        '}\n',
        encoding="utf-8",
    )
    fix = fix_suggest.generate_fix_for_dict({
        "exec_site": f"{go_file}:4",
        "cwe": "CWE-88",
        "role": "positional",
        "binary": "git",
        "subcommand": "diff",
        "param": "branch",
    })
    assert fix is not None
    assert '"--end-of-options", branch' in fix.unified_diff


def test_cwe88_rg_cwe346_and_cwe89_suggestions(tmp_path: Path):
    # rg uses "--" separator
    rg_py = tmp_path / "rg_tool.py"
    rg_py.write_text(
        "import subprocess\n"
        "def search(pat: str):\n"
        "    return subprocess.check_output(['rg', pat, '.'])\n",
        encoding="utf-8",
    )
    rg_fix = fix_suggest.generate_fix_for_dict({
        "exec_site": f"{rg_py}:3",
        "cwe": "CWE-88",
        "role": "positional",
        "binary": "rg",
        "subcommand": None,
        "param": "pat",
    })
    assert rg_fix is not None
    assert '"--", pat' in rg_fix.unified_diff

    # CWE-346 FastMCP -> TransportSecuritySettings
    http_py = tmp_path / "http_srv.py"
    http_py.write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('demo')\n",
        encoding="utf-8",
    )
    cwe346_fix = fix_suggest.generate_fix_for_dict({
        "exec_site": f"{http_py}:2",
        "cwe": "CWE-346",
        "role": "origin_policy",
        "binary": "fastmcp",
        "subcommand": None,
        "param": None,
    })
    assert cwe346_fix is not None
    assert "TransportSecuritySettings" in cwe346_fix.unified_diff

    # CWE-89 weak_readonly_guard -> SET TRANSACTION READ ONLY
    sql_py = tmp_path / "db_srv.py"
    sql_py.write_text(
        "def run_query(cursor, sql: str):\n"
        "    return cursor.execute(sql)\n",
        encoding="utf-8",
    )
    cwe89_fix = fix_suggest.generate_fix_for_dict({
        "exec_site": f"{sql_py}:2",
        "cwe": "CWE-89",
        "role": "sql_query",
        "binary": "sql",
        "subcommand": "weak_readonly_guard",
        "param": "sql",
    })
    assert cwe89_fix is not None
    assert "SET TRANSACTION READ ONLY" in cwe89_fix.unified_diff
