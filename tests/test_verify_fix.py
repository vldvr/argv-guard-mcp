"""Tests for Q2 Sprint 3: refactor-aware verify-fix matching and diff reports."""
from __future__ import annotations

import json
from pathlib import Path

from argvguard import cli


def _write_tree(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def test_verify_fix_matches_param_rename_with_fix(tmp_path: Path):
    before = _write_tree(tmp_path / "before", {
        "server.py": """
import subprocess

def git_diff(ref: str):
    subprocess.run(["git", "diff", ref])
""",
    })
    after = _write_tree(tmp_path / "after", {
        "server.py": """
import subprocess

def git_diff(revision: str):
    subprocess.run(["git", "diff", "--", revision])
""",
    })

    r = cli.verify_fix(before, after)
    assert len(r["fixed"]) == 1
    assert not r["vanished"]
    assert not r["remaining"]
    assert not r["new"]
    bk = r["fixed"][0][0]
    assert bk in r["matched_refactors"]
    assert "param 'ref' -> 'revision'" in r["matched_refactors"][bk]["note"]
    assert cli.main(["verify-fix", str(before), str(after), "--strict"]) == 0


def test_verify_fix_matches_function_rename_with_fix(tmp_path: Path):
    before = _write_tree(tmp_path / "before", {
        "ops.py": """
import subprocess

def git_pull(remote: str):
    subprocess.run(["git", "pull", remote])
""",
    })
    after = _write_tree(tmp_path / "after", {
        "ops.py": """
import subprocess

def _run_git_pull(remote: str):
    if remote.startswith("-"):
        raise ValueError("flag")
    subprocess.run(["git", "pull", remote])
""",
    })

    r = cli.verify_fix(before, after)
    assert len(r["fixed"]) == 1
    assert not r["vanished"]
    bk = r["fixed"][0][0]
    assert "tool 'git_pull' -> '_run_git_pull'" in r["matched_refactors"][bk]["note"]


def test_verify_fix_matches_function_rename_without_fix_as_remaining(tmp_path: Path):
    before = _write_tree(tmp_path / "before", {
        "ops.py": """
import subprocess

def git_pull(remote: str):
    subprocess.run(["git", "pull", remote])
""",
    })
    after = _write_tree(tmp_path / "after", {
        "ops.py": """
import subprocess

def _run_git_pull(remote: str):
    subprocess.run(["git", "pull", remote])
""",
    })

    r = cli.verify_fix(before, after)
    assert len(r["remaining"]) == 1
    assert not r["vanished"]
    assert not r["new"]
    assert cli.main(["verify-fix", str(before), str(after), "--strict"]) == 1


def test_verify_fix_ambiguous_rename_fails_closed(tmp_path: Path):
    before = _write_tree(tmp_path / "before", {
        "ops.py": """
import subprocess

def pull_a(remote: str):
    subprocess.run(["git", "pull", remote])
""",
    })
    after = _write_tree(tmp_path / "after", {
        "ops.py": """
import subprocess

def pull_x(remote: str):
    subprocess.run(["git", "pull", "--", remote])

def pull_y(remote: str):
    subprocess.run(["git", "pull", "--", remote])
""",
    })

    r = cli.verify_fix(before, after)
    # Two ambiguous candidates in the same file -> must NOT guess
    assert len(r["vanished"]) == 1
    assert not r["fixed"]


def test_verify_fix_strict_fails_on_new_regression(tmp_path: Path):
    before = _write_tree(tmp_path / "before", {
        "ops.py": """
import subprocess

def git_diff(ref: str):
    subprocess.run(["git", "diff", ref])
""",
    })
    after = _write_tree(tmp_path / "after", {
        "ops.py": """
import subprocess

def git_diff(ref: str):
    subprocess.run(["git", "diff", "--", ref])

def git_fetch(remote: str):
    subprocess.run(["git", "fetch", remote])
""",
    })

    r = cli.verify_fix(before, after)
    assert len(r["fixed"]) == 1
    assert len(r["new"]) == 1
    assert cli.main(["verify-fix", str(before), str(after), "--strict"]) == 1


def test_verify_fix_formats_markdown_and_json_and_output_file(tmp_path: Path):
    before = _write_tree(tmp_path / "before", {
        "ops.py": """
import subprocess

def git_diff(ref: str):
    subprocess.run(["git", "diff", ref])
""",
    })
    after = _write_tree(tmp_path / "after", {
        "ops.py": """
import subprocess

def git_diff(revision: str):
    subprocess.run(["git", "diff", "--", revision])
""",
    })

    md_out = tmp_path / "diff.md"
    json_out = tmp_path / "diff.json"
    assert cli.main(["verify-fix", str(before), str(after), "--format", "markdown", "-o", str(md_out)]) == 0
    assert cli.main(["verify-fix", str(before), str(after), "--format", "json", "-o", str(json_out)]) == 0

    md = md_out.read_text(encoding="utf-8")
    assert "## argv-guard verify-fix: `PASS`" in md
    assert "| Fixed | `1` |" in md
    assert "param 'ref' -> 'revision'" in md

    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["verdict"] == "PASS"
    assert data["summary"]["fixed"] == 1
    assert data["fixed"][0]["refactor_match"]["tier"] == "param_or_role_refactor"
