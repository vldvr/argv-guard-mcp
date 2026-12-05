"""Tests for Q2 Sprint 4: content-addressed scan cache and invalidation."""
from __future__ import annotations

from pathlib import Path

from argvguard import cli


def test_scan_cache_hit_and_invalidation_on_edit(tmp_path: Path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    src = repo / "tool.py"
    src.write_text(
        """
import subprocess

def git_diff(ref: str):
    subprocess.run(["git", "diff", ref])
""",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"

    # Cold scan populates cache
    f1, c1, a1, fail1 = cli.scan_tree(repo, cache_dir=cache_dir)
    assert len(f1) == 1
    assert a1 == 1 and fail1 == 0
    cache_files = list(cache_dir.glob("*.json"))
    assert len(cache_files) == 1

    # Warm scan hits cache without re-invoking Python backend
    def _boom(*_a, **_kw):
        raise AssertionError("Python backend should not run on cache hit")

    monkeypatch.setattr(cli, "scan_python_files", _boom)
    f2, c2, a2, fail2 = cli.scan_tree(repo, cache_dir=cache_dir)
    assert len(f2) == 1
    assert f2[0].source_param == "ref"
    assert a2 == 1 and fail2 == 0
    assert len(c2) == len(c1)


def test_scan_cache_invalidates_when_file_changes(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    src = repo / "tool.py"
    src.write_text(
        """
import subprocess

def git_diff(ref: str):
    subprocess.run(["git", "diff", ref])
""",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"

    f1, _, _, _ = cli.scan_tree(repo, cache_dir=cache_dir)
    assert len(f1) == 1

    # Fix the bug -> content hash changes -> cache misses and reports 0 findings
    src.write_text(
        """
import subprocess

def git_diff(ref: str):
    subprocess.run(["git", "diff", "--", ref])
""",
        encoding="utf-8",
    )
    f2, _, _, _ = cli.scan_tree(repo, cache_dir=cache_dir)
    assert len(f2) == 0


def test_scan_cache_env_and_no_cache_flag(tmp_path: Path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "tool.py").write_text(
        """
import subprocess

def git_pull(remote: str):
    subprocess.run(["git", "pull", remote])
""",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "env_cache"
    monkeypatch.setenv("ARGV_GUARD_CACHE_DIR", str(cache_dir))

    # --no-cache skips writing to ARGV_GUARD_CACHE_DIR
    assert cli.main(["scan", str(repo), "--no-cache"]) == 0
    assert not cache_dir.exists()

    # Without --no-cache, ARGV_GUARD_CACHE_DIR is used
    assert cli.main(["scan", str(repo)]) == 0
    assert len(list(cache_dir.glob("*.json"))) == 1
