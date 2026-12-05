"""Tests for CLI file discovery and --include-tests filtering."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent

from argvguard import cli

ROOT = Path(__file__).resolve().parents[1]

_VULN_PY = dedent("""\
    import subprocess

    def clone_repo(url):
        subprocess.run(["git", "clone", url])
""")


def _write(path: Path, content: str = _VULN_PY) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_iter_files_skips_test_dirs_and_filenames_by_default():
    with TemporaryDirectory() as temp:
        root = Path(temp)
        keep = [
            _write(root / "src" / "server.py"),
            _write(root / "src" / "helper.ts", "export const x = 1;\n"),
            _write(root / "src" / "testing_utils.py"),
        ]
        skip = [
            _write(root / "tests" / "fixture.py"),
            _write(root / "test" / "helper.py"),
            _write(root / "src" / "__tests__" / "server.ts", "export const x = 1;\n"),
            _write(root / "src" / "test_server.py"),
            _write(root / "src" / "server_test.py"),
            _write(root / "src" / "server.test.ts", "export const x = 1;\n"),
            _write(root / "src" / "server.test.js", "export const x = 1;\n"),
            _write(root / "src" / "server.test.tsx", "export const x = 1;\n"),
            _write(root / "src" / "server.test.jsx", "export const x = 1;\n"),
            _write(root / "src" / "server.spec.ts", "export const x = 1;\n"),
            _write(root / "src" / "server.spec.js", "export const x = 1;\n"),
            _write(root / "src" / "server.spec.tsx", "export const x = 1;\n"),
            _write(root / "src" / "server.spec.jsx", "export const x = 1;\n"),
        ]

        default_files = set(cli._iter_files(root))
        assert default_files == set(keep), f"unexpected default files: {default_files}"

        all_files = set(cli._iter_files(root, include_tests=True))
        assert all_files == set(keep + skip)


def test_direct_file_and_nested_test_parent_still_scanned():
    with TemporaryDirectory() as temp:
        root = Path(temp)
        direct_test = _write(root / "tests" / "test_vuln.py")
        fixture_in_tests = _write(root / "tests" / "fixtures" / "server.py")

        # Direct path to a test file is always scanned even without include_tests.
        findings, _cands, analyzed, failed = cli.scan_tree(direct_test)
        assert analyzed == 1 and failed == 0 and len(findings) >= 1

        # Scanning a directory whose parent path contains "tests/" still scans its contents.
        findings2, _cands2, analyzed2, failed2 = cli.scan_tree(fixture_in_tests.parent)
        assert analyzed2 == 1 and failed2 == 0 and len(findings2) >= 1


def test_cli_include_tests_flag():
    with TemporaryDirectory() as temp:
        root = Path(temp)
        _write(root / "src" / "safe.py", "x = 1\n")
        _write(root / "tests" / "test_vuln.py", _VULN_PY)

        proc_default = subprocess.run(
            [sys.executable, "-m", "argvguard.cli", "scan", str(root), "--json"],
            cwd=ROOT, check=True, capture_output=True, text=True,
        )
        rep_default = json.loads(proc_default.stdout)
        assert rep_default["analyzed"] == 1
        assert rep_default["findings"] == []

        proc_inc = subprocess.run(
            [sys.executable, "-m", "argvguard.cli", "scan", str(root), "--json", "--include-tests"],
            cwd=ROOT, check=True, capture_output=True, text=True,
        )
        rep_inc = json.loads(proc_inc.stdout)
        assert rep_inc["analyzed"] == 2
        assert len(rep_inc["findings"]) >= 1


def test_cli_sarif_output_and_reachable_only():
    mixed_py = dedent("""\
        import subprocess

        @mcp.tool()
        def tool_clone(url):
            subprocess.run(["git", "clone", url])

        def dev_helper(url):
            subprocess.run(["git", "clone", url])
    """)
    with TemporaryDirectory() as temp:
        root = Path(temp)
        _write(root / "src" / "server.py", mixed_py)
        out_file = root / "reports" / "out.sarif"

        proc = subprocess.run(
            [
                sys.executable, "-m", "argvguard.cli", "scan", str(root),
                "--format", "sarif", "--output", str(out_file),
                "--reachable-only", "--strict",
            ],
            cwd=ROOT, capture_output=True, text=True,
        )
        assert proc.returncode == 1
        assert proc.stdout == ""
        assert out_file.exists()
        sarif = json.loads(out_file.read_text(encoding="utf-8"))
        assert sarif["version"] == "2.1.0"
        results = sarif["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["properties"]["tool"] == "tool_clone"
        assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/server.py"

        # Non-MCP only file should pass --strict when --reachable-only is set.
        non_mcp = root / "only_cli"
        _write(non_mcp / "cli.py", _VULN_PY)
        proc_clean = subprocess.run(
            [
                sys.executable, "-m", "argvguard.cli", "scan", str(non_mcp),
                "--format", "sarif", "--reachable-only", "--strict",
            ],
            cwd=ROOT, capture_output=True, text=True,
        )
        assert proc_clean.returncode == 0
        assert json.loads(proc_clean.stdout)["runs"][0]["results"] == []

        # Conflicting --json and --format sarif must return exit code 2.
        proc_err = subprocess.run(
            [sys.executable, "-m", "argvguard.cli", "scan", str(root), "--json", "--format", "sarif"],
            cwd=ROOT, capture_output=True, text=True,
        )
        assert proc_err.returncode == 2
