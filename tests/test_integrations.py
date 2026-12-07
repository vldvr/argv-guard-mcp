"""Tests for pre-commit hooks, GitHub Actions Marketplace action.yml, and multi-path CLI scan."""
import io
import json
import re
import subprocess
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from argvguard import cli

REPO_ROOT = Path(__file__).resolve().parent.parent


def _parse_precommit_hooks(text: str) -> list[dict]:
    """Minimal parser for .pre-commit-hooks.yaml without requiring PyYAML."""
    hooks: list[dict] = []
    current: dict | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if line.startswith("- "):
            current = {}
            hooks.append(current)
            line = "  " + line[2:]
        if current is None:
            continue
        m = re.match(r"^\s{2}([a-zA-Z0-9_-]+):\s*(.*)$", line)
        if m:
            current[m.group(1)] = m.group(2).strip()
    return hooks


def test_precommit_hooks_manifest_valid():
    path = REPO_ROOT / ".pre-commit-hooks.yaml"
    assert path.exists(), ".pre-commit-hooks.yaml must exist at repository root"
    hooks = _parse_precommit_hooks(path.read_text(encoding="utf-8"))
    ids = [h["id"] for h in hooks]
    assert ids == ["argv-guard", "argv-guard-prompts", "argv-guard-repo"]

    for h in hooks:
        assert h.get("name"), f"hook {h['id']} missing name"
        assert h.get("entry", "").startswith("argv-guard scan"), f"unexpected entry for {h['id']}"
        assert h.get("language") == "python"
        assert "types_or" in h
        assert "python" in h["types_or"] and "go" in h["types_or"] and "ts" in h["types_or"]

    by_id = {h["id"]: h for h in hooks}
    assert by_id["argv-guard"]["pass_filenames"] == "true"
    assert by_id["argv-guard-prompts"]["pass_filenames"] == "true"
    assert "--check-prompts" in by_id["argv-guard-prompts"]["entry"]
    assert by_id["argv-guard-repo"]["pass_filenames"] == "false"


def test_action_yml_marketplace_requirements():
    path = REPO_ROOT / "action.yml"
    text = path.read_text(encoding="utf-8")

    name_m = re.search(r'^name:\s*"([^"]+)"', text, re.M)
    desc_m = re.search(r'^description:\s*"([^"]+)"', text, re.M)
    author_m = re.search(r'^author:\s*"([^"]+)"', text, re.M)
    assert name_m and name_m.group(1)
    assert desc_m and len(desc_m.group(1)) <= 125, (
        f"GitHub Marketplace requires description <= 125 chars, got {len(desc_m.group(1)) if desc_m else 0}"
    )
    assert author_m and author_m.group(1)

    # Branding required for Marketplace listing
    assert re.search(r'^branding:\s*$', text, re.M)
    assert re.search(r'^\s+icon:\s*"[a-z0-9-]+"', text, re.M)
    assert re.search(r'^\s+color:\s*"(white|yellow|blue|green|orange|red|purple|gray-dark)"', text, re.M)

    # Required inputs & outputs for v1.5+/v2.0 workflows
    for inp in ("mode", "path", "base-ref", "format", "output-file", "upload-sarif",
                "reachable-only", "check-prompts", "cwe", "strict", "include-tests",
                "python-version", "node-version", "go-version"):
        assert re.search(rf'^  {re.escape(inp)}:\s*$', text, re.M), f"missing input: {inp}"

    for out in ("sarif-file", "report-file", "exit-code"):
        assert re.search(rf'^  {re.escape(out)}:\s*$', text, re.M), f"missing output: {out}"

    assert 'using: "composite"' in text
    assert "verify-schema" in text
    assert "--check-prompts" in text


def test_action_yml_bash_blocks_syntax_valid():
    text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    # Extract indented bash blocks following `run: |`
    blocks = re.findall(r"run:\s*\|\n((?:        .*\n|\n)+)", text)
    assert len(blocks) >= 3, "expected at least 3 bash run blocks in action.yml"
    for idx, block in enumerate(blocks):
        script = "\n".join(line[8:] if line.startswith("        ") else line for line in block.splitlines())
        proc = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        assert proc.returncode == 0, f"bash syntax error in action.yml block {idx}: {proc.stderr}"


def test_cli_scan_multiple_paths_for_precommit(tmp_path):
    safe_py = tmp_path / "safe.py"
    safe_py.write_text(
        "def helper(x: str) -> str:\n    return x.strip()\n",
        encoding="utf-8",
    )
    vuln_py = tmp_path / "vuln.py"
    vuln_py.write_text(
        "import subprocess\n"
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('demo')\n"
        "@mcp.tool()\n"
        "def run_git(ref: str) -> str:\n"
        "    return subprocess.check_output(['git', 'log', ref], text=True)\n",
        encoding="utf-8",
    )

    # Two clean files -> exit 0 in --strict mode
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(["scan", str(safe_py), str(safe_py), "--format", "json", "--strict"])
    assert rc == 0, err.getvalue()
    payload = json.loads(out.getvalue())
    assert payload["analyzed"] == 2
    assert payload["finding_count"] == 0

    # Clean + vulnerable file -> exit 1 in --strict mode and finding reported
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(["scan", str(safe_py), str(vuln_py), "--format", "json", "--strict"])
    assert rc == 1
    payload = json.loads(out.getvalue())
    assert payload["analyzed"] == 2
    assert payload["finding_count"] >= 1

    # Nonexistent path in multi-path call -> exit 2
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(["scan", str(safe_py), str(tmp_path / "missing.py")])
    assert rc == 2
