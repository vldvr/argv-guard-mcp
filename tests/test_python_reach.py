"""Python subprocess inventory should identify helpers called by MCP tools."""
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent

from argvguard import cli
from argvguard.report.json_report import build_report


def test_python_tool_calls_across_modules():
    with TemporaryDirectory() as temp:
        root = Path(temp)
        package = root / "src" / "example"
        package.mkdir(parents=True)
        (package / "handlers.py").write_text(dedent("""
            from .bridge import bridge as forward
            from example.helpers import unrelated, overridden as replaced

            replaced = other_function

            @mcp.tool()
            async def report(label):
                await forward(label)
                replaced(label)

            @tool()
            def shadowed(label, unrelated):
                unrelated(label)
                def deferred():
                    hidden(label)

            from .helpers import hidden
        """), encoding="utf-8")
        (package / "bridge.py").write_text(dedent("""
            from example.helpers import run_report

            async def bridge(label):
                dispatch(label)

            def dispatch(label):
                run_report(label)
        """), encoding="utf-8")
        (package / "helpers.py").write_text(dedent("""
            import subprocess

            def run_report(label):
                subprocess.run(["echo", label])

            def unrelated(label):
                subprocess.run(["echo", label])

            def hidden(label):
                subprocess.run(["echo", label])

            def overridden(label):
                subprocess.run(["echo", label])
        """), encoding="utf-8")
        findings, candidates, analyzed, failed = cli.scan_tree(root)

    assert not findings and failed == 0 and analyzed == 3
    reached = [candidate.tool for candidate in candidates if candidate.tool.tool_reachable]
    assert len(reached) == 1
    assert reached[0].reach_chain == ["report", "bridge", "dispatch", "run_report"]
    assert reached[0].reach_grade == "call_only"
    assert not reached[0].is_mcp_tool
    report = build_report(candidates, analyzed, failed)
    assert report["exec_binaries"] == [
        {"binary": "echo", "kb_covered": False, "sites": 4,
         "tool_sites": 0, "reachable_sites": 1},
    ]
