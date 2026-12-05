"""Python subprocess inventory should identify helpers called by MCP tools."""
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent

from argvguard import cli
from argvguard.model import Confidence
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


def test_nested_tool_decorator_reaches_helpers():
    with TemporaryDirectory() as temp:
        root = Path(temp)
        pkg = root / "src" / "k8s"
        pkg.mkdir(parents=True)
        (pkg / "runner.py").write_text(dedent("""
            import subprocess

            def run_kubectl(arg):
                subprocess.run(["kubectl", "get", arg])

            def unused_helper(arg):
                subprocess.run(["kubectl", "get", arg])
        """), encoding="utf-8")
        (pkg / "tools.py").write_text(dedent("""
            import subprocess
            from .runner import run_kubectl

            def _local_helper(chart):
                subprocess.run(["helm", "install", "rel", chart])

            def register_tools(mcp):
                @mcp.tool()
                def get_pod(name):
                    return run_kubectl(name)

                @mcp.tool(name="install")
                def install_chart(chart):
                    return _local_helper(chart)

                @mcp.tool()
                def direct_nested(repo):
                    subprocess.run(["git", "clone", repo])
        """), encoding="utf-8")

        findings, candidates, analyzed, failed = cli.scan_tree(root)

    assert failed == 0 and analyzed == 2
    by_name = {c.tool.name: c.tool for c in candidates}
    assert by_name["run_kubectl"].tool_reachable
    assert by_name["run_kubectl"].reach_chain == ["get_pod", "run_kubectl"]
    assert by_name["_local_helper"].tool_reachable
    assert by_name["_local_helper"].reach_chain == ["install_chart", "_local_helper"]
    assert by_name["direct_nested"].is_mcp_tool
    assert not by_name["unused_helper"].tool_reachable

    by_finding = {f.tool_name: f for f in findings}
    assert by_finding["direct_nested"].confidence == Confidence.HIGH


def test_dynamic_tool_registration_patterns():
    with TemporaryDirectory() as temp:
        root = Path(temp)
        pkg = root / "src" / "app"
        pkg.mkdir(parents=True)
        (pkg / "ops.py").write_text(dedent("""
            import subprocess

            def _exec_helper(target):
                subprocess.run(["kubectl", "get", target])

            def k8s_get(pod):
                return subprocess.run(["kubectl", "get", pod])

            def k8s_describe(pod):
                return _exec_helper(pod)

            def k8s_logs(pod):
                return subprocess.run(["kubectl", "logs", pod])

            def shadowed_target(pod):
                return subprocess.run(["kubectl", "get", pod])
        """), encoding="utf-8")
        (pkg / "main.py").write_text(dedent("""
            import subprocess
            from .ops import k8s_get, k8s_describe, k8s_logs, shadowed_target

            mcp = object()
            mcp.add_tool(k8s_logs)

            def register(server):
                server.tool()(k8s_get)
                server.tool(name="desc")(k8s_describe)

                def local_tool(url):
                    subprocess.run(["git", "clone", url])
                server.add_tool(fn=local_tool)

            def unrelated(server, shadowed_target):
                server.tool()(shadowed_target)
        """), encoding="utf-8")

        findings, candidates, analyzed, failed = cli.scan_tree(root)

    assert failed == 0 and analyzed == 2
    by_tool = {c.tool.name: c.tool for c in candidates}
    assert by_tool["k8s_get"].is_mcp_tool
    assert by_tool["k8s_logs"].is_mcp_tool
    assert by_tool["local_tool"].is_mcp_tool
    assert by_tool["_exec_helper"].tool_reachable
    assert by_tool["_exec_helper"].reach_chain == ["k8s_describe", "_exec_helper"]
    assert not by_tool["shadowed_target"].is_mcp_tool
    assert not by_tool["shadowed_target"].tool_reachable

    by_finding = {f.tool_name: f for f in findings}
    assert by_finding["k8s_get"].confidence == Confidence.HIGH
    assert by_finding["k8s_logs"].confidence == Confidence.HIGH
    assert by_finding["local_tool"].confidence == Confidence.HIGH
    assert by_finding["shadowed_target"].confidence == Confidence.MEDIUM
