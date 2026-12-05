"""Cross-function / cross-file tool-reachability tests (TS/JS backend).

Needs Node (the extractor); returns early when it is absent, like the other TS
tests. The ground-truth shape is mcp-server-kubernetes: a CallTool dispatch that
calls named handlers in other files, which call exec helpers. argv-guard must
mark those exec sites tool-reachable with a resolved chain, WITHOUT tagging a
same-named function in an unrelated file or a CLI-only command path.
"""
from pathlib import Path

from argvguard import cli
from argvguard.model import Confidence
from argvguard.static import tsjs_backend

FIX = Path(__file__).parent / "fixtures"


def _node() -> bool:
    return tsjs_backend.node_available() is not None


def _tools_by_site(sub):
    """Map (fn name, basename of file) -> Tool for every candidate in the tree."""
    _f, cands, _a, _fl = cli.scan_tree(FIX / sub)
    return {(c.tool.name, Path(c.tool.file).name): c.tool for c in cands}


def test_dispatch_reaches_imported_handler():
    if not _node():
        return
    tools = _tools_by_site("ts_reach")
    # gitClone is imported by index.ts and called straight from the dispatch.
    gc = tools.get(("gitClone", "handlers.ts"))
    assert gc is not None
    assert gc.tool_reachable is True and gc.reach_grade == "resolved"
    assert gc.reach_chain and "CallTool" in gc.reach_chain[0]
    assert gc.is_mcp_tool is False  # reachable, not itself a registered handler


def test_dispatch_reaches_handler_through_helper():
    if not _node():
        return
    tools = _tools_by_site("ts_reach")
    # chain: CallTool dispatch -> kubectlGet -> execKubectl (same-file helper)
    helper = tools.get(("execKubectl", "handlers.ts"))
    assert helper is not None, "expected an exec candidate in handlers.ts execKubectl"
    assert helper.tool_reachable is True
    assert helper.reach_grade == "resolved"
    assert helper.reach_chain and "CallTool" in helper.reach_chain[0]
    assert "kubectlGet" in helper.reach_chain and "execKubectl" in helper.reach_chain[-1]


def test_cli_command_path_is_not_tool_reachable():
    if not _node():
        return
    tools = _tools_by_site("ts_reach")
    cli_build = tools.get(("cliBuild", "handlers.ts"))
    assert cli_build is not None
    # reached only through program.command().action(), never a tool entry point
    assert cli_build.tool_reachable is False


def test_same_named_function_in_unrelated_file_stays_unreachable():
    if not _node():
        return
    tools = _tools_by_site("ts_reach")
    stray = tools.get(("execKubectl", "unrelated.ts"))
    assert stray is not None
    # name collides with the real helper, but no edge resolves to THIS file
    assert stray.tool_reachable is False


def test_reachable_helper_finding_is_high_confidence():
    if not _node():
        return
    findings, _c, _a, _f = cli.scan_tree(FIX / "ts_reach")
    # reachable positional git/kubectl injections on a resolved chain -> HIGH;
    # the CLI-only cliBuild stays MEDIUM (not reachable from a tool).
    reachable_names = {"gitClone", "kubectlGet", "execKubectl"}
    high = [f for f in findings if f.confidence == Confidence.HIGH]
    assert {f.tool_name for f in high} & reachable_names, \
        "reachable handlers/helpers should be HIGH"
    cli_findings = [f for f in findings if f.tool_name == "cliBuild"]
    assert cli_findings and all(f.confidence == Confidence.MEDIUM for f in cli_findings)


def test_argv_array_forwarded_to_fixed_binary_helper():
    if not _node():
        return
    findings, candidates, _, failed = cli.scan_tree(FIX / "ts_argv_forward")
    assert failed == 0
    assert sorted(c.tool.name for c in candidates) == ["imported", "local"]
    for candidate in candidates:
        assert candidate.site.binary == "git"
        assert candidate.subcommand == "show"
        assert candidate.site.argv[2].source_param == "revision"
    assert sorted(f.tool_name for f in findings) == ["imported", "local"]
    assert all(f.confidence == Confidence.HIGH for f in findings)


def test_ts_argv_slice_concat_and_spread():
    if not _node():
        return
    from tempfile import TemporaryDirectory
    from textwrap import dedent

    with TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "server.ts").write_text(dedent("""\
            import { spawn, execFile } from "node:child_process";
            declare const server: any;
            declare function buildCommand(input: any): string[];

            server.tool("curl_slice", ({ url }: { url: string }) => {
              const args = ["curl", "-s", url];
              return spawn("curl", args.slice(1), { shell: false });
            });

            server.tool("rg_tainted_slice", ({ pattern }: { pattern: string }) => {
              const cmd = buildCommand(pattern);
              return spawn("rg", cmd.slice(1), { shell: false });
            });

            server.tool("git_concat", ({ url }: { url: string }) => {
              const base = ["clone"];
              return execFile("git", base.concat([url]));
            });

            server.tool("git_spread", ({ rev }: { rev: string }) => {
              const base = ["show"];
              return execFile("git", [...base, rev]);
            });
        """), encoding="utf-8")

        findings, _c, _a, failed = cli.scan_tree(root)

    assert failed == 0
    by_tool = {f.tool_name: f for f in findings}
    assert by_tool["curl_slice"].binary == "curl"
    assert by_tool["rg_tainted_slice"].binary == "rg"
    assert by_tool["git_concat"].binary == "git" and by_tool["git_concat"].subcommand == "clone"
    assert by_tool["git_spread"].binary == "git" and by_tool["git_spread"].subcommand == "show"
    assert all(by_tool[k].confidence == Confidence.HIGH for k in by_tool)

