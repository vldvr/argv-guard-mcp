"""Wrapper modeling + verify-fix tests.

These need Node.js (the TS extractor); when it is absent they return early, like
the other TS tests, rather than failing.
"""
from pathlib import Path

from argvguard import cli
from argvguard.model import Confidence
from argvguard.static import tsjs_backend

FIX = Path(__file__).parent / "fixtures"


def _node() -> bool:
    return tsjs_backend.node_available() is not None


def _scan(sub):
    findings, _c, _a, _f = cli.scan_tree(FIX / sub)
    return findings


# ---- guard name-collision: weakest-wins (no Node needed) ----
def test_guard_collision_keeps_weakest_policy():
    wp = tsjs_backend._weaker_policy
    deny_dash = {"kind": "deny_dash", "flags": [], "short": []}
    unknown = {"kind": "unknown", "flags": [], "short": []}
    # a strong deny_dash copy must never mask an unreadable (unknown) same-named one
    assert wp(deny_dash, unknown)["kind"] == "unknown"
    assert wp(unknown, deny_dash)["kind"] == "unknown"
    # two denylists collide to their INTERSECTION (the weaker, covers-fewer set)
    a = {"kind": "denylist", "flags": ["--server", "--token"], "short": []}
    b = {"kind": "denylist", "flags": ["--server"], "short": []}
    assert wp(a, b)["flags"] == ["--server"]
    # two allowlists collide to their UNION (allows more => clears fewer)
    x = {"kind": "allowlist", "flags": ["get"], "short": []}
    y = {"kind": "allowlist", "flags": ["get", "list"], "short": []}
    assert wp(x, y)["flags"] == ["get", "list"]


# ---- wrappers (handlers in a DIFFERENT file from the wrapper) ----
def test_wrapper_denylist_clears_kb_default_flags():
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    # cleared: denylist covers every kubectl _default flag the KB lists
    assert "get_clean" not in tools
    # cleared: inline deny_dash wrapper
    assert "inline_ok" not in tools
    # cleared: handler-level assertNotFlagLike(name) deny_dash guard
    assert "handler_guarded" not in tools


def test_wrapper_without_validation_brings_findings_back():
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    # a transparent passthrough wrapper is not a mitigation
    assert "raw_passthru" in tools
    # a "check" that only logs and never throws is not validation either
    assert "logonly_bad" in tools


def test_wrapper_denylist_missing_a_flag_is_a_residual():
    if not _node():
        return
    f = _scan("ts_wrappers")
    pf = [x for x in f if x.tool_name == "portforward_residual"]
    assert pf, "port-forward residual should be flagged"
    # only the uncovered flag remains; the denylist neutralized --server/-s
    assert pf[0].dangerous_options == ["--address"]
    # subcommand is the literal 'port-forward', so this is a real residual, not a
    # low-confidence subcommand-unresolved review item
    assert pf[0].confidence != Confidence.LOW


def test_allowlist_wrapper_clears():
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    assert "allowlist_ok" not in tools


def test_exact_match_denylist_not_trusted():
    # a `.has(rawToken)` denylist is bypassed by "--server=x"/"-s"; argv-guard must
    # report (wrapper policy not proven), never clear.
    if not _node():
        return
    f = _scan("ts_wrappers")
    em = [x for x in f if x.tool_name == "exactmatch_bad"]
    assert em, "an unnormalized raw-token denylist must not be trusted"
    assert any(m.kind == "wrapper_unproven" for m in em[0].mitigations_seen)


def test_logger_forward_does_not_hide_the_sink():
    # the wrapper's first (binary, argv) forward is a logger; the real execFileSync
    # must still be found, so the passthrough wrapper surfaces a finding.
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    assert "debugfirst_passthru" in tools


def test_conjunction_dash_is_not_deny_dash():
    # `if (a.startsWith("-") && looksBad(a)) throw` rejects only SOME dash tokens,
    # so it must not clear the positional.
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    assert "conjunction_bad" in tools


def test_continue_guard_clause_is_a_denylist():
    # `if (!DENY.has(norm(a))) continue; throw` is a denylist, not an allowlist;
    # it covers the KB _default flags, so the site clears.
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    assert "continue_denylist_ok" not in tools


# ---- #1/#2: a guard counts only when it tests the forwarded argv param ----
def test_dash_check_on_local_constant_is_not_a_guard():
    # the wrapper's leading-dash test inspects a hardcoded local, not the argv it
    # forwards, so it must NOT be read as deny_dash -> the site stays a finding.
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    assert "fakeguard_bad" in tools


def test_guard_credited_only_at_the_index_it_tests():
    # assertNotFlagLike tests arg 0; passing the tainted value as arg 1 must not
    # clear it (before #1/#2 every tainted argument was credited).
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    assert "wrongindex_bad" in tools


def test_guard_bound_to_second_param_clears():
    # a deny_dash guard that tests its second parameter clears the finding when
    # the tainted value is actually passed at that index (testsParam=1).
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    assert "secondarg_ok" not in tools


def test_fixed_index_check_is_not_a_whole_argv_guard():
    # a dash check on args[0] only covers the first slot, not the positional at
    # args[1], so it must NOT be read as deny_dash.
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    assert "firstonly_bad" in tools


def test_dash_check_on_transformed_value_does_not_clear():
    # a leading-dash test on a value with its dashes stripped can never fire, so
    # it must not be credited as a guard.
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    assert "transformed_bad" in tools


def test_guard_function_dominance_and_ordering():
    # the assertNotFlagLike (GUARDS) path obeys the same dominance rule: a guard
    # call in an outer if or a nested callback does not clear, nor does a top-level
    # guard protect a sink inside a nested function; a guard in a top-level try
    # (the real-handler idiom) still clears.
    if not _node():
        return
    tools = {x.tool_name for x in _scan("ts_wrappers")}
    assert "guardfn_outer_if" in tools        # guard nested in an outer if
    assert "guardfn_nested_cb" in tools       # guard in a nested callback
    assert "guardfn_sink_nested" in tools     # sink in a nested callback
    assert "guardfn_try_swallow" in tools     # catch swallows; sink after the try
    assert "guardfn_short_circuit" in tools   # guard is the RHS of `&&`
    assert "guardfn_sink_in_method" in tools  # sink inside an object method
    assert "guardfn_in_try_ok" not in tools   # guard in a top-level try still clears


# ---- verify-fix ----
def test_verify_fix_buckets():
    if not _node():
        return
    r = cli.verify_fix(FIX / "verifyfix" / "before", FIX / "verifyfix" / "after")
    fixed = {k[0] for k, _ in r["fixed"]}
    remaining = {k[0] for k, _ in r["remaining"]}
    vanished = {k[0] for k in r["vanished"]}

    assert "get_fixed" in fixed            # now routed through the validating wrapper
    assert "get_remaining" in remaining    # still a raw execFileSync
    assert "get_vanished" in vanished      # exec site gone -> unverified, not "fixed"
    assert not r["new"]                    # no regressions introduced


def test_fixed_wrapper_options_arg_and_cross_spawn():
    if not _node():
        return
    from tempfile import TemporaryDirectory
    from textwrap import dedent

    with TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "git_runner.ts").write_text(dedent("""\
            import spawn from "cross-spawn";
            import { execFile } from "node:child_process";

            export function runGitCrossSpawn(args: string[], cwd = ".") {
              return spawn("git", args, { cwd, stdio: "pipe" });
            }

            export function runGitWithOpts(args: string[], opts: any) {
              return execFile("git", args, opts);
            }
        """), encoding="utf-8")
        (root / "server.ts").write_text(dedent("""\
            import { runGitCrossSpawn, runGitWithOpts } from "./git_runner";
            declare const server: any;

            server.tool("cross_clone", ({ url }: { url: string }) => {
              return runGitCrossSpawn(["clone", url]);
            });

            server.tool("opts_show", ({ rev }: { rev: string }) => {
              return runGitWithOpts(["show", rev], { timeout: 5000 });
            });
        """), encoding="utf-8")

        findings, _c, _a, failed = cli.scan_tree(root)

    assert failed == 0
    by_tool = {f.tool_name: f for f in findings}
    assert "cross_clone" in by_tool and by_tool["cross_clone"].binary == "git"
    assert by_tool["cross_clone"].subcommand == "clone"
    assert "opts_show" in by_tool and by_tool["opts_show"].binary == "git"
    assert by_tool["opts_show"].subcommand == "show"

