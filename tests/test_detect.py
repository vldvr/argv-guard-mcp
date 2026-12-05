"""End-to-end detection tests over the fixtures."""
from pathlib import Path

from argvguard.model import Confidence, Effect, Role
from argvguard.static import detect, tsjs_backend
from argvguard.static.python_backend import scan_file

FIX = Path(__file__).parent / "fixtures"


def _scan(name):
    out = []
    for cand in scan_file(FIX / name).candidates:
        out.extend(detect.detect(cand))
    return out


def _scan_ts(name):
    out = []
    for cand in tsjs_backend.scan_file(FIX / name).candidates:
        out.extend(detect.detect(cand))
    return out


def _node() -> bool:
    return tsjs_backend.node_available() is not None


def test_vuln_git():
    f = _scan("vuln_git_server.py")
    by_tool = {x.tool_name: x for x in f}
    assert by_tool["git_clone"].effect == Effect.CODE_EXEC
    assert by_tool["git_clone"].role == Role.POSITIONAL
    assert by_tool["git_clone"].confidence == Confidence.HIGH
    # git show is file_write via --output, NOT code_exec (verified against real git)
    assert by_tool["git_show"].effect == Effect.FILE_WRITE
    # hardcoded dangerous flag with tainted value
    assert by_tool["git_diff"].effect == Effect.FILE_WRITE
    assert by_tool["git_diff"].role == Role.OPTION_FORM


def test_git_global_inject_stays_high_code_exec():
    # `git <tainted>` with no subcommand exposes global -c / --exec-path (code_exec);
    # with no wrapper it must stay HIGH, never be downgraded to a review item.
    f = _scan("vuln_git_server.py")
    g = next(x for x in f if x.tool_name == "git_global_inject")
    assert g.effect == Effect.CODE_EXEC
    assert g.confidence == Confidence.HIGH


def test_incomplete_fix_still_flagged():
    # guard on 'ref' does not protect the bare positional 'repo_url'
    f = _scan("vuln_git_server.py")
    wg = next(x for x in f if x.tool_name == "git_clone_wrong_guard")
    assert wg.source_param == "repo_url"
    assert wg.effect == Effect.CODE_EXEC


def test_varargs_and_incremental_argv():
    # create_subprocess_exec(*args) with args built via append
    f = _scan("vuln_git_server.py")
    assert any(x.tool_name == "git_log_async" for x in f)


def test_double_dash_only_guard_is_not_a_mitigation():
    # a `.startswith("--")` guard does not stop single-dash option injection
    f = _scan("vuln_git_server.py")
    assert any(x.tool_name == "git_clone_double_dash_only" for x in f)


def test_guard_must_dominate_and_precede_the_sink():
    # the dominance/ordering finding: a dash guard nested in an outer `if`, one in
    # a nested def, and one placed after the sink must all FAIL to clear repo_url.
    f = _scan("vuln_git_server.py")
    for tool in ("git_clone_guard_in_outer_if", "git_clone_guard_in_nested_def",
                 "git_clone_guard_after_sink", "git_clone_sink_inside_guard"):
        assert any(x.tool_name == tool and x.source_param == "repo_url" for x in f), tool


def test_vuln_kubectl():
    f = _scan("vuln_kubectl_server.py")
    assert {x.tool_name for x in f} == {"kubectl_get", "port_forward",
                                        "kubectl_bool_flag_positional",
                                        "kubectl_logs_follow_positional"}
    assert all(x.binary == "kubectl" for x in f)
    assert any(x.effect == Effect.SSRF for x in f)


def test_positional_after_boolean_flag_is_flagged():
    # #6/#7: a tainted token after the BOOLEAN flag --all-namespaces is a bare
    # positional, not that flag's value, so it must be flagged (not dropped).
    f = _scan("vuln_kubectl_server.py")
    bf = next(x for x in f if x.tool_name == "kubectl_bool_flag_positional")
    assert bf.role == Role.POSITIONAL
    assert bf.source_param == "name"


def test_subcommand_resolved_past_value_taking_global():
    # #6/#7: `git -c <k=v> clone <repo_url>` resolves the subcommand to 'clone'
    # (skipping the -c value), so repo_url is a clone positional (code_exec).
    f = _scan("vuln_git_server.py")
    g = next(x for x in f if x.tool_name == "git_global_config_clone")
    assert g.subcommand == "clone"
    assert g.effect == Effect.CODE_EXEC
    assert g.source_param == "repo_url"


def test_value_taking_flag_value_not_flagged():
    # #6/#7 canonical: `git log -n <count>` — count is the value of value-taking
    # -n, a benign option value, so it must stay cleared.
    assert not any(x.tool_name == "git_log_count" for x in _scan("safe_server.py"))


def test_short_flag_arity_is_subcommand_scoped():
    # `kubectl logs -f <name>`: -f is boolean --follow for logs, so name is a bare
    # positional and must be flagged...
    f = _scan("vuln_kubectl_server.py")
    lf = next(x for x in f if x.tool_name == "kubectl_logs_follow_positional")
    assert lf.role == Role.POSITIONAL and lf.source_param == "name"
    # ...while `kubectl apply -f <path>`: -f is --filename (value-taking), so path
    # is its option value and stays cleared.
    assert not any(x.tool_name == "kubectl_apply_file" for x in _scan("safe_server.py"))


def test_safe_has_no_findings():
    assert _scan("safe_server.py") == []


def test_mitigation_must_govern_a_reject():
    # a dash check that only logs (never raises) is NOT a mitigation
    f = _scan("vuln_git_server.py")
    assert any(x.tool_name == "git_clone_logonly_guard" and x.source_param == "repo_url"
               for x in f), "log-only guard must not clear the finding"


def test_denylist_membership_is_not_an_allowlist_clear():
    # `if x in (bad,...): raise` is a denylist on a raw value; it must not be
    # miscredited as an allowlist that clears the positional
    f = _scan("vuln_git_server.py")
    assert any(x.tool_name == "git_clone_denylist_confusion" and x.source_param == "repo_url"
               for x in f), "denylist membership must not clear the finding"


def test_real_allowlist_still_clears():
    # `if x not in (allowed,...): raise` is a correct allowlist and must clear
    assert not any(x.tool_name == "git_checkout_allowlist" for x in _scan("safe_server.py"))


def test_guard_on_derived_value_does_not_clear():
    # guard on `label = url.lstrip('-')` must not clear the raw url reaching the sink
    f = _scan("vuln_git_server.py")
    assert any(x.tool_name == "git_clone_derived_guard" and x.source_param == "repo_url" for x in f)


def test_allowlist_with_a_dash_entry_does_not_clear():
    # an "allowlist" that admits a dash-flag is not a provable mitigation
    f = _scan("vuln_git_server.py")
    assert any(x.tool_name == "git_clone_allow_with_dash_entry" for x in f)


def test_reassigned_alias_is_not_pure():
    # a guard on an alias that was later rebound to a transformed value must not
    # clear the raw param still reaching the sink
    f = _scan("vuln_git_server.py")
    assert any(x.tool_name == "git_clone_reassigned_alias" and x.source_param == "repo_url"
               for x in f)


def test_loop_bound_name_is_not_a_pure_alias():
    # a name bound by a for-loop (not a plain assign) is not provably unchanged
    f = _scan("vuln_git_server.py")
    assert any(x.tool_name == "git_clone_loopbound_alias" for x in f)


def test_conditional_raise_is_not_an_unconditional_reject():
    # a raise nested behind a further condition does not make the guard reject
    f = _scan("vuln_git_server.py")
    assert any(x.tool_name == "git_clone_conditional_raise" and x.source_param == "repo_url"
               for x in f)


def test_ts_vuln_server():
    if not _node():
        return  # TS backend needs Node.js; skip when absent
    f = _scan_ts("vuln_server.ts")
    by = {x.tool_name: x for x in f}
    assert by["git_clone"].effect == Effect.CODE_EXEC
    assert by["git_clone"].source_param == "repoUrl"
    assert any(x.tool_name == "kubectl_get" for x in f)
    # OPTION_FORM via template `--output=${outPath}`
    assert by["git_diff"].role == Role.OPTION_FORM
    assert by["git_diff"].effect == Effect.FILE_WRITE


def test_ts_safe_server():
    if not _node():
        return
    assert _scan_ts("safe_server.ts") == []


def test_ts_inline_mitigation_is_cfg_and_polarity_aware():
    # #5/#8 in the TS backend: an inline dash check that only logs, and a
    # BLOCKED.includes(x) denylist, no longer clear; a real !ALLOWED.includes(x)
    # allowlist governing a throw still does.
    if not _node():
        return
    tools = {x.tool_name for x in _scan_ts("vuln_server.ts")}
    assert "log_only_dash" in tools          # dash check never throws
    assert "denylist_includes" in tools      # includes() is a denylist, not allowlist
    assert _scan_ts("safe_server.ts") == []  # real allowlist still clears


def test_ts_inline_guard_dominance_and_ordering():
    # parity with the Python backend: a TS inline guard clears only when it is a
    # top-level guard that lexically precedes the sink.
    if not _node():
        return
    tools = {x.tool_name for x in _scan_ts("vuln_server.ts")}
    for t in ("ts_guard_after_sink", "ts_guard_in_outer_if",
              "ts_guard_in_nested_cb", "ts_sink_inside_guard"):
        assert t in tools, t


def test_ts_role_and_subcommand_fix():
    # #6/#7 in the TS backend too: positional-after-boolean and subcommand-past a
    # value-taking global are both resolved in the one engine.
    if not _node():
        return
    f = _scan_ts("vuln_server.ts")
    by = {x.tool_name: x for x in f}
    assert by["kubectl_bool_positional"].role == Role.POSITIONAL
    assert by["git_global_config_clone"].subcommand == "clone"
    assert by["git_global_config_clone"].effect == Effect.CODE_EXEC


def test_benign_flag_value_not_flagged():
    # git commit -m <message> : message is a benign option value
    f = _scan("safe_server.py")
    assert not any(x.tool_name == "git_commit_message" for x in f)


def test_git_show_not_code_exec_after_subcommand():
    # global -c / --exec-path must NOT be offered for a token after the subcommand
    f = _scan("vuln_git_server.py")
    show = next(x for x in f if x.tool_name == "git_show")
    assert "-c" not in show.dangerous_options
    assert show.effect == Effect.FILE_WRITE


def test_python_truthy_and_dash_guard_and_return_clear():
    from argvguard.static.python_backend import scan_source

    src = '''
import subprocess

ALLOWED_MODES = ("values", "chart", "readme")

@mcp.tool()
def guarded_and_raise(ref: str | None = None):
    if ref and ref.startswith("-"):
        raise ValueError("bad ref")
    subprocess.run(["git", "branch", ref])

@mcp.tool()
def guarded_is_not_none_return(ref: str | None = None):
    if ref is not None and ref.startswith("-"):
        return {"error": "bad ref"}
    subprocess.run(["git", "branch", ref])

@mcp.tool()
def unguarded_other_conjunct(ref: str, strict: bool):
    if strict and ref.startswith("-"):
        raise ValueError("bad ref")
    subprocess.run(["git", "branch", ref])

@mcp.tool()
def module_allowlist_return(what: str):
    if what not in ALLOWED_MODES:
        return {"error": "bad mode"}
    subprocess.run(["helm", "show", what, "mychart"])
'''
    findings = []
    for c in scan_source(src, "guards.py"):
        findings.extend(detect.detect(c))
    flagged = {(x.tool_name, x.source_param) for x in findings}
    assert ("guarded_and_raise", "ref") not in flagged
    assert ("guarded_is_not_none_return", "ref") not in flagged
    assert ("module_allowlist_return", "what") not in flagged
    assert ("unguarded_other_conjunct", "ref") in flagged


def test_literal_non_dash_prefix_not_flag_injectable():
    from argvguard.static.python_backend import scan_source

    src = '''
import subprocess

@mcp.tool()
def prefixed_safe(name: str):
    subprocess.run(["kubectl", "get", f"pod/{name}"])

@mcp.tool()
def unprefixed_vuln(kind: str, name: str):
    subprocess.run(["kubectl", "port-forward", f"{kind}/{name}"])

@mcp.tool()
def prefixed_option_value_still_vuln(path: str):
    subprocess.run(["ffmpeg", "-i", f"http://{path}", "out.mp4"])
'''
    findings = []
    for c in scan_source(src, "prefix.py"):
        findings.extend(detect.detect(c))
    flagged = {(x.tool_name, x.source_param, x.role) for x in findings}
    assert ("prefixed_safe", "name", Role.POSITIONAL) not in flagged
    assert ("unprefixed_vuln", "kind", Role.POSITIONAL) in flagged
    assert ("prefixed_option_value_still_vuln", "path", Role.OPTION_VALUE) in flagged


def test_ts_truthy_and_dash_guard_and_literal_prefix():
    if not _node():
        return
    import tempfile
    src = '''
import { execFile } from "child_process";

export function guardedReturn(ref?: string) {
  if (ref && ref.startsWith("-")) {
    return { error: "bad" };
  }
  execFile("git", ["branch", ref || "main"]);
}

export function prefixedOperand(name: string) {
  execFile("kubectl", ["get", `pod/${name}`]);
}
'''
    with tempfile.NamedTemporaryFile("w", suffix=".ts", delete=False) as tf:
        tf.write(src)
        path = Path(tf.name)
    try:
        findings = []
        for c in tsjs_backend.scan_file(path).candidates:
            findings.extend(detect.detect(c))
        assert not findings, findings
    finally:
        path.unlink(missing_ok=True)
