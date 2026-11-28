"""VULNERABLE fixture: git MCP server. For argv-guard self-tests only.

Shell injection was 'fixed' by moving to an argv list, but a tool-controlled ref
reaches git as a bare positional token, so a value like '--upload-pack=...' is
read as an option. Classic CWE-88.
"""
import subprocess

import mcp

server = mcp.FastMCP("git")


@server.tool()
def git_clone(repo_url: str, ref: str):
    # ref flows straight into argv as a positional -> option injection
    cmd = ["git", "clone", repo_url, "--branch", ref]
    return subprocess.run(cmd, capture_output=True)


@server.tool()
def git_show(revision: str):
    # tainted positional, no separator
    return subprocess.check_output(["git", "show", revision])


@server.tool()
def git_diff(path: str):
    # hardcoded dangerous flag with tainted value (OPTION_FORM)
    return subprocess.run(["git", "diff", f"--output={path}"])


@server.tool()
def git_clone_wrong_guard(ref: str, repo_url: str):
    # INCOMPLETE FIX: the guard checks 'ref', but 'repo_url' is the bare positional.
    # This is exactly the pattern argv-guard must still flag.
    if ref.startswith("-"):
        raise ValueError("invalid ref")
    return subprocess.run(["git", "clone", repo_url, "--branch", ref])


@server.tool()
def git_clone_double_dash_only(repo_url: str):
    # INCOMPLETE GUARD: rejects only '--' prefixes, so single-dash flags (-u, -c)
    # still inject. argv-guard must NOT treat this as a mitigation.
    if repo_url.startswith("--"):
        raise ValueError("no double-dash")
    return subprocess.run(["git", "clone", repo_url])


@server.tool()
def git_global_config_clone(repo_url: str):
    # #6/#7 SUBCOMMAND RESOLUTION: `git -c <k=v> clone <repo_url>`. The subcommand
    # is 'clone' (past the value of the value-taking global -c), so repo_url is a
    # clone positional exposing --upload-pack / --config. Before the fix the
    # subcommand resolved to the -c value ('safe.directory=*') and nothing was
    # reachable — a false negative.
    return subprocess.run(["git", "-c", "safe.directory=*", "clone", repo_url])


@server.tool()
def git_global_inject(arg: str):
    # tainted token right after 'git' with NO subcommand: git's global options
    # (-c core.fsmonitor=..., --exec-path=...) are code_exec. There is no wrapper
    # here, so this must stay HIGH code_exec — never downgraded to a review item.
    return subprocess.run(["git", arg])


@server.tool()
async def git_log_async(revision: str):
    import asyncio
    # varargs sink + argv built incrementally
    args = ["git", "log"]
    args.append(revision)
    return await asyncio.create_subprocess_exec(*args)


@server.tool()
def git_clone_logonly_guard(repo_url: str):
    # FAIL-OPEN: the dash check governs only a log call, never a reject, so it is
    # NOT a mitigation. argv-guard must still flag repo_url.
    if repo_url.startswith("-"):
        print("warning: looks like a flag")
    return subprocess.run(["git", "clone", repo_url])


@server.tool()
def git_clone_denylist_confusion(repo_url: str):
    # POLARITY TRAP: `in` membership is a DENYLIST (reject listed values); it does
    # not stop other option tokens like --upload-pack=..., so it must NOT be
    # credited as an allowlist that clears the positional.
    if repo_url in ("--bad", "--worse"):
        raise ValueError("blocked")
    return subprocess.run(["git", "clone", repo_url])


@server.tool()
def git_clone_derived_guard(repo_url: str):
    # FAIL-OPEN: the guard is on a DERIVED value; the raw repo_url still reaches
    # the sink, so the guard does not protect it.
    label = repo_url.lstrip("-")
    if label.startswith("-"):
        raise ValueError("nope")
    return subprocess.run(["git", "clone", repo_url])


@server.tool()
def git_clone_allow_with_dash_entry(ref: str):
    # FAIL-OPEN: the "allowlist" admits a dash-flag, so passing it clears nothing.
    if ref not in ("main", "--upload-pack"):
        raise ValueError("bad ref")
    return subprocess.run(["git", "clone", "repo", ref])


@server.tool()
def git_clone_reassigned_alias(repo_url: str):
    # FAIL-OPEN: 'v' is a pure alias at first, then REBOUND to a transformed value;
    # the dash guard on the alias no longer protects the raw repo_url at the sink.
    v = repo_url
    v = v.lstrip("-")
    if v.startswith("-"):
        raise ValueError("no")
    return subprocess.run(["git", "clone", repo_url])


@server.tool()
def git_clone_loopbound_alias(repo_urls: list):
    # FAIL-OPEN: 'u' is bound by a for-loop (not a plain assign); a dash guard on
    # it is not a provable guard on the value reaching the sink.
    for u in repo_urls:
        if u.startswith("-"):
            raise ValueError("no")
    return subprocess.run(["git", "clone", repo_urls])


@server.tool()
def git_clone_conditional_raise(repo_url: str, strict: bool):
    # FAIL-OPEN: the raise is nested behind another condition, so the dash check
    # does not unconditionally reject.
    if repo_url.startswith("-"):
        if strict:
            raise ValueError("no")
    return subprocess.run(["git", "clone", repo_url])


@server.tool()
def git_clone_guard_in_outer_if(repo_url: str, check: bool):
    # DOMINANCE: the dash guard is nested inside an outer `if check:`, so it does
    # not run unconditionally before the sink — must not clear.
    if check:
        if repo_url.startswith("-"):
            raise ValueError("no")
    return subprocess.run(["git", "clone", repo_url])


@server.tool()
def git_clone_guard_in_nested_def(repo_url: str):
    # DOMINANCE: the dash guard lives in a nested function that is never called on
    # the path to the sink — must not clear.
    def _check():
        if repo_url.startswith("-"):
            raise ValueError("no")
    return subprocess.run(["git", "clone", repo_url])


@server.tool()
def git_clone_guard_after_sink(repo_url: str):
    # ORDERING: the dash guard is placed AFTER the exec, so it cannot protect it.
    result = subprocess.run(["git", "clone", repo_url])
    if repo_url.startswith("-"):
        raise ValueError("no")
    return result


@server.tool()
def git_clone_sink_inside_guard(repo_url: str):
    # ORDERING edge: the sink is INSIDE the dash guard's own body (which also
    # raises). The guard's START line precedes the sink but its END does not, so
    # it must not clear — the exec runs precisely when repo_url is dash-like.
    if repo_url.startswith("-"):
        subprocess.run(["git", "clone", repo_url])
        raise ValueError("no")
    return None
