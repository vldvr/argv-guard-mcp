"""SAFE fixtures: each uses a correct mitigation. argv-guard must NOT flag these.

Also includes benign cases that must not become false positives.
"""
import subprocess
from typing import Literal

import mcp

server = mcp.FastMCP("safe")


@server.tool()
def git_show_eoo(revision: str):
    # correct end-of-options separator for git
    return subprocess.run(["git", "show", "--end-of-options", revision])


@server.tool()
def git_clone_both_guarded(ref: str, repo_url: str):
    # both positionals guarded
    if ref.startswith("-") or repo_url.startswith("-"):
        raise ValueError("invalid input")
    return subprocess.run(["git", "clone", repo_url, "--branch", ref])


@server.tool()
def kubectl_get_enum(verb: Literal["get", "describe"], name: str):
    # name after -- separator; verb constrained by schema
    if name.startswith("-"):
        raise ValueError("bad name")
    return subprocess.run(["kubectl", verb, "--", name])


@server.tool()
def git_commit_message(message: str):
    # message is the VALUE of a benign flag, not a positional -> not a finding
    return subprocess.run(["git", "commit", "-m", message])


@server.tool()
def echo_unknown_binary(text: str):
    # binary not in KB -> out of scope, no finding
    return subprocess.run(["cowsay", text])


@server.tool()
def git_log_count(count: str):
    # #6/#7 canonical: 'count' is the value of the value-taking flag -n (git log
    # -n <number>), a benign option value — NOT a positional. Must stay cleared.
    return subprocess.run(["git", "log", "-n", count])


@server.tool()
def kubectl_apply_file(path: str):
    # #6/#7 canonical: in `kubectl apply`, -f IS --filename (value-taking), so
    # 'path' is its option value, not a positional. Must stay cleared.
    return subprocess.run(["kubectl", "apply", "-f", path])


@server.tool()
def git_checkout_allowlist(ref: str):
    # SAFE: a real allowlist (reject anything NOT in the allowed set). Correct
    # polarity + governs a raise, so argv-guard must clear it.
    if ref not in ("main", "develop", "release"):
        raise ValueError("unknown ref")
    return subprocess.run(["git", "checkout", ref])
