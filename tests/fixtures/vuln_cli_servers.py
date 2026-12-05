"""VULNERABLE fixtures: MCP servers wrapping common CLI tools. Self-tests only.

Each tool forwards a tool-controlled value into an argv list. Where the value is a
bare positional (or spliced into a dangerous flag) it is argument injection (CWE-88).
The *_safe tools pass the value only as the argument of a non-dangerous value-taking
flag, so there is nothing to inject — argv-guard must NOT flag them.
"""
import subprocess

import mcp

server = mcp.FastMCP("cli")


# ---- curl ----------------------------------------------------------------
@server.tool()
def curl_fetch(url: str):
    # tainted positional URL -> attacker can pass -o/--config/-x etc.
    return subprocess.run(["curl", "-sS", url], capture_output=True)


@server.tool()
def curl_header_safe(url_header: str):
    # value of -H (value-taking, not dangerous); fixed URL. No injection point.
    return subprocess.run(["curl", "-H", url_header, "https://api.example.com/"])


# ---- wget ----------------------------------------------------------------
@server.tool()
def wget_get(target: str):
    return subprocess.run(["wget", target])


# ---- tar -----------------------------------------------------------------
@server.tool()
def tar_add(member: str):
    # the archive slot is -f's operand (read verbatim), NOT injectable; the real
    # CWE-88 vector is a tainted FILE MEMBER, which GNU tar parses for options
    # (e.g. --checkpoint-action=exec=...). -czf is complete, so `member` is a bare
    # operand after it.
    return subprocess.run(["tar", "-czf", "/tmp/out.tgz", member])


@server.tool()
def curl_separator_safe(url: str):
    # a '--' before the tainted URL stops curl option parsing -> no injection
    return subprocess.run(["curl", "-sS", "--", url])


@server.tool()
def ssh_separator_safe(host: str):
    # ssh honors '--'; the tainted token is then the destination, not an option
    return subprocess.run(["ssh", "--", host, "uptime"])


# ---- ssh -----------------------------------------------------------------
@server.tool()
def ssh_connect(host: str):
    return subprocess.run(["ssh", host, "uptime"])


# ---- scp -----------------------------------------------------------------
@server.tool()
def scp_copy(remote: str):
    return subprocess.run(["scp", remote, "/tmp/out"])


# ---- rsync ---------------------------------------------------------------
@server.tool()
def rsync_pull(src: str):
    return subprocess.run(["rsync", "-a", src, "/data/"])


# ---- psql ----------------------------------------------------------------
@server.tool()
def psql_query(dbname: str):
    # tainted dbname positional -> -c/-o/-f injection
    return subprocess.run(["psql", dbname])


# ---- docker (subcommands) ------------------------------------------------
@server.tool()
def docker_run(image: str):
    # tainted image positional under `run` -> --privileged/-v/--entrypoint
    return subprocess.run(["docker", "run", "--rm", image])


@server.tool()
def docker_build_dockerfile(path: str):
    # hardcoded dangerous flag with tainted value (OPTION_VALUE) under `build`
    return subprocess.run(["docker", "build", "-f", path, "."])


@server.tool()
def docker_container_run(image: str):
    # management-command form `docker container run`: 'container' is an unknown
    # verb to the KB. The engine must fail closed (all options reachable), not miss.
    return subprocess.run(["docker", "container", "run", "--rm", image])


# ---- helm ----------------------------------------------------------------
@server.tool()
def helm_install(chart: str):
    # tainted chart under `install` -> --post-renderer (code_exec)
    return subprocess.run(["helm", "install", "myrel", chart])


@server.tool()
def helm_list_release(release: str):
    # tainted positional under `list` -> _default --kube-apiserver (ssrf)
    return subprocess.run(["helm", "list", release])


@server.tool()
def helm_namespace_safe(ns: str):
    # value of -n/--namespace (value-taking, not dangerous)
    return subprocess.run(["helm", "list", "-n", ns])


@server.tool()
def helm_separator_safe(chart: str):
    return subprocess.run(["helm", "install", "myrel", "--", chart])


# ---- rg / ripgrep --------------------------------------------------------
@server.tool()
def rg_search(pattern: str):
    # tainted pattern positional -> --pre (code_exec)
    return subprocess.run(["rg", pattern, "/workspace"])


@server.tool()
def ripgrep_alias_search(pattern: str):
    return subprocess.run(["ripgrep", pattern, "/workspace"])


@server.tool()
def rg_glob_safe(glob_expr: str):
    # value of -g/--glob (value-taking, not dangerous)
    return subprocess.run(["rg", "-g", glob_expr, "TODO", "/workspace"])


@server.tool()
def rg_separator_safe(pattern: str):
    return subprocess.run(["rg", "--", pattern, "/workspace"])


# ---- ffmpeg --------------------------------------------------------------
@server.tool()
def ffmpeg_convert(output_path: str):
    # tainted output positional -> -sdp_file/-vstats_file/-report (file_write)
    return subprocess.run(["ffmpeg", "-i", "/tmp/in.mp4", output_path])


@server.tool()
def ffmpeg_input_ssrf(src: str):
    # hardcoded dangerous -i with tainted value (OPTION_VALUE -> ssrf)
    return subprocess.run(["ffmpeg", "-i", src, "/tmp/out.mp4"])


@server.tool()
def ffmpeg_format_safe(fmt: str):
    # value of -f (value-taking, not dangerous)
    return subprocess.run(["ffmpeg", "-f", fmt, "-i", "/tmp/in.mp4", "/tmp/out.mp4"])


@server.tool()
def ffmpeg_separator_safe(output_path: str):
    return subprocess.run(["ffmpeg", "-i", "/tmp/in.mp4", "--", output_path])


# ---- git additional subcommands ------------------------------------------
@server.tool()
def git_checkout_ref(ref: str):
    return subprocess.run(["git", "checkout", ref])


@server.tool()
def git_branch_name(name: str):
    return subprocess.run(["git", "branch", name])


@server.tool()
def git_grep_pattern(pat: str):
    return subprocess.run(["git", "grep", pat])


@server.tool()
def git_archive_ref(ref: str):
    return subprocess.run(["git", "archive", ref])


@server.tool()
def git_push_remote(remote: str):
    return subprocess.run(["git", "push", remote])


@server.tool()
def git_pull_remote(remote: str):
    return subprocess.run(["git", "pull", remote])


@server.tool()
def git_ls_remote_repo(repo: str):
    return subprocess.run(["git", "ls-remote", repo])

