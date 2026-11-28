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
