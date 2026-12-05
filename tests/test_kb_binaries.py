"""KB coverage tests for the CLI binaries added beyond git/kubectl.

Validates that each new binary's dangerous surface fires on a tainted positional,
that a tainted value behind a non-dangerous value-taking flag does NOT fire, that
docker's per-subcommand scoping works, that a proven separator clears a site, and
that no two KB files claim the same alias (load_kb silently lets the last win)."""
from pathlib import Path

from argvguard.kb import load_kb
from argvguard.model import Confidence, Effect, Role
from argvguard.static import detect, tsjs_backend
from argvguard.static.python_backend import scan_file

FIX = Path(__file__).parent / "fixtures"


def _scan(name):
    out = []
    for cand in scan_file(FIX / name).candidates:
        out.extend(detect.detect(cand))
    return out


def _node() -> bool:
    return tsjs_backend.node_available() is not None


def _scan_ts(name):
    out = []
    for cand in tsjs_backend.scan_file(FIX / name).candidates:
        out.extend(detect.detect(cand))
    return out


def _by_tool(name="vuln_cli_servers.py"):
    return {x.tool_name: x for x in _scan(name)}


def test_all_new_binaries_fire():
    by = _by_tool()
    # every vulnerable wrapper must produce a finding
    for tool in ["curl_fetch", "wget_get", "tar_add", "ssh_connect",
                 "scp_copy", "rsync_pull", "psql_query", "docker_run",
                 "docker_build_dockerfile"]:
        assert tool in by, f"{tool} produced no finding"


def test_curl_positional_is_file_write_not_rce():
    # curl alone cannot run commands; the worst reachable effect is --output file_write
    c = _by_tool()["curl_fetch"]
    assert c.effect == Effect.FILE_WRITE
    assert c.role == Role.POSITIONAL
    assert c.confidence == Confidence.HIGH
    assert c.subcommand is None


def test_code_exec_binaries():
    by = _by_tool()
    for tool in ["wget_get", "tar_add", "ssh_connect", "scp_copy",
                 "rsync_pull", "psql_query", "docker_run"]:
        assert by[tool].effect == Effect.CODE_EXEC, tool


def test_subcommandless_binaries_resolve_to_none():
    # curl/ssh/scp/rsync/psql/tar/wget have no named subcommand: an adjacent literal
    # (host, /tmp/out, ...) must NOT be latched as the subcommand (pairing stability)
    by = _by_tool()
    for tool in ["curl_fetch", "wget_get", "tar_add", "ssh_connect",
                 "scp_copy", "rsync_pull", "psql_query"]:
        assert by[tool].subcommand is None, tool


def test_docker_subcommand_scoping():
    by = _by_tool()
    # under `run`, the tainted image reaches --privileged/-v -> code_exec
    assert by["docker_run"].subcommand == "run"
    assert by["docker_run"].effect == Effect.CODE_EXEC
    # under `build`, the hardcoded -f with a tainted value is --file file_read
    b = by["docker_build_dockerfile"]
    assert b.subcommand == "build"
    assert b.effect == Effect.FILE_READ
    assert b.role == Role.OPTION_VALUE


def test_value_after_nondangerous_flag_does_not_fire():
    # curl -H <tainted> with a fixed URL: the value is the argument of -H (a
    # value-taking but harmless flag), so there is no injection point
    by = _by_tool()
    assert "curl_header_safe" not in by


def test_proven_separator_clears_the_site():
    # a '--' before the tainted token stops option parsing for curl and ssh
    # (both separators verified against the real binaries) -> no finding
    by = _by_tool()
    assert "curl_separator_safe" not in by
    assert "ssh_separator_safe" not in by


def test_docker_management_command_resolves_real_verb():
    # `docker container run <tainted>`: 'container' is a management command, skipped
    # so the real verb 'run' resolves (its dangerous options reachable)
    by = _by_tool()
    assert "docker_container_run" in by, "management-command form was a silent miss"
    assert by["docker_container_run"].effect == Effect.CODE_EXEC
    assert by["docker_container_run"].subcommand == "run"


def test_ts_backend_sees_new_binaries():
    # the TS/JS backend (the main MCP-server population) must resolve the new KB
    # binaries, not just the Python backend
    if not _node():
        return
    by = {x.tool_name: x for x in _scan_ts("vuln_cli_servers.ts")}
    assert by["curl_fetch"].effect == Effect.FILE_WRITE
    assert by["docker_run"].effect == Effect.CODE_EXEC
    assert by["docker_run"].subcommand == "run"
    # management command `container run` resolves to the real verb
    assert by["docker_container_run"].subcommand == "run"
    assert by["ssh_connect"].effect == Effect.CODE_EXEC


def test_ts_lowercase_denylist_does_not_clear_uppercase_flag():
    # case-sensitivity end-to-end: a wrapper denylist of '-s' must NOT be credited
    # with covering injected '-S' (scp code-exec). The finding must survive.
    if not _node():
        return
    findings = _scan_ts("vuln_cli_servers.ts")
    scp = [x for x in findings if x.binary == "scp"]
    assert scp, "scp -S injection was wrongly cleared by a '-s' denylist"
    assert any(x.effect == Effect.CODE_EXEC for x in scp)


def test_helm_rg_ffmpeg_and_git_subcommands():
    by = _by_tool()

    # helm: subcommand-scoped code_exec on install, _default ssrf on list, safe controls
    assert by["helm_install"].subcommand == "install"
    assert by["helm_install"].effect == Effect.CODE_EXEC
    assert by["helm_list_release"].subcommand == "list"
    assert by["helm_list_release"].effect == Effect.SSRF
    assert "helm_namespace_safe" not in by
    assert "helm_separator_safe" not in by

    # rg + ripgrep alias: subcommandless code_exec via --pre, safe controls
    for tool in ("rg_search", "ripgrep_alias_search"):
        assert by[tool].subcommand is None
        assert by[tool].effect == Effect.CODE_EXEC
    assert "rg_glob_safe" not in by
    assert "rg_separator_safe" not in by

    # ffmpeg: subcommandless file_write on positional, ssrf on -i option value, safe controls
    assert by["ffmpeg_convert"].subcommand is None
    assert by["ffmpeg_convert"].effect == Effect.FILE_WRITE
    assert by["ffmpeg_input_ssrf"].effect == Effect.SSRF
    assert by["ffmpeg_input_ssrf"].role == Role.OPTION_VALUE
    assert "ffmpeg_format_safe" not in by
    assert "ffmpeg_separator_safe" not in by

    # git additional subcommands
    expected_git = {
        "git_checkout_ref": ("checkout", Effect.FILE_WRITE),
        "git_branch_name": ("branch", Effect.CONFIG_OVERRIDE),
        "git_grep_pattern": ("grep", Effect.CODE_EXEC),
        "git_archive_ref": ("archive", Effect.CODE_EXEC),
        "git_push_remote": ("push", Effect.CODE_EXEC),
        "git_pull_remote": ("pull", Effect.CODE_EXEC),
        "git_ls_remote_repo": ("ls-remote", Effect.CODE_EXEC),
    }
    for tool, (sub, eff) in expected_git.items():
        assert tool in by, f"{tool} produced no finding"
        assert by[tool].subcommand == sub, (tool, by[tool].subcommand)
        assert by[tool].effect == eff, (tool, by[tool].effect)


def test_no_alias_collisions():
    import json
    seen = {}
    for f in sorted((Path(__file__).parents[1] / "argvguard/kb/data").glob("*.json")):
        raw = json.loads(f.read_text())
        for alias in raw.get("aliases", [raw["binary"]]):
            assert alias not in seen, f"alias {alias!r}: {seen.get(alias)} vs {f.name}"
            seen[alias] = f.name
    # sanity: the binaries we expect are all loaded
    kb = load_kb()
    for b in ["git", "kubectl", "curl", "wget", "tar", "ssh", "scp",
              "rsync", "psql", "docker", "helm", "rg", "ripgrep", "ffmpeg"]:
        assert b in kb, b


def test_single_dash_long_and_helm_subcommand_value_taking():
    kb = load_kb()
    ffmpeg = kb["ffmpeg"]
    assert ffmpeg.takes_value("-vf")
    assert ffmpeg.takes_value("-framerate")
    assert not ffmpeg.takes_value("-ojson")

    helm = kb["helm"]
    assert helm.takes_value("--version", "show")
    assert helm.takes_value("--jsonpath", "show")
    assert helm.takes_value("--version", "search")
    assert helm.takes_value("--username", "repo")
    assert helm.takes_value("--starter", "create")
    assert helm.takes_value("--set", "lint")

    src = '''
import subprocess

@mcp.tool()
def safe_ffmpeg_opts(fps: int):
    subprocess.run(["ffmpeg", "-y", "-framerate", str(fps), "-vf", f"fps={fps}", "out.mp4"])

@mcp.tool()
def safe_helm_opts(ver: str, user: str, starter: str):
    subprocess.run(["helm", "show", "values", "mychart", "--version", ver])
    subprocess.run(["helm", "repo", "add", "myrepo", "https://example.com", "--username", user])
    subprocess.run(["helm", "create", "mychart", "--starter", starter])
'''
    from argvguard.static.python_backend import scan_source
    findings = []
    for c in scan_source(src, "opts.py"):
        findings.extend(detect.detect(c))
    assert not findings, findings
