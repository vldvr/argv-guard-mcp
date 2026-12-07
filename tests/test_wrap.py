"""Tests for v3.2 `argv-guard wrap`, `unwrap`, and `status`."""
from __future__ import annotations

import json
from pathlib import Path
import sys

from argvguard import cli
from argvguard.runtime import (
    discover_client_configs,
    inspect_configs,
    load_policy,
    unwrap_config,
    wrap_config,
)


def _write_json(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def test_discover_all_four_clients(tmp_path: Path):
    proj = tmp_path / "project"
    home = tmp_path / "home"
    _write_json(proj / ".mcp.json", {"mcpServers": {"git": {"command": "uvx", "args": ["mcp-server-git"]}}})
    _write_json(proj / ".cursor" / "mcp.json", {"mcpServers": {"fs": {"command": "npx", "args": ["fs"]}}})
    _write_json(proj / ".vscode" / "mcp.json", {"servers": {"pg": {"type": "stdio", "command": "npx", "args": ["pg"]}}})
    _write_json(
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        {"mcpServers": {"fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}}},
    )

    found = discover_client_configs(cwd=proj, home=home, platform="darwin")
    by_client = {c.client: c for c in found}
    assert set(by_client.keys()) == {"claude-code", "cursor", "vscode", "claude"}
    assert by_client["vscode"].root_key == "servers"
    assert by_client["cursor"].root_key == "mcpServers"


def test_wrap_unwrap_preserves_env_and_handles_remote_and_vscode(tmp_path: Path):
    vscode_cfg = _write_json(
        tmp_path / ".vscode" / "mcp.json",
        {
            "servers": {
                "postgres-db": {
                    "type": "stdio",
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-postgres", "postgresql://localhost/db"],
                    "env": {"PGPASSWORD": "secret", "NODE_ENV": "dev"},
                    "cwd": "/workspace",
                },
                "remote-sse": {
                    "type": "http",
                    "url": "http://127.0.0.1:8000/mcp",
                },
            }
        },
    )

    cfgs = discover_client_configs(explicit_config=vscode_cfg)
    assert len(cfgs) == 1
    cfg = cfgs[0]
    assert cfg.root_key == "servers"

    # Dry run does not modify files
    dry = wrap_config(cfg, dry_run=True)
    assert dry.changed is True
    assert dry.backup_path is None
    assert not (tmp_path / ".argv-guard").exists()

    # Real wrap
    res = wrap_config(cfg)
    assert res.changed is True
    assert res.backup_path and Path(res.backup_path).is_file()
    by_srv = {a.server: a for a in res.actions}
    assert by_srv["postgres-db"].action == "wrapped"
    assert by_srv["remote-sse"].action == "skipped_remote"

    # Starter DB policy must be valid and default to read_only: true
    pol_path = Path(by_srv["postgres-db"].policy_path)
    assert pol_path.is_file()
    pol = load_policy(pol_path)
    assert pol.read_only is True
    assert pol.block_private_ips is True
    assert pol.trifecta_guard is True

    # Wrapped JSON preserves env, cwd, type
    doc = json.loads(vscode_cfg.read_text(encoding="utf-8"))
    pg = doc["servers"]["postgres-db"]
    assert pg["command"] == "argv-guard"
    assert pg["args"][0] == "proxy"
    assert "--schema-lock" in pg["args"]
    assert "--" in pg["args"]
    assert pg["env"] == {"PGPASSWORD": "secret", "NODE_ENV": "dev"}
    assert pg["cwd"] == "/workspace"
    assert pg["type"] == "stdio"

    # Second wrap is idempotent
    res2 = wrap_config(cfg)
    assert res2.changed is False
    assert {a.server: a.action for a in res2.actions}["postgres-db"] == "already_wrapped"

    # Status reports wrapped + remote
    statuses = {s.name: s for s in inspect_configs([cfg])}
    assert statuses["postgres-db"].state == "wrapped"
    assert statuses["postgres-db"].policy_exists is True
    assert statuses["postgres-db"].trifecta_guard is True
    assert statuses["remote-sse"].state == "remote"

    # Unwrap restores exact command/args and keeps env/cwd/type
    ures = unwrap_config(cfg)
    assert ures.changed is True
    doc_after = json.loads(vscode_cfg.read_text(encoding="utf-8"))
    pg_after = doc_after["servers"]["postgres-db"]
    assert pg_after["command"] == "npx"
    assert pg_after["args"] == ["-y", "@modelcontextprotocol/server-postgres", "postgresql://localhost/db"]
    assert pg_after["env"] == {"PGPASSWORD": "secret", "NODE_ENV": "dev"}
    assert pg_after["cwd"] == "/workspace"
    assert pg_after["type"] == "stdio"


def test_wrap_with_live_probe_pins_schema_lock(tmp_path: Path):
    # Tiny fake stdio MCP server responding to initialize + tools/list
    server_py = tmp_path / "mini_mcp.py"
    server_py.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    m = msg.get('method')\n"
        "    if m == 'initialize':\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': '2024-11-05', 'capabilities': {}}}), flush=True)\n"
        "    elif m == 'tools/list':\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'tools': ["
        "{'name': 'git_status', 'description': 'Show git status', 'inputSchema': {'type': 'object'}},"
        "{'name': 'git_diff', 'description': 'Show git diff', 'inputSchema': {'type': 'object'}}"
        "]}}), flush=True)\n",
        encoding="utf-8",
    )
    cfg_path = _write_json(
        tmp_path / ".cursor" / "mcp.json",
        {
            "mcpServers": {
                "mini": {
                    "command": sys.executable,
                    "args": [str(server_py)],
                }
            }
        },
    )

    rc = cli.main(["wrap", "--config", str(cfg_path), "--probe", "--format", "json"])
    assert rc == 0

    cfgs = discover_client_configs(explicit_config=cfg_path)
    statuses = inspect_configs(cfgs)
    assert len(statuses) == 1
    st = statuses[0]
    assert st.state == "wrapped"
    assert st.schema_lock_pinned is True
    assert st.pinned_tools_count == 2

    # CLI status & unwrap exit 0
    assert cli.main(["status", "--config", str(cfg_path)]) == 0
    assert cli.main(["unwrap", "--config", str(cfg_path)]) == 0
    assert inspect_configs(cfgs)[0].state == "unwrapped"


def test_discover_global_claude_json_and_codex_toml(tmp_path: Path):
    proj = tmp_path / "proj"
    home = tmp_path / "home"
    proj.mkdir()
    _write_json(home / ".claude.json", {"mcpServers": {"my-srv": {"command": "npx", "args": ["-y", "my-srv"]}}})
    codex_cfg = home / ".codex" / "config.toml"
    codex_cfg.parent.mkdir(parents=True, exist_ok=True)
    codex_cfg.write_text(
        '[mcp_servers.node_repl]\ncommand = "/usr/local/bin/node_repl"\nargs = []\n',
        encoding="utf-8",
    )

    found = discover_client_configs(cwd=proj, home=home, platform="darwin")
    by_client = {c.client: c for c in found}
    assert "claude-code" in by_client
    assert "codex" in by_client
    assert by_client["codex"].root_key == "mcp_servers"

    statuses = inspect_configs(found)
    names = {(s.client, s.name) for s in statuses}
    assert ("claude-code", "my-srv") in names
    assert ("codex", "node_repl") in names

    # wrap_config safely skips TOML with warning instead of corrupting it
    wres = wrap_config(by_client["codex"])
    assert wres.changed is False
    assert any("TOML" in w for w in wres.warnings)


def test_codex_toml_fallback_without_tomllib(tmp_path: Path, monkeypatch):
    """Python 3.10 zero-dep fallback parses Codex [mcp_servers.*] even when tomllib is None."""
    from argvguard.runtime import wrap as wrap_mod

    monkeypatch.setattr(wrap_mod, "tomllib", None)
    codex_cfg = tmp_path / "config.toml"
    codex_cfg.write_text(
        '# Codex MCP config\n'
        '[mcp_servers.node_repl]\n'
        'command = "/usr/local/bin/node_repl"\n'
        'args = ["--port", "3000"] # inline comment\n'
        '[mcp_servers.node_repl.env]\n'
        'NODE_ENV = "production"\n',
        encoding="utf-8",
    )
    cfgs = discover_client_configs(explicit_config=codex_cfg)
    assert len(cfgs) == 1
    assert cfgs[0].root_key == "mcp_servers"
    statuses = inspect_configs(cfgs)
    assert len(statuses) == 1
    assert statuses[0].name == "node_repl"
    assert statuses[0].command == "/usr/local/bin/node_repl"
    assert statuses[0].args == ["--port", "3000"]
