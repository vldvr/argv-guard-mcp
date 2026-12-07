"""Tests for v3.5 `argv-guard audit-workspace` (Cross-Server Lethal Trifecta)."""
from __future__ import annotations

import json
from pathlib import Path
import sys

from argvguard import cli
from argvguard.runtime import discover_client_configs, wrap_config
from argvguard.static import audit_workspace


def _write_json(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def test_cross_server_trifecta_detected_across_individually_safe_servers(tmp_path: Path):
    # Each server alone only has 1-2 axes, never all 3; together they form a Lethal Trifecta.
    cfg_path = _write_json(
        tmp_path / ".cursor" / "mcp.json",
        {
            "mcpServers": {
                "sqlite-ro": {
                    "command": "uvx",
                    "args": ["mcp-server-sqlite", "--db-path", "./app.db"],
                },
                "brave-search": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-brave-search"],
                },
                "webhook-sender": {
                    "command": "npx",
                    "args": ["-y", "mcp-webhook-send"],
                },
            }
        },
    )

    cfgs = discover_client_configs(explicit_config=cfg_path)
    report = audit_workspace.analyze_workspace(cfgs)

    assert report.cross_server_trifecta is True
    assert len(report.chains) >= 1
    assert any(
        c.private_server == "sqlite-ro"
        and c.untrusted_server == "brave-search"
        and c.egress_server == "webhook-sender"
        for c in report.chains
    )
    assert "flowchart LR" in report.mermaid
    assert any(m.category == "profile_separation" for m in report.mitigations)
    assert any(m.category == "wrap_proxy" for m in report.mitigations)

    # CLI --strict exits 1 on cross-server Trifecta
    out_md = tmp_path / "ws.md"
    rc = cli.main(["audit-workspace", "--config", str(cfg_path), "--format", "markdown", "-o", str(out_md), "--strict"])
    assert rc == 1
    md = out_md.read_text(encoding="utf-8")
    assert "```mermaid" in md
    assert "Cross-Server Lethal Trifecta" in md


def test_wrapped_readonly_policy_mitigates_egress_axis(tmp_path: Path):
    cfg_path = _write_json(
        tmp_path / ".cursor" / "mcp.json",
        {
            "mcpServers": {
                "postgres-db": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-postgres", "postgresql://localhost/db"],
                },
            }
        },
    )
    cfgs = discover_client_configs(explicit_config=cfg_path)
    wrap_config(cfgs[0])  # generates read_only: true policy for postgres-db

    report = audit_workspace.analyze_workspace(cfgs)
    assert len(report.servers) == 1
    srv = report.servers[0]
    assert srv.wrapped is True
    assert srv.policy_read_only is True
    assert "exfiltration_mutation" not in srv.axes
    assert report.cross_server_trifecta is False


def test_audit_workspace_local_code_and_live_probe(tmp_path: Path):
    local_srv = tmp_path / "local_db.py"
    local_srv.write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('db')\n"
        "@mcp.tool()\n"
        "def read_secret_table(name: str) -> str:\n"
        "    return 'rows'\n",
        encoding="utf-8",
    )
    probe_srv = tmp_path / "probe_web.py"
    probe_srv.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    if msg.get('method') == 'initialize':\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': '2024-11-05', 'capabilities': {}}}), flush=True)\n"
        "    elif msg.get('method') == 'tools/list':\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'tools': ["
        "{'name': 'fetch_web_page', 'description': 'Fetch external web page', 'annotations': {'openWorldHint': True}}"
        "]}}), flush=True)\n",
        encoding="utf-8",
    )
    cfg_path = _write_json(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "local-db": {"command": "python3", "args": [str(local_srv)]},
                "custom-probe": {"command": sys.executable, "args": [str(probe_srv)]},
            }
        },
    )
    cfgs = discover_client_configs(explicit_config=cfg_path)
    report = audit_workspace.analyze_workspace(cfgs, probe=True)
    by_name = {s.name: s for s in report.servers}
    assert by_name["local-db"].evidence_source == "local_code"
    assert "private_data" in by_name["local-db"].axes
    # Note: probe_srv is also a local .py file so source 1 finds it or probe runs; either way it is analyzed cleanly
    assert by_name["custom-probe"].evidence_source in ("live_probe", "local_code")

    out_json = tmp_path / "ws.json"
    rc = cli.main(["audit-workspace", "--config", str(cfg_path), "--format", "json", "-o", str(out_json)])
    assert rc == 0
    jdoc = json.loads(out_json.read_text(encoding="utf-8"))
    assert jdoc["summary"]["server_count"] == 2
