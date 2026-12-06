"""Tests for v1.2 DB query injection & read_only guard bypass (CWE-89, CWE-943)."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from argvguard import cli
from argvguard.report import json_report, sarif_report

NODE_OK = shutil.which("node") is not None
GO_OK = shutil.which("go") is not None
DB_CWES = {"CWE-89", "CWE-943"}


def test_python_sql_cypher_nosql_and_readonly_bypass(tmp_path: Path):
    srv = tmp_path / "db_mcp.py"
    srv.write_text(
        """
import json, re

def is_readonly_regex(query: str) -> bool:
    # Weak: blocks INSERT/UPDATE/DELETE/DROP via regex, misses COPY TO / ATTACH / LOAD EXTENSION
    if re.search(r"\\b(INSERT|UPDATE|DELETE|DROP)\\b", query, re.I):
        return False
    return True

def check_neo4j_summary(summary) -> bool:
    # Weak: misses schema writes (query_type == 's')
    if summary.query_type == "w":
        raise ValueError("write blocked")
    return True

@mcp.tool()
def vuln_sql_fstring(username: str):
    return cursor.execute(f"SELECT * FROM users WHERE name = '{username}'").fetchall()

@mcp.tool()
def safe_sql_parameterized(username: str):
    return cursor.execute("SELECT * FROM users WHERE name = %s", (username,)).fetchall()

@mcp.tool()
def safe_sql_quoted(database: str):
    q = f"SELECT name FROM system.tables WHERE database = {format_query_value(database)}"
    return client.query(q)

@mcp.tool()
def vuln_cypher(name: str):
    return session.run(f"MATCH (n) WHERE n.name = '{name}' RETURN n").data()

@mcp.tool()
def safe_cypher_param(name: str):
    return session.run("MATCH (n) WHERE n.name = $name RETURN n", name=name).data()

@mcp.tool()
def vuln_mongo_raw_json(filter_json: str):
    filt = json.loads(filter_json)
    return collection.find(filt)

@mcp.tool()
def safe_mongo_scalar(username: str):
    return collection.find({"name": username})
""",
        encoding="utf-8",
    )
    findings, cands, _, failed = cli.scan_tree(
        srv, reachable_only=True, no_cache=True, cwes=DB_CWES
    )
    assert failed == 0
    flagged = sorted((f.tool_name, f.cwe, f.subcommand) for f in findings)
    assert ("vuln_sql_fstring", "CWE-89", "sql_interpolation") in flagged
    assert ("is_readonly_regex", "CWE-89", "weak_readonly_guard") in flagged
    assert ("check_neo4j_summary", "CWE-89", "weak_readonly_guard") in flagged
    assert ("vuln_cypher", "CWE-943", "cypher_interpolation") in flagged
    assert ("vuln_mongo_raw_json", "CWE-943", "nosql_injection") in flagged

    flagged_tools = {f.tool_name for f in findings}
    assert "safe_sql_parameterized" not in flagged_tools
    assert "safe_sql_quoted" not in flagged_tools
    assert "safe_cypher_param" not in flagged_tools
    assert "safe_mongo_scalar" not in flagged_tools

    # Verify JSON & SARIF output
    j = json.loads(json_report.render(cands, 1, 0, root=str(srv), cwes=DB_CWES))
    assert j["finding_count"] == len(findings)
    s = json.loads(sarif_report.render(cands, 1, 0, root=str(srv), cwes=DB_CWES))
    rule_ids = {r["id"] for r in s["runs"][0]["tool"]["driver"]["rules"]}
    assert "argv-guard/cwe-89/sql-injection" in rule_ids
    assert "argv-guard/cwe-943/nosql-cypher-injection" in rule_ids


@pytest.mark.skipif(not NODE_OK, reason="Node.js not available")
def test_tsjs_sql_cypher_and_mongo(tmp_path: Path):
    srv = tmp_path / "db_mcp.ts"
    srv.write_text(
        """
server.tool("vuln_sql", {}, async ({ table }: { table: string }) => {
  return pool.query(`SELECT * FROM ${table} LIMIT 10`);
});

server.tool("safe_sql", {}, async ({ id }: { id: string }) => {
  return pool.query("SELECT * FROM users WHERE id = $1", [id]);
});

server.tool("vuln_cypher", {}, async ({ name }: { name: string }) => {
  return session.run(`MATCH (n) WHERE n.name = '${name}' RETURN n`);
});

server.tool("vuln_mongo", {}, async ({ rawFilter }: { rawFilter: string }) => {
  return collection.find(JSON.parse(rawFilter));
});
""",
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(
        srv, reachable_only=True, no_cache=True, cwes=DB_CWES
    )
    assert failed == 0
    flagged = sorted((f.tool_name, f.cwe, f.subcommand) for f in findings)
    assert ("vuln_sql", "CWE-89", "sql_interpolation") in flagged
    assert ("vuln_cypher", "CWE-943", "cypher_interpolation") in flagged
    assert ("vuln_mongo", "CWE-943", "nosql_injection") in flagged
    assert all(f.tool_name != "safe_sql" for f in findings)


@pytest.mark.skipif(not GO_OK, reason="Go toolchain not available")
def test_go_sql_and_cypher_injection(tmp_path: Path):
    srv = tmp_path / "db_mcp.go"
    srv.write_text(
        '''package main

import (
	"context"
	"database/sql"
	"fmt"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func wire(s *server.MCPServer, db *sql.DB) {
	s.AddTool(mcp.NewTool("vuln_sql"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		user, _ := req.RequireString("user")
		q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", user)
		_, _ = db.QueryContext(ctx, q)
		return mcp.NewToolResultText("ok"), nil
	})
	s.AddTool(mcp.NewTool("safe_sql"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		user, _ := req.RequireString("user")
		_, _ = db.QueryContext(ctx, "SELECT * FROM users WHERE name = $1", user)
		return mcp.NewToolResultText("ok"), nil
	})
}
''',
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(
        srv, reachable_only=True, no_cache=True, cwes=DB_CWES
    )
    assert failed == 0
    assert [(f.tool_name, f.cwe) for f in findings] == [("vuln_sql", "CWE-89")]


def test_python_memcached_delete_many_not_nosql_injection(tmp_path: Path):
    """Tier-1 regression: pymemcache/memcached delete_many(keys: List[str]) is not MongoDB CWE-943."""
    f = tmp_path / "cache.py"
    f.write_text(
        '''
from typing import List
from pymemcache.client.base import Client

@mcp.tool()
async def cache_delete_many(keys: List[str]) -> str:
    client = MemcachedConnectionManager.get_connection()
    failed = client.delete_many(keys)
    return str(failed)
''',
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(f, reachable_only=True, no_cache=True, cwes=DB_CWES)
    assert failed == 0
    assert findings == []


@pytest.mark.skipif(not NODE_OK, reason="Node/TS extractor not available")
def test_ts_sql_placeholder_builder_not_sqli(tmp_path: Path):
    """Tier-1 regression: .map(() => '?').join(', ') builds safe SQL placeholders, not CWE-89."""
    f = tmp_path / "cache.ts"
    f.write_text(
        '''
export function getCached(db: any, kind: string, orgSlugs: readonly string[]) {
  const placeholders = orgSlugs.map(() => "?").join(", ");
  return db.query(
    `SELECT org_slug, value FROM completion_cache WHERE kind = ? AND org_slug IN (${placeholders})`
  ).all(kind, ...orgSlugs);
}
''',
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(f, reachable_only=False, no_cache=True, cwes=DB_CWES)
    assert failed == 0
    assert findings == []
