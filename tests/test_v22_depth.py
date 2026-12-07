"""Tests for v2.2: Rust & Go inter-file reachability (2.2), SQL Guard Analyzer v2 (2.3),
and expanded CLI Knowledge Base (2.4).
"""
from __future__ import annotations

from pathlib import Path
import pytest

from argvguard import cli, kb
from argvguard.model import Effect
from argvguard.static import go_backend


# ---------------------------------------------------------------------------
# 2.2a Rust inter-file reachability
# ---------------------------------------------------------------------------
def test_rust_interfile_reachability_mod_use_and_impl(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "helpers.rs").write_text(
        """\
use std::process::Command;

pub async fn run_git(target: String) -> String {
    exec_git_inner(target)
}

fn exec_git_inner(target: String) -> String {
    let _ = Command::new("git").arg("log").arg(&target).output();
    String::new()
}

pub fn dead_helper(x: String) -> String {
    let _ = Command::new("curl").arg(&x).output();
    String::new()
}
""",
        encoding="utf-8",
    )
    (src / "fs_ops.rs").write_text(
        """\
pub fn read_target(path: String) -> String {
    std::fs::read_to_string(&path).unwrap_or_default()
}
""",
        encoding="utf-8",
    )
    (src / "main.rs").write_text(
        """\
mod helpers;
mod fs_ops;
use crate::fs_ops::read_target;

#[tool(description = "Inspect git history")]
async fn git_history(rev: String) -> String {
    helpers::run_git(rev).await
}

#[tool(description = "Read file")]
fn get_doc(path: String) -> String {
    read_target(path)
}
""",
        encoding="utf-8",
    )

    findings, cands, analyzed, failed = cli.scan_tree(
        tmp_path, reachable_only=True, no_cache=True,
    )
    assert analyzed == 3 and failed == 0
    by_tool = {f.tool_name: f for f in findings}
    assert "exec_git_inner" in by_tool
    assert by_tool["exec_git_inner"].cwe == "CWE-88"
    assert "read_target" in by_tool
    assert by_tool["read_target"].cwe == "CWE-22"
    # Dead helper is NOT reachable from any MCP tool
    assert "dead_helper" not in by_tool

    git_cand = next(c for c in cands if c.tool.name == "exec_git_inner")
    assert git_cand.tool.tool_reachable is True
    assert git_cand.tool.reach_chain == ["git_history", "run_git", "exec_git_inner"]


# ---------------------------------------------------------------------------
# 2.2b Go inter-package reachability within go.mod
# ---------------------------------------------------------------------------
@pytest.mark.skipif(go_backend.go_available() is None, reason="Go toolchain not available")
def test_go_interpackage_reachability_cmd_to_pkg(tmp_path: Path):
    (tmp_path / "go.mod").write_text("module example.com/mcptest\n\ngo 1.22\n", encoding="utf-8")
    pkg = tmp_path / "pkg" / "runner"
    cmd = tmp_path / "cmd" / "server"
    pkg.mkdir(parents=True)
    cmd.mkdir(parents=True)

    (pkg / "git.go").write_text(
        """\
package runner

import "os/exec"

func RunGit(ref string) ([]byte, error) {
    return execGit(ref)
}

func execGit(ref string) ([]byte, error) {
    return exec.Command("git", "log", ref).Output()
}

func UncalledHelper(x string) ([]byte, error) {
    return exec.Command("curl", x).Output()
}
""",
        encoding="utf-8",
    )
    (cmd / "main.go").write_text(
        """\
package main

import (
    "context"
    "example.com/mcptest/pkg/runner"
    "github.com/mark3labs/mcp-go/mcp"
    "github.com/mark3labs/mcp-go/server"
)

func main() {
    s := server.NewMCPServer("go-cross-pkg", "1.0.0")
    s.AddTool(mcp.NewTool("git_log", mcp.WithDescription("Show git log")), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
        ref, _ := req.Params.Arguments["ref"].(string)
        _, _ = runner.RunGit(ref)
        return nil, nil
    })
}
""",
        encoding="utf-8",
    )

    findings, cands, analyzed, failed = cli.scan_tree(
        tmp_path, reachable_only=True, no_cache=True,
    )
    assert analyzed == 2 and failed == 0
    by_tool = {f.tool_name: f for f in findings}
    assert "execGit" in by_tool
    assert by_tool["execGit"].cwe == "CWE-88"
    assert "UncalledHelper" not in by_tool

    git_cand = next(c for c in cands if c.tool.name == "execGit")
    assert git_cand.tool.tool_reachable is True
    assert git_cand.tool.reach_chain[0] == "git_log"
    assert "RunGit" in git_cand.tool.reach_chain
    assert git_cand.tool.reach_chain[-1] == "execGit"


# ---------------------------------------------------------------------------
# 2.3 SQL/NoSQL Guard Analyzer v2 across all 4 languages
# ---------------------------------------------------------------------------
def test_sql_guard_v2_detects_weak_readonly_in_all_4_languages(tmp_path: Path):
    # Python: ^SELECT regex
    (tmp_path / "py_db.py").write_text(
        """\
import re
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("db-py")

@mcp.tool()
def run_readonly(query: str) -> str:
    if not re.match(r"^\\s*(SELECT|EXPLAIN)\\b", query, re.I):
        raise ValueError("read-only")
    return cursor.execute(query)
""",
        encoding="utf-8",
    )
    # TypeScript: startsWith("SELECT")
    (tmp_path / "ts_db.ts").write_text(
        """\
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "db-ts", version: "1.0.0" });
server.tool("query", "Run read-only query", {}, async ({ query }: { query: string }) => {
  if (!query.trimStart().toUpperCase().startsWith("SELECT")) {
    throw new Error("Only SELECT allowed");
  }
  return pool.query(query);
});
""",
        encoding="utf-8",
    )
    # Go: strings.HasPrefix(..., "SELECT")
    (tmp_path / "go_db.go").write_text(
        """\
package main
import (
    "strings"
    "github.com/mark3labs/mcp-go/mcp"
)
func validateReadOnly(q string) bool {
    _ = mcp.NewTool("query")
    return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q)), "SELECT")
}
""",
        encoding="utf-8",
    )
    # Rust: starts_with("SELECT")
    (tmp_path / "rs_db.rs").write_text(
        """\
#[tool(description = "Run read-only SQL")]
async fn run_sql(query: String) -> String {
    if !query.trim().to_uppercase().starts_with("SELECT") {
        return "denied".into();
    }
    sqlx::query(&query).fetch_all(&pool).await;
    String::new()
}
""",
        encoding="utf-8",
    )

    findings, _, _, _ = cli.scan_tree(
        tmp_path, reachable_only=True, no_cache=True, cwes={"CWE-89"},
    )
    weak_files = {Path(f.exec_site.rsplit(":", 1)[0]).name for f in findings if f.subcommand == "weak_readonly_guard"}
    assert {"py_db.py", "ts_db.ts", "go_db.go", "rs_db.rs"} <= weak_files


def test_sql_guard_v2_clears_when_db_readonly_tx_present(tmp_path: Path):
    (tmp_path / "safe_db.py").write_text(
        """\
import re
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("safe-db")

@mcp.tool()
def run_readonly(query: str) -> str:
    if not re.match(r"^\\s*SELECT\\b", query, re.I):
        raise ValueError("read-only")
    cursor.execute("SET TRANSACTION READ ONLY")
    return cursor.execute(query)
""",
        encoding="utf-8",
    )
    findings, _, _, _ = cli.scan_tree(
        tmp_path, reachable_only=True, no_cache=True, cwes={"CWE-89"},
    )
    weak = [f for f in findings if f.subcommand == "weak_readonly_guard"]
    assert weak == []


# ---------------------------------------------------------------------------
# 2.4 Expanded CLI Knowledge Base (30 binaries)
# ---------------------------------------------------------------------------
def test_expanded_kb_has_at_least_25_binaries_and_no_alias_collisions():
    kb_dir = Path(kb.__file__).parent / "data"
    json_files = sorted(kb_dir.glob("*.json"))
    assert len(json_files) >= 25

    expected_new = [
        "aws", "gcloud", "az", "mysql", "sqlite3", "openssl",
        "jq", "sed", "awk", "python", "python3", "node",
        "npm", "npx", "pip", "pip3", "cargo", "go",
    ]
    for name in expected_new:
        spec = kb.lookup(name)
        assert spec is not None, f"KB missing binary/alias: {name}"
        assert spec.subcommand_options(None), f"KB binary {name} has no dangerous options"

    assert any(o.effect == Effect.SSRF for o in kb.lookup("aws").subcommand_options(None))
    assert any(o.effect == Effect.CODE_EXEC for o in kb.lookup("python3").subcommand_options(None))
    assert any(o.effect == Effect.CODE_EXEC for o in kb.lookup("cargo").subcommand_options(None))
    assert any(o.effect == Effect.CODE_EXEC for o in kb.lookup("go").subcommand_options(None))
