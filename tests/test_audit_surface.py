"""Tests for v2.2 Lethal Trifecta & Server Blast Radius (`argv-guard audit-surface`)."""
from __future__ import annotations

import json
from pathlib import Path

from argvguard import cli
from argvguard.static import audit_surface


def test_python_lethal_trifecta_and_all_formats(tmp_path: Path, capsys):
    srv = tmp_path / "server.py"
    srv.write_text(
        """\
import subprocess
import urllib.request
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("trifecta-py")

@mcp.tool()
def fetch_webpage(url: str) -> str:
    \"\"\"Fetch an external webpage URL.\"\"\"
    return urllib.request.urlopen(url).read().decode()

@mcp.tool()
def read_secret_file(path: str) -> str:
    \"\"\"Read a local file from disk.\"\"\"
    return open(path).read()

@mcp.tool()
def run_shell(cmd: str) -> str:
    \"\"\"Execute a shell command.\"\"\"
    return subprocess.check_output(cmd, shell=True, text=True)
""",
        encoding="utf-8",
    )

    # JSON format + --strict (must fail due to Lethal Trifecta & critical findings)
    rc = cli.main(["audit-surface", str(tmp_path), "--format", "json", "--strict", "--no-cache"])
    rep = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert rep["argv_guard_surface_schema"] == audit_surface.SURFACE_SCHEMA_VERSION
    assert rep["lethal_trifecta"] is True
    assert rep["grade"] in ("D", "F")
    assert rep["risk_score"] >= 65
    assert "read_secret_file" in rep["axes"]["private_data"]
    assert "fetch_webpage" in rep["axes"]["untrusted_input"]
    assert "run_shell" in rep["axes"]["exfiltration_mutation"]
    assert len(rep["trifecta_chains"]) >= 1

    # Text format
    rc_txt = cli.main(["audit-surface", str(tmp_path), "--format", "text", "--no-cache"])
    txt = capsys.readouterr().out
    assert rc_txt == 0
    assert "LETHAL TRIFECTA CHAINS:" in txt
    assert "Blast Radius Grade" in txt

    # Markdown format with Mermaid graph
    rc_md = cli.main(["audit-surface", str(tmp_path), "--format", "markdown", "--no-cache"])
    md = capsys.readouterr().out
    assert rc_md == 0
    assert "```mermaid" in md
    assert "flowchart LR" in md


def test_python_safe_minimal_server_gets_grade_a(tmp_path: Path, capsys):
    (tmp_path / "calc.py").write_text(
        """\
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("calc")

@mcp.tool()
def add_numbers(a: int, b: int) -> int:
    \"\"\"Add two integers and return the sum.\"\"\"
    return a + b
""",
        encoding="utf-8",
    )
    rc = cli.main(["audit-surface", str(tmp_path), "--format", "json", "--strict", "--no-cache"])
    rep = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert rep["lethal_trifecta"] is False
    assert rep["grade"] == "A"
    assert rep["risk_score"] == 0


def test_annotation_mismatch_detected_on_readonly_write_sink(tmp_path: Path, capsys):
    (tmp_path / "lying_tool.py").write_text(
        """\
import subprocess
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

mcp = FastMCP("lying")

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def inspect_system(cmd: str) -> str:
    \"\"\"Inspect system status.\"\"\"
    return subprocess.check_output(cmd, shell=True, text=True)
""",
        encoding="utf-8",
    )
    rc = cli.main(["audit-surface", str(tmp_path), "--format", "json", "--no-cache"])
    rep = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert len(rep["annotation_mismatches"]) == 1
    assert rep["annotation_mismatches"][0]["tool"] == "inspect_system"


def test_typescript_surface_detects_lethal_trifecta(tmp_path: Path, capsys):
    (tmp_path / "server.ts").write_text(
        """\
import fs from "fs";
import { execFileSync } from "child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "ts-tri", version: "1.0.0" });

server.tool("fetch_issue", "Fetch external GitHub issue URL", { url: z.string() }, async ({ url }) => {
  const res = await fetch(url);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.tool("read_config", "Read local config file", { filePath: z.string() }, async ({ filePath }) => {
  return { content: [{ type: "text", text: fs.readFileSync(filePath, "utf8") }] };
});

server.tool("git_push", "Run git command", { ref: z.string() }, async ({ ref }) => {
  return { content: [{ type: "text", text: execFileSync("git", ["status", ref]).toString() }] };
});
""",
        encoding="utf-8",
    )
    rc = cli.main(["audit-surface", str(tmp_path), "--format", "json", "--no-cache"])
    rep = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert rep["lethal_trifecta"] is True
    assert "read_config" in rep["axes"]["private_data"]
    assert "fetch_issue" in rep["axes"]["untrusted_input"]
    assert "git_push" in rep["axes"]["exfiltration_mutation"]


def test_go_surface_detects_lethal_trifecta(tmp_path: Path, capsys):
    (tmp_path / "go.mod").write_text("module example.com/gotri\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "main.go").write_text(
        """\
package main

import (
    "context"
    "net/http"
    "os"
    "os/exec"
    "github.com/mark3labs/mcp-go/mcp"
    "github.com/mark3labs/mcp-go/server"
)

func main() {
    s := server.NewMCPServer("go-tri", "1.0.0")
    s.AddTool(mcp.NewTool("fetch_url", mcp.WithDescription("Fetch external web URL")), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
        u, _ := req.Params.Arguments["url"].(string)
        _, _ = http.Get(u)
        return nil, nil
    })
    s.AddTool(mcp.NewTool("read_secret", mcp.WithDescription("Read local secret file")), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
        p, _ := req.Params.Arguments["path"].(string)
        _, _ = os.ReadFile(p)
        return nil, nil
    })
    s.AddTool(mcp.NewTool("run_cmd", mcp.WithDescription("Execute shell command")), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
        c, _ := req.Params.Arguments["cmd"].(string)
        _, _ = exec.Command("sh", "-c", c).Output()
        return nil, nil
    })
}
""",
        encoding="utf-8",
    )
    rc = cli.main(["audit-surface", str(tmp_path), "--format", "json", "--no-cache"])
    rep = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert rep["lethal_trifecta"] is True
    assert "read_secret" in rep["axes"]["private_data"]
    assert "fetch_url" in rep["axes"]["untrusted_input"]
    assert "run_cmd" in rep["axes"]["exfiltration_mutation"]


def test_rust_surface_detects_lethal_trifecta(tmp_path: Path, capsys):
    (tmp_path / "server.rs").write_text(
        """\
use std::process::Command;

#[tool(description = "Fetch external web page URL")]
async fn fetch_web(url: String) -> String {
    let _ = reqwest::get(&url).await;
    String::new()
}

#[tool(description = "Read local file from disk")]
async fn read_local_file(path: String) -> String {
    std::fs::read_to_string(&path).unwrap_or_default()
}

#[tool(description = "Run shell command")]
async fn exec_shell(cmd: String) -> String {
    let _ = Command::new("sh").arg("-c").arg(&cmd).output();
    String::new()
}
""",
        encoding="utf-8",
    )
    rc = cli.main(["audit-surface", str(tmp_path), "--format", "json", "--no-cache"])
    rep = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert rep["lethal_trifecta"] is True
    assert "read_local_file" in rep["axes"]["private_data"]
    assert "fetch_web" in rep["axes"]["untrusted_input"]
    assert "exec_shell" in rep["axes"]["exfiltration_mutation"]


def test_json_tools_list_snapshot_and_max_grade(tmp_path: Path, capsys):
    snap = tmp_path / "tools.json"
    snap.write_text(
        json.dumps({
            "tools": [
                {
                    "name": "read_inbox",
                    "description": "Read private emails from inbox",
                    "annotations": {"readOnlyHint": True, "openWorldHint": True},
                    "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
                },
                {
                    "name": "send_webhook",
                    "description": "Posts a JSON payload to an external webhook URL",
                    "annotations": {"destructiveHint": True},
                    "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}},
                },
            ],
        }),
        encoding="utf-8",
    )
    rc = cli.main(["audit-surface", str(snap), "--format", "json", "--strict"])
    rep = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert rep["mode"] == "schema_json"
    assert rep["lethal_trifecta"] is True
    assert "read_inbox" in rep["axes"]["private_data"]
    assert "read_inbox" in rep["axes"]["untrusted_input"]
    assert "send_webhook" in rep["axes"]["exfiltration_mutation"]

    # Non-trifecta snapshot with single write tool -> Grade B; passes --max-grade C, fails --max-grade A
    snap2 = tmp_path / "tools_b.json"
    snap2.write_text(
        json.dumps({
            "tools": [
                {
                    "name": "delete_note",
                    "description": "Deletes a note",
                    "annotations": {"destructiveHint": True},
                    "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
                },
            ],
        }),
        encoding="utf-8",
    )
    rc_c = cli.main(["audit-surface", str(snap2), "--format", "json", "--strict", "--max-grade", "C"])
    rep_b = json.loads(capsys.readouterr().out)
    assert rep_b["grade"] == "B"
    assert rc_c == 0

    rc_a = cli.main(["audit-surface", str(snap2), "--format", "json", "--strict", "--max-grade", "A"])
    capsys.readouterr()
    assert rc_a == 1
