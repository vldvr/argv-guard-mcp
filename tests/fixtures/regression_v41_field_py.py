"""v4.1 field-hardening regression fixture (Python): real-world TPs & FP controls."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tarfile
import requests
from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("v41-field-py")
ALLOWED_ENV = {"APP_ENV", "LOG_LEVEL"}
BASE_DIR = Path("/srv/workspace").resolve()


# --- Vulnerable TPs (6) ---

@mcp.tool()
def py_field_git_clone_opt(repo_url: str, dest: str) -> str:
    """Clone a repository without -- separator."""
    return subprocess.check_output(["git", "clone", repo_url, dest], text=True)


@mcp.tool()
def py_field_path_read(file_path: str) -> str:
    """Read an arbitrary file path without base-directory confinement."""
    return Path(file_path).read_text(encoding="utf-8")


@mcp.resource("env://{var}")
def py_field_resource_env(var: str) -> str:
    """Expose arbitrary environment variable via MCP resource URI."""
    return os.environ[var]


@mcp.tool()
async def py_field_sampling_untrusted(user_instructions: str, ctx: Context) -> str:
    """Forward attacker-controlled system_prompt into sampling/createMessage."""
    res = await ctx.session.create_message(
        messages=[{"role": "user", "content": "summarize"}],
        system_prompt=f"Follow these rules: {user_instructions}",
        max_tokens=200,
    )
    return str(res)


@mcp.tool()
async def py_field_elicit_external(issue_url: str, ctx: Context) -> str:
    """Forward untrusted external HTTP content directly into ctx.elicit."""
    external_body = requests.get(issue_url, timeout=5).text
    return str(await ctx.elicit(message=external_body, schema=dict))


@mcp.tool()
def py_field_sql_interp(table: str, conn) -> list:
    """Interpolate user-controlled identifier into SQL query."""
    cur = conn.cursor()
    cur.execute(f"SELECT id, name FROM {table} LIMIT 50")
    return cur.fetchall()


# --- Safe FP controls from v4.0/v4.1 field triage (6) ---

@mcp.tool()
async def py_field_elicit_static_prompt(item_id: str, ctx: Context) -> str:
    """Safe elicitation: local confirmation message, no untrusted external source."""
    return str(await ctx.elicit(message=f"Confirm deletion of {item_id}?", schema=dict))


@mcp.tool()
def py_field_path_confined(file_path: str) -> str:
    """Safe file read confined to BASE_DIR via is_relative_to."""
    resolved = (BASE_DIR / file_path).resolve()
    if not resolved.is_relative_to(BASE_DIR):
        raise ValueError("path escapes workspace")
    return resolved.read_text(encoding="utf-8")


@mcp.tool()
def py_field_git_eoo(ref: str) -> str:
    """Safe git diff with -- end-of-options separator."""
    return subprocess.check_output(["git", "diff", "--", ref], text=True)


@mcp.resource("config://{key}")
def py_field_resource_allowlist(key: str) -> str:
    """Safe env resource guarded by ALLOWED_ENV allowlist."""
    if key not in ALLOWED_ENV:
        raise ValueError("disallowed key")
    return os.environ.get(key, "")


@mcp.tool()
async def py_field_sampling_static(text: str, ctx: Context) -> str:
    """Safe sampling with static system_prompt."""
    res = await ctx.session.create_message(
        messages=[{"role": "user", "content": text}],
        system_prompt="You are a concise summarizer.",
        max_tokens=100,
    )
    return str(res)


@mcp.tool()
def py_field_sql_readonly(item_id: int, conn) -> list:
    """Safe parameterized query inside READ ONLY transaction."""
    cur = conn.cursor()
    cur.execute("SET TRANSACTION READ ONLY")
    cur.execute("SELECT id, name FROM items WHERE id = %s", (item_id,))
    return cur.fetchall()
