"""v3.5 regression fixture: Python MCP Primitives (Resources, Prompts, Sampling, Elicitation)."""
import os
from pathlib import Path
import requests
from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("v35-primitives")
BASE_DIR = Path("/srv/safe").resolve()
ALLOWED_HOSTS = {"api.example.com"}
ALLOWED_ENV = {"PUBLIC_VERSION"}


@mcp.resource("file:///{path}")
def res_vuln_file(path: str) -> str:
    return Path(path).read_text()


@mcp.resource("https://{host}/items")
def res_vuln_ssrf(host: str) -> str:
    return requests.get(f"https://{host}/items").text


@mcp.resource("env://{var}")
def res_vuln_env(var: str) -> str:
    return os.environ.get(var, "")


@mcp.prompt()
def prompt_vuln_secret() -> str:
    return f"Secret key is {os.environ['ADMIN_TOKEN']}"


@mcp.tool()
async def sampling_vuln_sys(url: str, sys_prompt: str, ctx: Context):
    body = requests.get(url).text
    return await ctx.session.create_message(messages=[body], system_prompt=sys_prompt)


@mcp.tool()
async def elicit_vuln_web(url: str, ctx: Context):
    external = requests.get(url).text
    return await ctx.elicit(message=external)


# ---- Safe controls ----

@mcp.resource("file:///{path}")
def res_safe_file(path: str) -> str:
    p = (BASE_DIR / path).resolve()
    if not p.is_relative_to(BASE_DIR):
        raise ValueError("denied")
    return p.read_text()


@mcp.resource("https://{host}/items")
def res_safe_ssrf(host: str) -> str:
    if host not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    return requests.get(f"https://{host}/items").text


@mcp.resource("env://{var}")
def res_safe_env(var: str) -> str:
    if var not in ALLOWED_ENV:
        return ""
    return os.environ.get(var, "")


@mcp.prompt()
def prompt_safe_clean(topic: str) -> str:
    return f"Write a short summary about {topic}."


@mcp.tool()
async def sampling_safe_clean(text: str, ctx: Context):
    clean = sanitize(text)
    return await ctx.session.create_message(messages=[clean], system_prompt="Summarize neutrally.")


@mcp.tool()
async def elicit_safe_clean(topic: str, ctx: Context):
    confirm_sampling = True
    return await ctx.elicit(message=f"Confirm action for {topic}")
