"""v3.1 regression fixture: Vulnerable HTTP/SSE MCP transport (CWE-306, CWE-346, CWE-942)."""
from mcp.server.fastmcp import FastMCP
from starlette.middleware.cors import CORSMiddleware

mcp = FastMCP("regression-v31-transport-vuln")


def start_vuln(app):
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
    )
    mcp.run(transport="sse", host="0.0.0.0", port=8000)
