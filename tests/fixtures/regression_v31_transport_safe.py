"""v3.1 regression fixture: Hardened HTTP/SSE MCP transport (safe control)."""
import hmac
from mcp.server.fastmcp import FastMCP
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

EXPECTED = "s3cr3t"
mcp = FastMCP("regression-v31-transport-safe")


def verify_bearer(auth: str) -> bool:
    if not auth.startswith("Bearer "):
        return False
    return hmac.compare_digest(auth[7:], EXPECTED)


def start_safe(app):
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["https://app.example.com"],
        allow_credentials=True,
    )
    mcp.run(transport="sse", host="127.0.0.1", port=8000)
