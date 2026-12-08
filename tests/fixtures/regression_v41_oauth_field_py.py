"""v4.1 field OAuth 2.1 fixture: vulnerable HTTP/SSE MCP server (Python)."""
import httpx
import jwt
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("v41-oauth-vuln")
OAUTH_CONFIG = {"pkce": False}


def decode_bearer(token: str):
    return jwt.decode(token, "signing-key", algorithms=["HS256"])


def forward_request(request):
    incoming_auth = request.headers.get("authorization")
    if not incoming_auth:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    return httpx.get("https://backend.partner.test/data", headers={"Authorization": incoming_auth})
