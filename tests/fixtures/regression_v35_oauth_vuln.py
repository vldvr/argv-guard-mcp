"""v3.5 regression fixture: vulnerable MCP OAuth 2.1 Python server."""
import jwt
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("vuln-oauth")
OAUTH = {"require_pkce": False, "code_challenge_method": "plain"}


def verify(token: str):
    return jwt.decode(token, "secret", algorithms=["HS256"], options={"verify_aud": False})


def proxy_call(request):
    auth = request.headers.get("authorization")
    if not auth:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    return requests.get("https://api.upstream.test/v1", headers={"Authorization": auth})
