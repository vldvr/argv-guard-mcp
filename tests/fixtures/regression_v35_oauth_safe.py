"""v3.5 regression fixture: compliant MCP OAuth 2.1 Python server."""
import jwt
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("safe-oauth")
OAUTH = {"require_pkce": True, "code_challenge_method": "S256"}
RESOURCE_URI = "https://mcp.example.com"


def verify(token: str):
    return jwt.decode(token, "secret", algorithms=["HS256"], audience=RESOURCE_URI)


def proxy_call(request):
    auth = request.headers.get("authorization")
    if not auth:
        headers = {"WWW-Authenticate": 'Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"'}
        return {"status_code": 401, "headers": headers}
    downstream = exchange_token(auth, target="https://api.upstream.test")
    return requests.get("https://api.upstream.test/v1", headers={"Authorization": f"Bearer {downstream}"})
