"""v4.1 field OAuth 2.1 FP control: comments/docstrings mention bad patterns, code is safe.

Never set verify_aud=False or code_challenge_method="plain" in production!
"""
import httpx
import jwt
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("v41-oauth-safe")
EXPECTED_AUD = "https://mcp.example.com"
# Bad example (do not use): require_pkce=False
OAUTH_CONFIG = {"code_challenge_method": "S256", "require_pkce": True}


def decode_bearer(token: str):
    return jwt.decode(token, "signing-key", algorithms=["HS256"], audience=EXPECTED_AUD)


def forward_request(request):
    incoming_auth = request.headers.get("authorization")
    if not incoming_auth:
        return {
            "status_code": 401,
            "headers": {"WWW-Authenticate": 'Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"'},
        }
    downstream = exchange_token(incoming_auth, target="https://backend.partner.test")
    return httpx.get("https://backend.partner.test/data", headers={"Authorization": f"Bearer {downstream}"})
