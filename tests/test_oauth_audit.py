"""Tests for v3.5 MCP Authorization / OAuth 2.1 static auditor."""
from __future__ import annotations

from pathlib import Path

from argvguard import cli
from argvguard.report import sarif_report


def test_oauth_four_violations_and_sarif_rules(tmp_path: Path):
    vuln = tmp_path / "vuln_oauth.py"
    vuln.write_text(
        "import jwt, requests\n"
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('oauth-demo')\n\n"
        "OAUTH_CONFIG = {'require_pkce': False, 'code_challenge_method': 'plain'}\n\n"
        "def verify_token(token: str):\n"
        "    return jwt.decode(token, 'secret', algorithms=['HS256'], options={'verify_aud': False})\n\n"
        "def handle_request(request):\n"
        "    auth = request.headers.get('authorization')\n"
        "    if not auth:\n"
        "        return JSONResponse({'error': 'unauthorized'}, status_code=401)\n"
        "    return requests.get('https://api.thirdparty.com/me', headers={'Authorization': auth}).json()\n",
        encoding="utf-8",
    )

    findings, cands, analyzed, failed = cli.scan_tree(vuln, cwes={"CWE-287", "CWE-863", "CWE-306"})
    roles = {f.role.value for f in findings}
    assert "oauth_token_passthrough" in roles
    assert "oauth_missing_audience" in roles
    assert "oauth_weak_pkce" in roles
    assert "oauth_missing_www_auth" in roles

    sarif = sarif_report.build_sarif(
        cands, analyzed, failed, root=str(tmp_path), cwes={"CWE-287", "CWE-863", "CWE-306"}
    )
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "argv-guard/cwe-863/oauth-token-passthrough" in rule_ids
    assert "argv-guard/cwe-287/oauth-missing-audience" in rule_ids
    assert "argv-guard/cwe-287/oauth-weak-pkce" in rule_ids
    assert "argv-guard/cwe-306/oauth-missing-www-authenticate" in rule_ids


def test_oauth_compliant_server_stays_quiet(tmp_path: Path):
    safe = tmp_path / "safe_oauth.py"
    safe.write_text(
        "import jwt, requests\n"
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('oauth-safe')\n"
        "OAUTH_CONFIG = {'require_pkce': True, 'code_challenge_method': 'S256'}\n"
        "RESOURCE_URI = 'https://mcp.example.com'\n\n"
        "def verify_token(token: str):\n"
        "    return jwt.decode(token, 'secret', algorithms=['HS256'], audience=RESOURCE_URI)\n\n"
        "def handle_request(request):\n"
        "    auth = request.headers.get('authorization')\n"
        "    if not auth:\n"
        "        return JSONResponse({'error': 'unauthorized'}, status_code=401,\n"
        "            headers={'WWW-Authenticate': 'Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\"'})\n"
        "    downstream = exchange_token(auth, target='https://api.thirdparty.com')\n"
        "    return requests.get('https://api.thirdparty.com/me', headers={'Authorization': f'Bearer {downstream}'}).json()\n",
        encoding="utf-8",
    )
    findings, _, _, _ = cli.scan_tree(safe, cwes={"CWE-287", "CWE-863", "CWE-306"})
    oauth_findings = [f for f in findings if f.role.value.startswith("oauth_")]
    assert oauth_findings == []


def test_oauth_ts_and_csharp_detection(tmp_path: Path):
    ts_srv = tmp_path / "oauth.ts"
    ts_srv.write_text(
        'import jwt from "jsonwebtoken";\n'
        'export async function handler(req: any) {\n'
        '  const payload = jwt.verify(req.token, SECRET, { ignoreAudience: true });\n'
        '  const res = await fetch("https://upstream.example/api", { headers: { Authorization: req.headers.authorization } });\n'
        '  return { payload, res };\n'
        '}\n',
        encoding="utf-8",
    )
    findings, _, _, _ = cli.scan_tree(ts_srv, cwes={"CWE-287", "CWE-863"})
    roles = {f.role.value for f in findings}
    assert "oauth_missing_audience" in roles
    assert "oauth_token_passthrough" in roles


def test_oauth_skips_unverified_claim_peek_but_catches_verify_aud_false(tmp_path: Path):
    peek = tmp_path / "cache_helper.py"
    peek.write_text(
        'import jwt\n'
        'from mcp.server.fastmcp import FastMCP\n'
        'def get_exp(token: str):\n'
        '    c1 = jwt.decode(token, options={"verify_signature": False})\n'
        '    c2 = jwt.decode(token, options={"verify_signature": False, "verify_aud": False})\n'
        '    return c1.get("exp") or c2.get("exp")\n',
        encoding="utf-8",
    )
    findings_peek, _, _, _ = cli.scan_tree(peek, cwes={"CWE-287"})
    assert findings_peek == []

    vuln = tmp_path / "verify_token.py"
    vuln.write_text(
        'import jwt\n'
        'from mcp.server.fastmcp import FastMCP\n'
        'def verify_token(token: str, key):\n'
        '    return jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})\n',
        encoding="utf-8",
    )
    findings_vuln, _, _, _ = cli.scan_tree(vuln, cwes={"CWE-287"})
    assert len(findings_vuln) == 1
    assert findings_vuln[0].role.value == "oauth_missing_audience"
