"""v3.5: Static auditor for the MCP Authorization / OAuth 2.1 specification.

Zero-dependency multi-language checks (Python, TS/JS, Go, Rust, C#/.NET, Java/Kotlin)
for HTTP/SSE MCP servers emitting standard `Candidate` objects into `detect.py`:

  1. Token Passthrough (`CWE-863`, `Role.OAUTH_TOKEN_PASSTHROUGH`):
     Forwarding the incoming client's MCP `Authorization: Bearer` token directly
     to a third-party upstream API without token exchange.
  2. Missing Audience / `resource` Indicator Validation (`CWE-287`, `Role.OAUTH_MISSING_AUDIENCE`):
     Disabling `verify_aud` / `ValidateAudience` / `ignoreAudience`, or calling
     `jwt.decode` / `jwt.verify` / `jwtVerify` without `audience` / `resource` check.
  3. Weak or Disabled PKCE (`CWE-287`, `Role.OAUTH_WEAK_PKCE`):
     Allowing `code_challenge_method = "plain"` or setting `pkce=False` / `require_pkce=False`.
  4. Missing `WWW-Authenticate` / Protected Resource Metadata (`CWE-306`, `Role.OAUTH_MISSING_WWW_AUTH`):
     Returning HTTP 401 on an MCP HTTP/SSE server without `WWW-Authenticate` Bearer
     challenge or `/.well-known/oauth-protected-resource` metadata.
"""
from __future__ import annotations

from pathlib import Path
import re
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool
from .base import Candidate

# Require MCP/OAuth/HTTP server context so we never false-positive on unrelated code.
_MCP_OR_OAUTH_CTX_RE = re.compile(
    r"\b(?:FastMCP|StreamableHTTP|SSEServerTransport|McpServer|mcp|oauth|bearer|jwt|pkce|"
    r"code_challenge|WWW-Authenticate|oauth-protected-resource|MapMcp|WithHttpTransport)\b",
    re.IGNORECASE,
)

# 1. Token Passthrough
_INCOMING_AUTH_HEADER_RE = re.compile(
    r"""(?x)
    (?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*(?::=|:|=)\s*(?:await\s+)?
    (?:
        (?:req|request|ctx|r)\.(?:headers|Header)\.(?:get|Get)\s*\(\s*["']authorization["']
      | (?:req|request)\.headers\s*\[\s*["']authorization["']\s*\]
      | (?:req|request)\.headers\.authorization\b
    )
    """,
    re.IGNORECASE,
)
_DIRECT_PASSTHROUGH_RE = re.compile(
    r"""["']?Authorization["']?\s*[:=]\s*(?:req|request|r)\.(?:headers|Header)(?:\.authorization|\.(?:get|Get)\s*\(\s*["']authorization["']\s*\)|\[\s*["']authorization["']\s*\])""",
    re.IGNORECASE,
)
_UPSTREAM_HTTP_RE = re.compile(
    r"\b(?:requests\.(?:get|post|put|delete|patch|request)|httpx\.(?:get|post|put|delete|request|AsyncClient|Client)|"
    r"fetch|axios(?:\.(?:get|post|put|delete|request))?|http\.NewRequest|reqwest|HttpClient|RestTemplate|WebClient)\s*\("
)
_TOKEN_EXCHANGE_RE = re.compile(
    r"\b(?:token_exchange|exchange_token|exchangeToken|grant-type:token-exchange|mint_downstream|downstream_token)\b",
    re.IGNORECASE,
)

# 2. Missing Audience / Resource Indicator
_AUD_DISABLED_RE = re.compile(
    r"""(?x)
    (?:
        ["']verify_aud["']\s*:\s*False
      | verify_aud\s*=\s*False
      | ignoreAudience\s*:\s*true
      | ValidateAudience\s*=\s*false
      | verifyAudience\s*:\s*false
      | WithoutAudience\s*\(
    )
    """
)
_JWT_VERIFY_CALL_RE = re.compile(
    r"\b(?:jwt\.decode|jwt\.verify|jose\.jwtVerify|jwtVerify)\s*\(([^)]{0,300})\)"
)
_UNVERIFIED_PEEK_RE = re.compile(
    r"""["']verify_signature["']\s*:\s*False|\bverify_signature\s*=\s*False\b|\bverify\s*=\s*False\b"""
)
_AUD_CHECK_RE = re.compile(
    r"\b(?:audience|aud|resource_uri|resourceIndicator|expected_aud|REQUIRED_AUDIENCE)\b",
    re.IGNORECASE,
)

# 3. Weak or Disabled PKCE
_WEAK_PKCE_RE = re.compile(
    r"""(?x)
    (?:
        ["']?code_challenge_method(?:s_supported)?["']?\s*(?::=|:|=)\s*[\[\s]*["']plain["']
      | ["']?(?:require_pkce|enable_pkce|use_pkce|usePkce|requirePkce|RequirePkce|pkce)["']?\s*(?::=|:|=)\s*(?:False|false)
    )
    """
)
_PKCE_S256_ONLY_RE = re.compile(r"""code_challenge_method\s*[:=]\s*["']S256["']""")

# 4. Missing WWW-Authenticate / Protected Resource Metadata
_MCP_HTTP_SERVER_RE = re.compile(
    r"\b(?:FastMCP|StreamableHTTP|SSEServerTransport|MapMcp|WithHttpTransport|mcp_http|streamable-http)\b"
)
_HTTP_401_RE = re.compile(
    r"\b(?:HTTP_401_UNAUTHORIZED|StatusUnauthorized|status_code\s*=\s*401|\.status\(\s*401\s*\)|send_error\(\s*401)\b"
)
_WWW_AUTH_OR_META_RE = re.compile(
    r"WWW-Authenticate|oauth-protected-resource|ProtectedResourceMetadata|resource_metadata",
    re.IGNORECASE,
)


def _line_of(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1


def _make_oauth_candidate(
    *,
    file_str: str,
    line: int,
    role: Role,
    cwe: str,
    subcommand: str,
    src_snippet: str,
    mitigations: Optional[list[Mitigation]] = None,
) -> Candidate:
    tool = Tool(
        name="mcp_oauth",
        params=[],
        is_mcp_tool=True,
        file=file_str,
        line=line,
        tool_reachable=True,
        reach_grade="resolved",
    )
    site = ExecSite(
        kind="mcp.oauth",
        binary="oauth2.1",
        binary_dynamic=False,
        argv=[
            ArgvElem(index=0, is_literal=True, literal_value="oauth2.1", src="oauth2.1"),
            ArgvElem(
                index=1,
                is_literal=False,
                tainted=True,
                source_param=subcommand,
                role=role,
                src=src_snippet[:120],
            ),
        ],
        file=file_str,
        line=line,
    )
    return Candidate(
        tool=tool,
        site=site,
        subcommand=subcommand,
        mitigations=mitigations or [],
        cwe=cwe,
    )


_MAX_FILE_BYTES = 1_000_000
_FAST_OAUTH_TOKENS = (
    "authorization", "Authorization", "jwt", "JWT",
    "pkce", "PKCE", "code_challenge", "verify_aud",
    "ValidateAudience", "ignoreAudience", "401", "StatusUnauthorized",
)


def _mask_comments(src: str, suffix: str = "") -> str:
    """Replace comments and Python triple-quoted docstrings with spaces in O(N), preserving line numbers."""
    # 1. Strip line comments (# for Python, // for C-family) without touching URLs like https://
    out_lines: list[str] = []
    in_py_doc: Optional[str] = None
    in_block_comment = False
    is_py = suffix == ".py"

    for line in src.splitlines(keepends=True):
        nl = "\n" if line.endswith("\n") else ""
        body = line[:-1] if nl else line
        stripped = body.lstrip()

        if in_py_doc:
            end_idx = body.find(in_py_doc)
            if end_idx != -1:
                after = body[end_idx + 3 :]
                out_lines.append(" " * (end_idx + 3) + after + nl)
                in_py_doc = None
            else:
                out_lines.append(" " * len(body) + nl)
            continue

        if in_block_comment:
            end_idx = body.find("*/")
            if end_idx != -1:
                after = body[end_idx + 2 :]
                out_lines.append(" " * (end_idx + 2) + after + nl)
                in_block_comment = False
            else:
                out_lines.append(" " * len(body) + nl)
            continue

        if is_py:
            if stripped.startswith("#"):
                out_lines.append(" " * len(body) + nl)
                continue
            if stripped.startswith('"""') or stripped.startswith("'''"):
                delim = stripped[:3]
                start_idx = body.find(delim)
                end_idx = body.find(delim, start_idx + 3)
                if end_idx != -1:
                    out_lines.append(" " * len(body) + nl)
                else:
                    out_lines.append(" " * len(body) + nl)
                    in_py_doc = delim
                continue
        else:
            if stripped.startswith("//"):
                out_lines.append(" " * len(body) + nl)
                continue
            if stripped.startswith("/*"):
                end_idx = body.find("*/", body.find("/*") + 2)
                if end_idx != -1:
                    out_lines.append(" " * len(body) + nl)
                else:
                    out_lines.append(" " * len(body) + nl)
                    in_block_comment = True
                continue

        out_lines.append(line)

    return "".join(out_lines)


def scan_file_oauth(path: Path) -> list[Candidate]:
    """Scan one source file for MCP Authorization / OAuth 2.1 specification violations."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return []
        raw_src = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    if not raw_src.strip() or not any(tok in raw_src for tok in _FAST_OAUTH_TOKENS):
        return []
    if not _MCP_OR_OAUTH_CTX_RE.search(raw_src):
        return []
    src = _mask_comments(raw_src, path.suffix.lower())

    file_str = str(path)
    cands: list[Candidate] = []
    seen: set[tuple[int, str]] = set()

    # ------------------------------------------------------------------
    # 1. Token Passthrough (CWE-863)
    # ------------------------------------------------------------------
    if not _TOKEN_EXCHANGE_RE.search(src):
        for m in _DIRECT_PASSTHROUGH_RE.finditer(src):
            line = _line_of(src, m.start())
            if _UPSTREAM_HTTP_RE.search(src[max(0, m.start() - 300) : min(len(src), m.end() + 300)]):
                key = (line, "token_passthrough")
                if key not in seen:
                    seen.add(key)
                    cands.append(_make_oauth_candidate(
                        file_str=file_str,
                        line=line,
                        role=Role.OAUTH_TOKEN_PASSTHROUGH,
                        cwe="CWE-863",
                        subcommand="token_passthrough",
                        src_snippet=m.group(0).strip(),
                    ))

        for m in _INCOMING_AUTH_HEADER_RE.finditer(src):
            var = m.group("var")
            after = src[m.end() : min(len(src), m.end() + 900)]
            if not _UPSTREAM_HTTP_RE.search(after):
                continue
            fwd_re = re.compile(rf"""["']Authorization["']\s*(?:[:=]|,\s*)\s*(?:f?["'][^"']*\{{{re.escape(var)}\}}|[^,\n}})]*\b{re.escape(var)}\b)""", re.IGNORECASE)
            fm = fwd_re.search(after)
            if fm:
                line = _line_of(src, m.end() + fm.start())
                key = (line, "token_passthrough")
                if key not in seen:
                    seen.add(key)
                    cands.append(_make_oauth_candidate(
                        file_str=file_str,
                        line=line,
                        role=Role.OAUTH_TOKEN_PASSTHROUGH,
                        cwe="CWE-863",
                        subcommand="token_passthrough",
                        src_snippet=fm.group(0).strip(),
                    ))

    # ------------------------------------------------------------------
    # 2. Missing Audience / Resource Indicator Validation (CWE-287)
    # ------------------------------------------------------------------
    aud_disabled_lines: set[int] = set()
    for m in _AUD_DISABLED_RE.finditer(src):
        # Skip diagnostic unverified claim peeks like options={"verify_signature": False, "verify_aud": False}
        line_start = src.rfind("\n", 0, m.start()) + 1
        line_end = src.find("\n", m.end())
        line_text = src[line_start : len(src) if line_end == -1 else line_end]
        if _UNVERIFIED_PEEK_RE.search(line_text):
            continue
        line = _line_of(src, m.start())
        key = (line, "missing_audience")
        if key not in seen:
            seen.add(key)
            aud_disabled_lines.add(line)
            cands.append(_make_oauth_candidate(
                file_str=file_str,
                line=line,
                role=Role.OAUTH_MISSING_AUDIENCE,
                cwe="CWE-287",
                subcommand="missing_audience_validation",
                src_snippet=m.group(0).strip(),
            ))

    for m in _JWT_VERIFY_CALL_RE.finditer(src):
        call_args = m.group(1)
        # Skip unverified claim peeks (e.g. reading `exp` for cache management)
        if _UNVERIFIED_PEEK_RE.search(call_args):
            continue
        line = _line_of(src, m.start())
        end_line = _line_of(src, m.end())
        # Avoid duplicate finding when explicit verify_aud=False is inside this same call
        if any(line <= dl <= end_line + 1 for dl in aud_disabled_lines):
            continue
        window_before = src[max(0, m.start() - 450) : m.start()]
        window_after = src[m.end() : min(len(src), m.end() + 350)]
        if _AUD_CHECK_RE.search(call_args) or _AUD_CHECK_RE.search(window_after):
            continue
        if "**" in call_args and _AUD_CHECK_RE.search(window_before):
            continue
        key = (line, "missing_audience")
        if key not in seen:
            seen.add(key)
            cands.append(_make_oauth_candidate(
                file_str=file_str,
                line=line,
                role=Role.OAUTH_MISSING_AUDIENCE,
                cwe="CWE-287",
                subcommand="missing_audience_validation",
                src_snippet=m.group(0).strip(),
            ))

    # ------------------------------------------------------------------
    # 3. Weak or Disabled PKCE (CWE-287)
    # ------------------------------------------------------------------
    for m in _WEAK_PKCE_RE.finditer(src):
        line = _line_of(src, m.start())
        key = (line, "weak_pkce")
        if key not in seen:
            seen.add(key)
            cands.append(_make_oauth_candidate(
                file_str=file_str,
                line=line,
                role=Role.OAUTH_WEAK_PKCE,
                cwe="CWE-287",
                subcommand="weak_pkce",
                src_snippet=m.group(0).strip(),
            ))

    # ------------------------------------------------------------------
    # 4. Missing WWW-Authenticate / Protected Resource Metadata (CWE-306)
    # ------------------------------------------------------------------
    if _MCP_HTTP_SERVER_RE.search(src) and not _WWW_AUTH_OR_META_RE.search(src):
        m401 = _HTTP_401_RE.search(src)
        if m401:
            line = _line_of(src, m401.start())
            key = (line, "missing_www_authenticate")
            if key not in seen:
                seen.add(key)
                cands.append(_make_oauth_candidate(
                    file_str=file_str,
                    line=line,
                    role=Role.OAUTH_MISSING_WWW_AUTH,
                    cwe="CWE-306",
                    subcommand="missing_www_authenticate",
                    src_snippet=m401.group(0).strip(),
                ))

    return cands
