"""HTTP / SSE transport security extractors for Python MCP servers.

Detects:
  - CWE-306: Binding an MCP HTTP/SSE server to 0.0.0.0 / :: without auth middleware,
             or weak Bearer/OAuth header checks (prefix-only without verification).
  - CWE-346: Explicit DNS rebinding protection opt-out (`enable_dns_rebinding_protection=False`)
             or MCP HTTP/SSE servers without Origin/Host header validation.
  - CWE-942: Permissive CORS (`allow_origins=["*"]` with `allow_credentials=True`,
             wildcard CORS on MCP HTTP/SSE endpoints, or unvalidated Origin reflection).
"""
from __future__ import annotations

import ast
import re
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool
from .base import Candidate, fast_source_segment

_WILDCARD_HOSTS = {"0.0.0.0", "::", "[::]", ""}
_HTTP_TRANSPORTS = {"sse", "http", "streamable-http", "streamable_http"}

_AUTH_INDICATORS_RE = re.compile(
    r"\b("
    r"TokenVerifier|OAuthProvider|OAuthAuthorizationServerProvider|AuthSettings|"
    r"BearerAuthBackend|HTTPBearer|OAuth2PasswordBearer|OAuth2AuthorizationCodeBearer|"
    r"APIKeyHeader|StaticTokenVerifier|JWTVerifier|IntrospectionTokenVerifier|"
    r"verify_token|verify_bearer|validate_token|check_auth|require_auth|"
    r"compare_digest|jwt\.decode|jose\.jwt|PyJWKClient|AuthenticationMiddleware"
    r")\b"
)

_ORIGIN_HOST_INDICATORS_RE = re.compile(
    r"\b("
    r"TrustedHostMiddleware|allowed_hosts|allowed_origins|ALLOWED_ORIGINS|ALLOWED_HOSTS|"
    r"validate_origin|check_origin|verify_origin|dns_rebinding"
    r")\b"
)


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_bool(node: Optional[ast.AST]) -> Optional[bool]:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _snippet(source: str, node: ast.AST, max_len: int = 100) -> str:
    s = fast_source_segment(source, node) or ""
    s = " ".join(s.split())
    return s[:max_len]


def _get_kw(call: ast.Call, name: str) -> Optional[ast.AST]:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _contains_wildcard_origin(node: Optional[ast.AST]) -> bool:
    if node is None:
        return False
    if _const_str(node) == "*":
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_const_str(e) == "*" for e in node.elts)
    return False


def _resolve_host_value(
    node: Optional[ast.AST],
    var_hosts: dict[str, str],
) -> Optional[str]:
    if node is None:
        return None
    s = _const_str(node)
    if s is not None:
        return s
    if isinstance(node, ast.Name):
        return var_hosts.get(node.id)
    if isinstance(node, ast.Call):
        ch = _attr_chain(node.func)
        if ch in ("os.getenv", "os.environ.get", "getenv") and len(node.args) >= 2:
            return _const_str(node.args[1])
        if ch in ("os.getenv", "os.environ.get", "getenv"):
            default_kw = _get_kw(node, "default")
            if default_kw is not None:
                return _const_str(default_kw)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        # e.g. os.getenv("HOST") or "0.0.0.0"
        for v in node.values:
            s = _resolve_host_value(v, var_hosts)
            if s is not None:
                return s
    return None


def _module_has_mcp_http(tree: ast.Module, source: str) -> bool:
    if any(
        tok in source
        for tok in (
            "FastMCP",
            "SseServerTransport",
            "StreamableHTTPServerTransport",
            "run_http_async",
            "run_sse_async",
            "sse_app",
            "streamable_http_app",
        )
    ):
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            tr = _get_kw(node, "transport")
            if _const_str(tr) in _HTTP_TRANSPORTS:
                return True
    return False


def _module_has_auth_guard(tree: ast.Module, source: str) -> bool:
    if _AUTH_INDICATORS_RE.search(source):
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if _get_kw(node, "auth") is not None or _get_kw(node, "token_verifier") is not None:
                return True
            if _get_kw(node, "auth_server_provider") is not None:
                return True
    return False


def _is_env_opt_in_if(node: ast.If) -> bool:
    """True when an `if` branch explicitly gates an opt-in override on an env var
    and has an `else` branch preserving the safe default."""
    if not node.orelse:
        return False
    for sub in ast.walk(node.test):
        if isinstance(sub, ast.Call):
            ch = _attr_chain(sub.func)
            if ch in ("os.environ.get", "os.getenv", "getenv"):
                return True
        elif isinstance(sub, ast.Subscript) and _attr_chain(sub.value) == "os.environ":
            return True
    return False


def _opt_in_dns_disable_lines(tree: ast.AST) -> set[int]:
    """Line numbers of `enable_dns_rebinding_protection=False` calls guarded by
    an explicit env-var opt-in `if ... else ...` block (safe by default)."""
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and _is_env_opt_in_if(node):
            for stmt in node.body:
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Call):
                        v = _get_kw(sub, "enable_dns_rebinding_protection")
                        if _const_bool(v) is False:
                            lines.add(sub.lineno)
    return lines


def _module_has_origin_or_host_guard(tree: ast.Module, source: str) -> bool:
    opt_in_lines = _opt_in_dns_disable_lines(tree)
    if _ORIGIN_HOST_INDICATORS_RE.search(source):
        # Make sure the only mention isn't an unconditional `enable_dns_rebinding_protection=False`
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                v = _get_kw(node, "enable_dns_rebinding_protection")
                if _const_bool(v) is False and node.lineno not in opt_in_lines:
                    return False
        return True
    # Check explicit Origin or Host header inspection on request.headers
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get":
            if node.args and (_const_str(node.args[0]) or "").lower() in ("origin", "host"):
                if "headers" in _attr_chain(node.func.value).lower():
                    return True
        if isinstance(node, ast.Subscript):
            if (_const_str(node.slice) or "").lower() in ("origin", "host"):
                if "headers" in _attr_chain(node.value).lower():
                    return True
    return False


def _make_transport_candidate(
    *,
    cwe: str,
    role: Role,
    func_name: str,
    func_line: int,
    sink_kind: str,
    subcommand: str,
    param_label: str,
    src_snippet: str,
    file_path: str,
    line: int,
    mitigations: Optional[list[Mitigation]] = None,
) -> Candidate:
    tool = Tool(
        name=func_name,
        params=[],
        is_mcp_tool=False,
        file=file_path,
        line=func_line,
        tool_reachable=True,
        reach_grade="resolved",
        reach_chain=[func_name],
    )
    argv = [
        ArgvElem(index=0, is_literal=True, literal_value="http_transport", role=Role.UNKNOWN, src=sink_kind),
        ArgvElem(
            index=1,
            is_literal=False,
            tainted=True,
            source_param=param_label,
            role=role,
            src=src_snippet,
        ),
    ]
    site = ExecSite(
        kind=sink_kind,
        binary="http_transport",
        binary_dynamic=False,
        argv=argv,
        file=file_path,
        line=line,
    )
    return Candidate(
        tool=tool,
        site=site,
        subcommand=subcommand,
        mitigations=list(mitigations or []),
        cwe=cwe,
    )


_NON_AUTH_HELPER_RE = re.compile(r"(mask|redact|sanitize|format|log|strip|extract|parse)", re.I)


def _check_weak_bearer_in_func(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    source: str,
    file_path: str,
) -> list[Candidate]:
    """Detect prefix-only Bearer checks (`if auth.startswith('Bearer '):`) without verification."""
    out: list[Candidate] = []
    if _NON_AUTH_HELPER_RE.search(fn.name):
        return out
    fn_src = fast_source_segment(source, fn) or ""
    # If function performs real verification (compare_digest, jwt.decode, verify_*, ==, in), skip.
    if _AUTH_INDICATORS_RE.search(fn_src):
        return out
    has_token_compare = False
    returns_bool_true = False
    bearer_check_node: Optional[ast.Call] = None
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "startswith":
            if n.args and (_const_str(n.args[0]) or "").lower() == "bearer ":
                bearer_check_node = n
        if isinstance(n, ast.Return) and isinstance(n.value, ast.Constant) and n.value.value is True:
            returns_bool_true = True
        if isinstance(n, ast.Compare):
            # Look for a comparison against something other than None/""/0
            for op, comp in zip(n.ops, n.comparators):
                if isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)):
                    if isinstance(comp, ast.Constant) and comp.value in (None, "", 0):
                        continue
                    has_token_compare = True
                    break
    if bearer_check_node is not None and not has_token_compare and (
        returns_bool_true or re.search(r"(auth|verify|check|valid|guard|middleware|require)", fn.name, re.I)
    ):
        out.append(_make_transport_candidate(
            cwe="CWE-306",
            role=Role.TRANSPORT_BIND,
            func_name=fn.name,
            func_line=fn.lineno,
            sink_kind="bearer_auth_check",
            subcommand="weak_bearer_check",
            param_label="authorization",
            src_snippet=_snippet(source, bearer_check_node),
            file_path=file_path,
            line=bearer_check_node.lineno,
        ))
    return out


def scan_module_transport(tree: ast.Module, source: str, file_path: str) -> list[Candidate]:
    """Extract CWE-306, CWE-346, and CWE-942 transport candidates from a Python module."""
    out: list[Candidate] = []

    has_mcp_http = _module_has_mcp_http(tree, source)
    has_auth = _module_has_auth_guard(tree, source)
    has_origin_guard = _module_has_origin_or_host_guard(tree, source)

    # Collect module-level host assignments (e.g. HOST = "0.0.0.0", DEFAULT_HOST = os.getenv("HOST", "0.0.0.0"))
    mod_hosts: dict[str, str] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            val = _resolve_host_value(stmt.value, mod_hosts)
            if val is not None:
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        mod_hosts[tgt.id] = val

    # Walk top-level and function scopes
    scopes: list[tuple[str, int, list[ast.stmt], dict[str, str]]] = [
        ("<module>", 1, tree.body, dict(mod_hosts))
    ]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_hosts = dict(mod_hosts)
            # Capture parameter defaults like `host: str = "0.0.0.0"`
            args = node.args
            all_args = list(args.posonlyargs) + list(args.args)
            defaults = list(args.defaults)
            offset = len(all_args) - len(defaults)
            for idx, d in enumerate(defaults):
                arg_name = all_args[offset + idx].arg
                v = _resolve_host_value(d, local_hosts)
                if v is not None:
                    local_hosts[arg_name] = v
            for ka, kd in zip(args.kwonlyargs, args.kw_defaults):
                if kd is not None:
                    v = _resolve_host_value(kd, local_hosts)
                    if v is not None:
                        local_hosts[ka.arg] = v
            # Also capture simple assignments inside function
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign):
                    v = _resolve_host_value(sub.value, local_hosts)
                    if v is not None:
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                local_hosts[tgt.id] = v
            scopes.append((node.name, node.lineno, node.body, local_hosts))
            out.extend(_check_weak_bearer_in_func(node, source, file_path))

    seen_sites: set[tuple[str, int, str]] = set()

    def _emit_once(cand: Candidate) -> None:
        key = (cand.cwe, cand.site.line, cand.subcommand or "")
        if key not in seen_sites:
            seen_sites.add(key)
            out.append(cand)

    opt_in_dns_lines = _opt_in_dns_disable_lines(tree)

    for func_name, func_line, body, host_vars in scopes:
        for stmt in body:
            for node in ast.walk(stmt):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and func_name == "<module>":
                    continue
                if not isinstance(node, ast.Call):
                    continue

                ch = _attr_chain(node.func)
                last = ch.split(".")[-1] if ch else ""

                # 1. Explicit DNS rebinding protection opt-out (CWE-346)
                dns_kw = _get_kw(node, "enable_dns_rebinding_protection")
                if _const_bool(dns_kw) is False and node.lineno not in opt_in_dns_lines:
                    _emit_once(_make_transport_candidate(
                        cwe="CWE-346",
                        role=Role.ORIGIN_POLICY,
                        func_name=func_name,
                        func_line=func_line,
                        sink_kind=ch or "TransportSecuritySettings",
                        subcommand="dns_rebinding_disabled",
                        param_label="enable_dns_rebinding_protection",
                        src_snippet=_snippet(source, node),
                        file_path=file_path,
                        line=node.lineno,
                    ))

                # 2. CORS Middleware / Header checks (CWE-942)
                is_cors_call = last == "CORSMiddleware" or (
                    last == "add_middleware"
                    and node.args
                    and _attr_chain(node.args[0]).endswith("CORSMiddleware")
                ) or (
                    last == "Middleware"
                    and node.args
                    and _attr_chain(node.args[0]).endswith("CORSMiddleware")
                )
                if is_cors_call:
                    origins_kw = _get_kw(node, "allow_origins")
                    creds_kw = _get_kw(node, "allow_credentials")
                    if _contains_wildcard_origin(origins_kw):
                        if _const_bool(creds_kw) is True:
                            _emit_once(_make_transport_candidate(
                                cwe="CWE-942",
                                role=Role.CORS_POLICY,
                                func_name=func_name,
                                func_line=func_line,
                                sink_kind="CORSMiddleware",
                                subcommand="cors_wildcard_credentials",
                                param_label="allow_origins",
                                src_snippet=_snippet(source, node),
                                file_path=file_path,
                                line=node.lineno,
                            ))
                        elif has_mcp_http:
                            _emit_once(_make_transport_candidate(
                                cwe="CWE-942",
                                role=Role.CORS_POLICY,
                                func_name=func_name,
                                func_line=func_line,
                                sink_kind="CORSMiddleware",
                                subcommand="cors_wildcard_mcp",
                                param_label="allow_origins",
                                src_snippet=_snippet(source, node),
                                file_path=file_path,
                                line=node.lineno,
                            ))

                # 3. MCP HTTP / SSE server startup & host binding (CWE-306 & CWE-346)
                is_mcp_run = last in ("run", "run_http_async", "run_sse_async") and (
                    _const_str(_get_kw(node, "transport")) in _HTTP_TRANSPORTS
                    or last in ("run_http_async", "run_sse_async")
                )
                is_mcp_ctor = last in ("FastMCP", "SseServerTransport", "StreamableHTTPServerTransport")
                is_uvicorn = ch in ("uvicorn.run", "uvicorn.Config")

                if is_mcp_run or (is_uvicorn and has_mcp_http) or (is_mcp_ctor and _get_kw(node, "host") is not None):
                    host_kw = _get_kw(node, "host")
                    host_val = _resolve_host_value(host_kw, host_vars)
                    if host_val in _WILDCARD_HOSTS and host_kw is not None:
                        mitigs = [Mitigation("auth_middleware", "authentication verifier/middleware present")] if has_auth else []
                        _emit_once(_make_transport_candidate(
                            cwe="CWE-306",
                            role=Role.TRANSPORT_BIND,
                            func_name=func_name,
                            func_line=func_line,
                            sink_kind=ch or last,
                            subcommand="wildcard_host_bind",
                            param_label="host",
                            src_snippet=_snippet(source, node),
                            file_path=file_path,
                            line=node.lineno,
                            mitigations=mitigs,
                        ))

                # Missing Origin/Host validation on MCP HTTP/SSE transport startup
                if is_mcp_run or last in ("SseServerTransport", "StreamableHTTPServerTransport"):
                    mitigs = [Mitigation("origin_validation", "Origin/Host validation present")] if has_origin_guard else []
                    _emit_once(_make_transport_candidate(
                        cwe="CWE-346",
                        role=Role.ORIGIN_POLICY,
                        func_name=func_name,
                        func_line=func_line,
                        sink_kind=ch or last,
                        subcommand="missing_origin_check",
                        param_label="transport",
                        src_snippet=_snippet(source, node),
                        file_path=file_path,
                        line=node.lineno,
                        mitigations=mitigs,
                    ))

    return out
