"""v2.5: Streamable HTTP / SSE Reverse Proxy (`argv-guard proxy --http`).

Sits in front of any Streamable HTTP or SSE MCP server (e.g.
`--listen 127.0.0.1:8080 --upstream http://127.0.0.1:3000`) and enforces:
  1. CWE-346 DNS rebinding defense: strict `Host` and `Origin` header allowlist
     (loopback-only by default, extensible via `--allow-host` / `--allow-origin`).
  2. CWE-306 authentication: optional constant-time Bearer token verification
     (`hmac.compare_digest`).
  3. Full runtime MCP guard on JSON-RPC POST and SSE `text/event-stream` traffic:
     KB flag injection (CWE-88), Policy-as-Code (CWE-22/918/read_only),
     Runtime Schema Pinning (`--schema-lock`), Tool Poisoning (`--check-prompts`),
     and Session-Level Lethal Trifecta Guard (`--trifecta-guard`).

Zero external dependencies (stdlib `http.server` + `http.client`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
import threading
from typing import Any, Mapping, Optional
from urllib.parse import urlparse

from .. import kb
from .policy import SessionTaintTracker
from .proxy import (
    GuardDecision,
    ProxyConfig,
    inspect_tool_call,
    inspect_tools_list_response,
)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


@dataclass
class HttpProxyConfig:
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    upstream_url: str = "http://127.0.0.1:3000"
    allowed_origins: list[str] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)
    bearer_token: Optional[str] = None
    proxy_config: ProxyConfig = field(default_factory=ProxyConfig)


def _extract_host_without_port(raw_host: str) -> str:
    s = raw_host.strip().lower()
    if s.startswith("["):
        end = s.find("]")
        return s[: end + 1] if end != -1 else s
    return s.split(":", 1)[0]


def validate_http_boundary(
    headers: Mapping[str, str],
    config: HttpProxyConfig,
) -> Optional[tuple[int, str]]:
    """Validate Host, Origin (CWE-346) and optional Bearer token (CWE-306).

    Returns `None` when the request passes boundary security checks, or
    `(http_status, reason)` when it must be rejected.
    """
    norm = {k.lower(): v for k, v in headers.items()}

    # 1. Host header allowlist (blocks DNS rebinding attacks like evil.com -> 127.0.0.1)
    raw_host = norm.get("host", "").strip()
    if raw_host:
        host_only = _extract_host_without_port(raw_host)
        allowed_hosts = _LOOPBACK_HOSTS | {h.lower().strip() for h in config.allowed_hosts}
        if host_only not in allowed_hosts:
            return (403, f"CWE-346 DNS rebinding guard: disallowed Host header '{raw_host}'")

    # 2. Origin header allowlist (blocks cross-origin browser requests)
    raw_origin = norm.get("origin", "").strip()
    if raw_origin:
        parsed_o = urlparse(raw_origin)
        o_host = (parsed_o.hostname or "").lower()
        explicit_origins = {o.rstrip("/").lower() for o in config.allowed_origins}
        if raw_origin.rstrip("/").lower() not in explicit_origins and o_host not in _LOOPBACK_HOSTS:
            return (403, f"CWE-346 DNS rebinding guard: disallowed Origin header '{raw_origin}'")

    # 3. Optional constant-time Bearer token check (CWE-306)
    if config.bearer_token:
        auth = norm.get("authorization", "").strip()
        prefix = "Bearer "
        if not auth.startswith(prefix):
            return (401, "CWE-306 auth guard: missing Bearer token")
        provided = auth[len(prefix):].strip()
        if not hmac.compare_digest(provided.encode("utf-8"), config.bearer_token.encode("utf-8")):
            return (401, "CWE-306 auth guard: invalid Bearer token")

    return None


def _log_http_decision(
    decision: GuardDecision,
    cfg: ProxyConfig,
    session: SessionTaintTracker,
    lock: threading.Lock,
) -> None:
    if decision.action != "allow":
        print(
            f"argv-guard http-proxy [{decision.action.upper()}] {decision.method} "
            f"{decision.tool_name}: {decision.reason}",
            file=sys.stderr,
            flush=True,
        )
    if cfg.audit_log is not None:
        rec = json.dumps(decision.to_audit_record(), ensure_ascii=False)
        with lock:
            cfg.audit_log.parent.mkdir(parents=True, exist_ok=True)
            with cfg.audit_log.open("a", encoding="utf-8") as fh:
                fh.write(rec + "\n")
    if cfg.otel_log is not None:
        span = json.dumps(decision.to_otel_span(session), ensure_ascii=False)
        with lock:
            cfg.otel_log.parent.mkdir(parents=True, exist_ok=True)
            with cfg.otel_log.open("a", encoding="utf-8") as fh:
                fh.write(span + "\n")


def process_rpc_request(
    payload: Any,
    cfg: ProxyConfig,
    kb_index: dict[str, Any],
    session: SessionTaintTracker,
    lock: threading.Lock,
) -> tuple[Optional[dict[str, Any]], bool]:
    """Inspect an incoming JSON-RPC request (`tools/call`).

    Returns `(blocked_error_response, is_tools_list)`.
    """
    if not isinstance(payload, dict):
        return None, False

    method = payload.get("method")
    req_id = payload.get("id")
    if method == "tools/list":
        return None, True

    if method == "tools/call":
        params = payload.get("params") or {}
        tool_name = str(params.get("name") or "<unknown>")
        arguments = params.get("arguments") or {}
        decision = inspect_tool_call(tool_name, arguments, cfg, kb_index, session=session)
        _log_http_decision(decision, cfg, session, lock)
        if decision.action == "block":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": f"argv-guard blocked tool call '{tool_name}': {decision.reason}",
                    },
                },
                False,
            )
    return None, False


def process_rpc_response(
    payload: Any,
    cfg: ProxyConfig,
    session: SessionTaintTracker,
    lock: threading.Lock,
) -> Optional[dict[str, Any]]:
    """Inspect a JSON-RPC `tools/list` response for poisoning or schema lock drift.

    Returns a replacement JSON-RPC error dict if blocked, else `None`.
    """
    if not isinstance(payload, dict) or "result" not in payload:
        return None
    if not (cfg.check_prompts or cfg.schema_lock is not None):
        return None
    result = payload.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        return None

    decision = inspect_tools_list_response(result, cfg)
    _log_http_decision(decision, cfg, session, lock)
    if decision.action == "block":
        return {
            "jsonrpc": "2.0",
            "id": payload.get("id"),
            "error": {
                "code": -32001,
                "message": f"argv-guard blocked tools/list response: {decision.reason}",
            },
        }
    return None


def process_sse_payload(
    raw_sse: bytes,
    cfg: ProxyConfig,
    session: SessionTaintTracker,
    lock: threading.Lock,
) -> bytes:
    """Inspect `data: {...}` JSON-RPC events inside a `text/event-stream` response."""
    if not (cfg.check_prompts or cfg.schema_lock is not None):
        return raw_sse
    try:
        text = raw_sse.decode("utf-8")
    except UnicodeDecodeError:
        return raw_sse

    out_lines: list[str] = []
    for line in text.splitlines(keepends=True):
        if line.startswith("data:"):
            data_str = line[5:].strip()
            if data_str.startswith("{"):
                try:
                    obj = json.loads(data_str)
                    blocked = process_rpc_response(obj, cfg, session, lock)
                    if blocked is not None:
                        nl = "\r\n" if line.endswith("\r\n") else "\n"
                        out_lines.append("data: " + json.dumps(blocked, separators=(",", ":")) + nl)
                        continue
                except json.JSONDecodeError:
                    pass
        out_lines.append(line)
    return "".join(out_lines).encode("utf-8")


def create_http_proxy_server(config: HttpProxyConfig) -> ThreadingHTTPServer:
    """Create a configured Streamable HTTP / SSE MCP reverse proxy server."""
    parsed_up = urlparse(config.upstream_url)
    up_scheme = parsed_up.scheme or "http"
    up_host = parsed_up.hostname or "127.0.0.1"
    up_port = parsed_up.port or (443 if up_scheme == "https" else 80)

    kb_index = kb.load_kb()
    session = SessionTaintTracker()
    lock = threading.Lock()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # silence noisy default stdout logs
            return

        def _send_json(self, status: int, obj: dict[str, Any]) -> None:
            body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _forward(self, method: str) -> None:
            boundary_err = validate_http_boundary(self.headers, config)
            if boundary_err is not None:
                status, reason = boundary_err
                self._send_json(status, {"error": reason})
                return

            content_len = int(self.headers.get("Content-Length") or 0)
            req_body = self.rfile.read(content_len) if content_len > 0 else b""
            expect_tools_list = False

            if method == "POST" and req_body:
                try:
                    parsed_req = json.loads(req_body.decode("utf-8"))
                    blocked_err, expect_tools_list = process_rpc_request(
                        parsed_req, config.proxy_config, kb_index, session, lock,
                    )
                    if blocked_err is not None:
                        self._send_json(200, blocked_err)
                        return
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pass

            fwd_headers = {
                k: v for k, v in self.headers.items()
                if k.lower() not in ("host", "content-length", "connection")
            }
            fwd_headers["Host"] = f"{up_host}:{up_port}"
            if req_body:
                fwd_headers["Content-Length"] = str(len(req_body))

            conn_cls = http.client.HTTPSConnection if up_scheme == "https" else http.client.HTTPConnection
            conn = conn_cls(up_host, up_port, timeout=30)
            try:
                conn.request(method, self.path, body=req_body or None, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                ctype = resp.getheader("Content-Type") or ""

                if expect_tools_list or "text/event-stream" in ctype.lower():
                    if "text/event-stream" in ctype.lower():
                        resp_body = process_sse_payload(resp_body, config.proxy_config, session, lock)
                    elif resp_body:
                        try:
                            parsed_resp = json.loads(resp_body.decode("utf-8"))
                            blocked_resp = process_rpc_response(
                                parsed_resp, config.proxy_config, session, lock,
                            )
                            if blocked_resp is not None:
                                resp_body = json.dumps(blocked_resp, separators=(",", ":")).encode("utf-8")
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            pass

                self.send_response(resp.status)
                for hk, hv in resp.getheaders():
                    if hk.lower() in ("transfer-encoding", "content-length", "connection"):
                        continue
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                self.wfile.write(resp_body)
            except OSError as e:
                self._send_json(502, {"error": f"argv-guard upstream error: {e}"})
            finally:
                conn.close()

        def do_POST(self) -> None:
            self._forward("POST")

        def do_GET(self) -> None:
            self._forward("GET")

        def do_DELETE(self) -> None:
            self._forward("DELETE")

    return ThreadingHTTPServer((config.listen_host, config.listen_port), _Handler)


def run_http_proxy(config: HttpProxyConfig) -> int:
    server = create_http_proxy_server(config)
    print(
        f"argv-guard HTTP/SSE proxy listening on http://{config.listen_host}:{config.listen_port} "
        f"-> {config.upstream_url} (mode={config.proxy_config.mode})",
        file=sys.stderr,
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
