"""v1.5: Experimental Runtime Guard / Audit Proxy for MCP servers (`argv-guard proxy`).

Wraps any stdio MCP server transparently, inspecting:
  1. `tools/call` JSON-RPC requests against the Binary Options KB
     (`argvguard/kb/data/*.json`) to detect and block CLI flag injections
     (`--upload-pack`, `--pre`, `--kubeconfig`, `--exec-path`, `-c ...`, etc.)
     before the MCP server ever spawns a subprocess.
  2. Optionally (`--check-prompts`), `tools/list` responses from the server to
     catch live MCP Tool Poisoning (`CWE-74`) before descriptions reach the LLM.

Supports both standard MCP newline-delimited JSON (NDJSON) and LSP-style
`Content-Length: N` framing on stdio.
"""
from __future__ import annotations

import json
import re
import secrets
import shlex
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Optional

from .. import kb
from ..kb import BinarySpec, DangerousOption, _norm_flag
from ..static import prompt_poison
from .policy import (
    RuntimePolicy,
    SessionTaintTracker,
    evaluate_policy,
    verify_or_pin_tools_list,
)


@dataclass
class FlagMatch:
    param_path: str
    token: str
    binary: str
    flag: str
    effect: str
    note: str


@dataclass
class GuardDecision:
    action: str          # "allow" | "block" | "audit"
    method: str          # "tools/call" | "tools/list"
    tool_name: str
    matches: list[FlagMatch] = field(default_factory=list)
    poison_hits: list[dict[str, str]] = field(default_factory=list)
    schema_drifts: list[str] = field(default_factory=list)
    reason: str = ""

    def to_audit_record(self) -> dict[str, Any]:
        rec = {
            "ts": round(time.time(), 3),
            "action": self.action,
            "method": self.method,
            "tool": self.tool_name,
            "reason": self.reason,
            "matches": [asdict(m) for m in self.matches],
            "poison_hits": self.poison_hits,
        }
        if self.schema_drifts:
            rec["schema_drifts"] = list(self.schema_drifts)
        return rec

    def to_otel_span(self, session: Optional[SessionTaintTracker] = None) -> dict[str, Any]:
        """Emit an OpenTelemetry-compatible span dict for SIEM / OTLP collectors."""
        now_ns = time.time_ns()
        attrs: dict[str, Any] = {
            "mcp.method": self.method,
            "mcp.tool": self.tool_name,
            "argv_guard.action": self.action,
            "argv_guard.reason": self.reason,
            "argv_guard.match_count": len(self.matches),
            "argv_guard.poison_count": len(self.poison_hits),
            "argv_guard.schema_drift_count": len(self.schema_drifts),
        }
        if session is not None:
            attrs["argv_guard.session.tainted_secret"] = session.tainted_secret
            attrs["argv_guard.session.tainted_untrusted"] = session.tainted_untrusted
        return {
            "traceId": secrets.token_hex(16),
            "spanId": secrets.token_hex(8),
            "name": f"mcp.proxy.{self.method}",
            "kind": "SPAN_KIND_SERVER",
            "startTimeUnixNano": now_ns,
            "endTimeUnixNano": now_ns,
            "status": {"code": "STATUS_CODE_ERROR" if self.action == "block" else "STATUS_CODE_OK"},
            "attributes": attrs,
        }


@dataclass
class ProxyConfig:
    mode: str = "block"                  # "block" | "audit"
    audit_log: Optional[Path] = None
    otel_log: Optional[Path] = None
    check_prompts: bool = False
    extra_binaries: list[str] = field(default_factory=list)
    policy: Optional[RuntimePolicy] = None
    schema_lock: Optional[Path] = None
    trifecta_guard: bool = False


# ---------------------------------------------------------------------------
# KB Runtime Flag Index
# ---------------------------------------------------------------------------
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def _infer_binaries_from_tool(tool_name: str, kb_index: dict[str, BinarySpec], extra: list[str]) -> list[BinarySpec]:
    """Infer likely KB binaries from an MCP tool name (e.g. 'git_pull' -> git)."""
    specs: dict[str, BinarySpec] = {}
    for b in extra:
        sp = kb.lookup(b)
        if sp:
            specs[sp.binary] = sp

    parts = [p for p in _TOKEN_SPLIT_RE.split(tool_name.lower()) if p]
    # Common MCP tool name aliases
    alias_hints = {
        "ripgrep": "rg",
        "k8s": "kubectl",
        "kubernetes": "kubectl",
        "kube": "kubectl",
        "http": "curl",
    }
    for p in parts:
        cand = alias_hints.get(p, p)
        sp = kb_index.get(cand)
        if sp:
            specs[sp.binary] = sp
    return list(specs.values())


def _build_flag_tables(kb_index: dict[str, BinarySpec]):
    """Build (long_table, short_by_bin) from all KB JSON specs."""
    long_table: dict[str, list[tuple[str, DangerousOption]]] = {}
    short_by_bin: dict[str, dict[str, DangerousOption]] = {}
    seen_bins: set[str] = set()

    for spec in kb_index.values():
        if spec.binary in seen_bins:
            continue
        seen_bins.add(spec.binary)
        all_opts: list[DangerousOption] = list(spec.global_tricks)
        for opts in spec.subcommands.values():
            all_opts.extend(opts)

        s_map: dict[str, DangerousOption] = {}
        for opt in all_opts:
            for spelling in [opt.flag, *opt.forms]:
                nl, ns = _norm_flag(spelling)
                if nl:
                    long_table.setdefault(nl, []).append((spec.binary, opt))
                if ns:
                    s_map.setdefault(ns, opt)
                # Also index single-dash multi-letter flags (e.g. -exec, -execdir, -vf)
                s = spelling.strip()
                if s.startswith("-") and not s.startswith("--") and len(s) > 2:
                    key = s[1:].split("=")[0].lower()
                    long_table.setdefault(f"-{key}", []).append((spec.binary, opt))
        short_by_bin[spec.binary] = s_map

    return long_table, short_by_bin


def _iter_arg_tokens(value: Any, prefix: str = ""):
    """Recursively yield (param_path, candidate_token) from JSON tool arguments."""
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return
        # Yield the raw string first (catches '--upload-pack=id' with spaces in payload)
        yield prefix or "arg", s
        # Also split multi-token strings (e.g. "--upload-pack id" or "foo --pre=sh")
        if " " in s or "\t" in s:
            try:
                toks = shlex.split(s)
            except ValueError:
                toks = s.split()
            if len(toks) > 1:
                for tok in toks:
                    if tok != s:
                        yield prefix or "arg", tok
    elif isinstance(value, list):
        for i, el in enumerate(value):
            yield from _iter_arg_tokens(el, f"{prefix}[{i}]" if prefix else f"[{i}]")
    elif isinstance(value, dict):
        for k, v in value.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            yield from _iter_arg_tokens(v, sub)


def inspect_tool_call(
    tool_name: str,
    arguments: Any,
    config: Optional[ProxyConfig] = None,
    kb_index: Optional[dict[str, BinarySpec]] = None,
    session: Optional[SessionTaintTracker] = None,
) -> GuardDecision:
    """Inspect a `tools/call` payload against Policy-as-Code, Session Trifecta Guard,
    and the Binary Options KB."""
    cfg = config or ProxyConfig()
    action_on_hit = "block" if cfg.mode == "block" else "audit"

    # 1. Policy-as-Code (read_only, allowed_paths, allowed_hosts, denied_flags/tools)
    if cfg.policy is not None:
        pol_violation = evaluate_policy(tool_name, arguments, cfg.policy)
        if pol_violation:
            return GuardDecision(
                action=action_on_hit,
                method="tools/call",
                tool_name=tool_name,
                reason=pol_violation,
            )

    # 2. Session-Level Lethal Trifecta Guard
    trifecta_enabled = bool(cfg.trifecta_guard or (cfg.policy and cfg.policy.trifecta_guard))
    if session is not None:
        trifecta_violation = session.check_and_update(
            tool_name,
            arguments,
            enabled=trifecta_enabled,
            policy=cfg.policy,
        )
        if trifecta_violation:
            return GuardDecision(
                action=action_on_hit,
                method="tools/call",
                tool_name=tool_name,
                reason=trifecta_violation,
            )

    # 3. Binary Options KB flag injection check (CWE-88)
    idx = kb_index if kb_index is not None else kb.load_kb()
    long_table, short_by_bin = _build_flag_tables(idx)
    inferred = _infer_binaries_from_tool(tool_name, idx, cfg.extra_binaries)
    inferred_names = {sp.binary for sp in inferred}

    matches: list[FlagMatch] = []
    seen: set[tuple[str, str, str]] = set()

    for param_path, tok in _iter_arg_tokens(arguments):
        if not tok.startswith("-") or tok in ("-", "--"):
            continue

        # 1. Long flag (`--upload-pack`, `--upload-pack=id`, `--kubeconfig=...`, `--pre`)
        if tok.startswith("--"):
            nl, _ = _norm_flag(tok)
            if nl and nl in long_table:
                candidates = long_table[nl]
                # Prefer inferred binary if present
                picked = next((c for c in candidates if c[0] in inferred_names), candidates[0])
                bname, opt = picked
                key = (param_path, bname, opt.flag)
                if key not in seen:
                    seen.add(key)
                    matches.append(FlagMatch(
                        param_path=param_path,
                        token=tok[:120],
                        binary=bname,
                        flag=opt.flag,
                        effect=opt.effect.value,
                        note=opt.note,
                    ))
                continue

        # 2. Single-dash multi-letter KB flags (`-exec`, `-execdir`, `-ok`, `-okdir`)
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
            single_long_key = f"-{tok[1:].split('=')[0].lower()}"
            if single_long_key in long_table:
                candidates = long_table[single_long_key]
                picked = next((c for c in candidates if c[0] in inferred_names), candidates[0])
                bname, opt = picked
                key = (param_path, bname, opt.flag)
                if key not in seen:
                    seen.add(key)
                    matches.append(FlagMatch(
                        param_path=param_path,
                        token=tok[:120],
                        binary=bname,
                        flag=opt.flag,
                        effect=opt.effect.value,
                        note=opt.note,
                    ))
                continue

        # 3. Short flags (`-c`, `-o`, `-K`, `-S`, ...) — checked for inferred KB binaries
        if inferred_names:
            _, ns = _norm_flag(tok)
            if ns:
                for bname in sorted(inferred_names):
                    opt = short_by_bin.get(bname, {}).get(ns)
                    if opt is not None:
                        key = (param_path, bname, opt.flag)
                        if key not in seen:
                            seen.add(key)
                            matches.append(FlagMatch(
                                param_path=param_path,
                                token=tok[:120],
                                binary=bname,
                                flag=opt.flag,
                                effect=opt.effect.value,
                                note=opt.note,
                            ))
                        break

    if not matches:
        return GuardDecision(action="allow", method="tools/call", tool_name=tool_name)

    action = "block" if cfg.mode == "block" else "audit"
    summary = ", ".join(f"{m.flag} ({m.binary}/{m.effect}) in '{m.param_path}'" for m in matches[:3])
    return GuardDecision(
        action=action,
        method="tools/call",
        tool_name=tool_name,
        matches=matches,
        reason=f"CWE-88 dangerous CLI option(s) detected: {summary}",
    )


def inspect_tools_list_response(
    result: Any,
    config: Optional[ProxyConfig] = None,
) -> GuardDecision:
    """Inspect a `tools/list` JSON-RPC result for MCP Tool Poisoning (CWE-74)."""
    cfg = config or ProxyConfig()
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        return GuardDecision(action="allow", method="tools/list", tool_name="<list>")

    detectors = (
        ("invisible_unicode", prompt_poison._detect_invisible_unicode),
        ("hidden_instruction", prompt_poison._detect_hidden_instruction),
        ("sensitive_file_exfil", prompt_poison._detect_sensitive_file_exfil),
        ("cross_tool_hijack", prompt_poison._detect_cross_tool_hijack),
    )
    hits: list[dict[str, str]] = []
    for entry in tools:
        if not isinstance(entry, dict):
            continue
        tname = str(entry.get("name") or "<tool>")
        texts = [("description", str(entry.get("description") or ""))]
        schema = entry.get("inputSchema")
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            for pname, pspec in schema["properties"].items():
                if isinstance(pspec, dict) and pspec.get("description"):
                    texts.append((f"param:{pname}", str(pspec["description"])))
        for field_name, txt in texts:
            if not txt:
                continue
            for kind, fn in detectors:
                detail = fn(txt)
                if detail:
                    hits.append({
                        "tool": tname,
                        "field": field_name,
                        "kind": kind,
                        "detail": detail,
                    })

    # 2. Runtime Schema Pinning (live rug-pull detection via lockfile)
    drifts: list[str] = []
    if cfg.schema_lock is not None:
        ok, drifts = verify_or_pin_tools_list(result, cfg.schema_lock)
        if ok:
            drifts = []

    if not hits and not drifts:
        return GuardDecision(action="allow", method="tools/list", tool_name="<list>")

    action = "block" if cfg.mode == "block" else "audit"
    reasons: list[str] = []
    if hits:
        summary = ", ".join(f"{h['tool']}.{h['field']} ({h['kind']})" for h in hits[:3])
        reasons.append(f"CWE-74 tool poisoning detected in tools/list: {summary}")
    if drifts:
        reasons.append(f"schema lock drift: {'; '.join(drifts[:3])}")
    return GuardDecision(
        action=action,
        method="tools/list",
        tool_name="<list>",
        poison_hits=hits,
        schema_drifts=drifts,
        reason="; ".join(reasons),
    )


# ---------------------------------------------------------------------------
# Framing helpers (NDJSON + Content-Length LSP framing)
# ---------------------------------------------------------------------------
def read_rpc_message(stream: BinaryIO) -> tuple[Optional[dict], str]:
    """Read one JSON-RPC message from a binary stream.

    Returns (parsed_dict, framing) where framing is 'ndjson' or 'content-length'.
    Returns (None, '') on EOF.
    """
    while True:
        line = stream.readline()
        if not line:
            return None, ""
        stripped = line.strip()
        if not stripped:
            continue
        # LSP-style Content-Length framing
        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                continue
            # Consume remaining headers until blank line
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            if not body:
                return None, ""
            try:
                return json.loads(body.decode("utf-8")), "content-length"
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
        # Standard MCP NDJSON framing
        try:
            return json.loads(stripped.decode("utf-8")), "ndjson"
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue


def write_rpc_message(stream: BinaryIO, payload: dict, framing: str = "ndjson") -> None:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stream.write(header + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


# ---------------------------------------------------------------------------
# Stdio MCP Proxy
# ---------------------------------------------------------------------------
class StdioProxy:
    """Transparent stdio JSON-RPC proxy wrapping a target MCP server command."""

    def __init__(self, command: list[str], config: Optional[ProxyConfig] = None):
        if not command:
            raise ValueError("proxy target command must not be empty")
        self.command = list(command)
        self.config = config or ProxyConfig()
        self._stdout_lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self._pending_tools_list_ids: set[Any] = set()
        self._kb_index = kb.load_kb()
        self._session = SessionTaintTracker()

    def _log_decision(self, decision: GuardDecision) -> None:
        if decision.action != "allow":
            print(
                f"argv-guard proxy [{decision.action.upper()}] {decision.method} "
                f"{decision.tool_name}: {decision.reason}",
                file=sys.stderr,
                flush=True,
            )
        if self.config.audit_log is not None:
            rec = json.dumps(decision.to_audit_record(), ensure_ascii=False)
            with self._audit_lock:
                self.config.audit_log.parent.mkdir(parents=True, exist_ok=True)
                with self.config.audit_log.open("a", encoding="utf-8") as fh:
                    fh.write(rec + "\n")
        if self.config.otel_log is not None:
            span = json.dumps(decision.to_otel_span(self._session), ensure_ascii=False)
            with self._audit_lock:
                self.config.otel_log.parent.mkdir(parents=True, exist_ok=True)
                with self.config.otel_log.open("a", encoding="utf-8") as fh:
                    fh.write(span + "\n")

    def _send_to_client(self, client_out: BinaryIO, msg: dict, framing: str) -> None:
        with self._stdout_lock:
            write_rpc_message(client_out, msg, framing)

    def _handle_client_msg(
        self,
        msg: dict,
        framing: str,
        server_in: BinaryIO,
        client_out: BinaryIO,
    ) -> None:
        method = msg.get("method")
        req_id = msg.get("id")

        inspect_list = bool(self.config.check_prompts or self.config.schema_lock is not None)
        if method == "tools/list" and inspect_list and req_id is not None:
            self._pending_tools_list_ids.add(req_id)

        if method == "tools/call":
            params = msg.get("params") or {}
            tool_name = str(params.get("name") or "<unknown>")
            arguments = params.get("arguments") or {}
            decision = inspect_tool_call(
                tool_name, arguments, self.config, self._kb_index, session=self._session,
            )
            self._log_decision(decision)
            if decision.action == "block":
                if req_id is not None:
                    err_resp = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32602,
                            "message": f"argv-guard blocked tool call '{tool_name}': {decision.reason}",
                            "data": {
                                "cwe": "CWE-88",
                                "tool": tool_name,
                                "matches": [asdict(m) for m in decision.matches],
                            },
                        },
                    }
                    self._send_to_client(client_out, err_resp, framing)
                return

        write_rpc_message(server_in, msg, framing)

    def _handle_server_msg(
        self,
        msg: dict,
        framing: str,
        client_out: BinaryIO,
    ) -> None:
        resp_id = msg.get("id")
        inspect_list = bool(self.config.check_prompts or self.config.schema_lock is not None)
        if inspect_list and resp_id is not None and resp_id in self._pending_tools_list_ids:
            self._pending_tools_list_ids.discard(resp_id)
            if "result" in msg:
                decision = inspect_tools_list_response(msg["result"], self.config)
                self._log_decision(decision)
                if decision.action == "block":
                    err_resp = {
                        "jsonrpc": "2.0",
                        "id": resp_id,
                        "error": {
                            "code": -32001,
                            "message": f"argv-guard blocked poisoned tools/list response: {decision.reason}",
                            "data": {
                                "cwe": "CWE-74",
                                "poison_hits": decision.poison_hits,
                            },
                        },
                    }
                    self._send_to_client(client_out, err_resp, framing)
                    return

        self._send_to_client(client_out, msg, framing)

    def run(
        self,
        client_in: Optional[BinaryIO] = None,
        client_out: Optional[BinaryIO] = None,
    ) -> int:
        c_in = client_in if client_in is not None else sys.stdin.buffer
        c_out = client_out if client_out is not None else sys.stdout.buffer

        proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def pump_server() -> None:
            try:
                while True:
                    msg, framing = read_rpc_message(proc.stdout)
                    if msg is None:
                        break
                    self._handle_server_msg(msg, framing, c_out)
            except (BrokenPipeError, OSError):
                pass

        t_srv = threading.Thread(target=pump_server, daemon=True)
        t_srv.start()

        try:
            while True:
                msg, framing = read_rpc_message(c_in)
                if msg is None:
                    break
                self._handle_client_msg(msg, framing, proc.stdin, c_out)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

        t_srv.join(timeout=5.0)
        try:
            return proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            return proc.wait(timeout=5.0)


def run_stdio_proxy(command: list[str], config: Optional[ProxyConfig] = None) -> int:
    return StdioProxy(command, config=config).run()
