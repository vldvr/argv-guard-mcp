"""v2.5: Policy-as-Code, Runtime Schema Pinning, and Session-Level Lethal Trifecta Guard.

Zero external dependencies (stdlib only). Shared by both `StdioProxy` and
`HttpProxy` in `argv-guard proxy`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import fnmatch
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import socket
from typing import Any, Optional
from urllib.parse import urlparse

from ..config import _parse_scalar, _split_kv, _strip_comment

SCHEMA_LOCK_VERSION = 1


class PolicyError(ValueError):
    """Raised when an `argv-guard-policy.yaml` file is malformed or invalid."""


@dataclass
class ToolPolicy:
    read_only: Optional[bool] = None
    allowed_paths: list[str] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)
    denied_flags: list[str] = field(default_factory=list)


@dataclass
class RuntimePolicy:
    read_only: bool = False
    allowed_paths: list[str] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)
    block_private_ips: bool = True
    denied_flags: list[str] = field(default_factory=list)
    denied_tools: list[str] = field(default_factory=list)
    allowed_tools: list[str] = field(default_factory=list)
    trifecta_guard: bool = False
    private_tools: list[str] = field(default_factory=list)
    untrusted_tools: list[str] = field(default_factory=list)
    egress_tools: list[str] = field(default_factory=list)
    tools: dict[str, ToolPolicy] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Lightweight stdlib YAML parser for nested policy files (up to 3 levels)
# ---------------------------------------------------------------------------
def _parse_policy_yaml(text: str) -> dict[str, Any]:
    cleaned = text.lstrip("\ufeff")
    if not cleaned.strip():
        return {}
    if cleaned.lstrip().startswith("{"):
        try:
            obj = json.loads(cleaned)
        except json.JSONDecodeError as e:
            raise PolicyError(f"invalid JSON policy: {e}") from e
        if not isinstance(obj, dict):
            raise PolicyError("policy root must be a mapping")
        return obj

    lines: list[tuple[int, int, str]] = []
    for lineno, raw in enumerate(cleaned.splitlines(), start=1):
        no_comment = _strip_comment(raw)
        if not no_comment.strip() or no_comment.strip() in ("---", "..."):
            continue
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        lines.append((lineno, indent, no_comment.lstrip(" ")))

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        _, first_ind, first_txt = lines[idx]
        if first_txt == "-" or first_txt.startswith("- "):
            items: list[Any] = []
            while idx < len(lines) and lines[idx][1] == first_ind:
                txt = lines[idx][2]
                if not (txt == "-" or txt.startswith("- ")):
                    break
                items.append(_parse_scalar(txt[1:].strip()))
                idx += 1
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(lines) and lines[idx][1] == first_ind:
            ln, _ind, txt = lines[idx]
            try:
                k, v_str = _split_kv(txt, ln)
            except ValueError as e:
                raise PolicyError(str(e)) from e
            idx += 1
            if v_str:
                mapping[k] = _parse_scalar(v_str)
            elif idx < len(lines) and lines[idx][1] > first_ind:
                child, idx = _parse_block(idx, lines[idx][1])
                mapping[k] = child
            else:
                mapping[k] = None
        return mapping, idx

    res, _ = _parse_block(0, 0)
    if not isinstance(res, dict):
        raise PolicyError("policy root must be a mapping")
    return res


def _as_str_list(val: Any, key: str) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    raise PolicyError(f"'{key}' must be a list of strings")


def load_policy(path: Path) -> RuntimePolicy:
    """Load and validate an `argv-guard-policy.yaml` (or `.json`) file."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise PolicyError(f"cannot read policy {path}: {e}") from e

    raw = _parse_policy_yaml(text)
    pol = RuntimePolicy(
        read_only=bool(raw.get("read_only", False)),
        allowed_paths=_as_str_list(raw.get("allowed_paths"), "allowed_paths"),
        allowed_hosts=_as_str_list(raw.get("allowed_hosts"), "allowed_hosts"),
        block_private_ips=bool(raw.get("block_private_ips", True)),
        denied_flags=_as_str_list(raw.get("denied_flags"), "denied_flags"),
        denied_tools=_as_str_list(raw.get("denied_tools"), "denied_tools"),
        allowed_tools=_as_str_list(raw.get("allowed_tools"), "allowed_tools"),
        trifecta_guard=bool(raw.get("trifecta_guard", False)),
        private_tools=_as_str_list(raw.get("private_tools"), "private_tools"),
        untrusted_tools=_as_str_list(raw.get("untrusted_tools"), "untrusted_tools"),
        egress_tools=_as_str_list(raw.get("egress_tools"), "egress_tools"),
    )

    raw_tools = raw.get("tools")
    if isinstance(raw_tools, dict):
        for tname, tcfg in raw_tools.items():
            if not isinstance(tcfg, dict):
                raise PolicyError(f"tools.{tname} must be a mapping")
            pol.tools[str(tname)] = ToolPolicy(
                read_only=bool(tcfg["read_only"]) if "read_only" in tcfg and tcfg["read_only"] is not None else None,
                allowed_paths=_as_str_list(tcfg.get("allowed_paths"), f"tools.{tname}.allowed_paths"),
                allowed_hosts=_as_str_list(tcfg.get("allowed_hosts"), f"tools.{tname}.allowed_hosts"),
                denied_flags=_as_str_list(tcfg.get("denied_flags"), f"tools.{tname}.denied_flags"),
            )
    return pol


# ---------------------------------------------------------------------------
# Policy evaluation on runtime `tools/call`
# ---------------------------------------------------------------------------
_WRITE_TOOL_RE = re.compile(
    r"(?:^|_|-)(?:write|create|update|delete|remove|rm|drop|insert|alter|edit|patch|"
    r"modify|save|append|mkdir|chmod|exec|execute|run|shell|bash|cmd|terminal|deploy|"
    r"push|commit|merge|send|post|publish|upload|notify|webhook)(?:$|_|-)",
    re.IGNORECASE,
)
_PATH_PARAM_RE = re.compile(
    r"(?:^|\.|_)(?:path|file|filepath|file_path|dir|directory|folder|target_path|dest|dst|src|filename)(?:$|\[)",
    re.IGNORECASE,
)
_URL_PARAM_RE = re.compile(
    r"(?:^|\.|_)(?:url|uri|endpoint|webhook|href|host|target_url|callback)(?:$|\[)",
    re.IGNORECASE,
)
_URL_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)


def _iter_kv_strings(value: Any, prefix: str = ""):
    if isinstance(value, str):
        yield prefix or "arg", value
    elif isinstance(value, list):
        for i, el in enumerate(value):
            yield from _iter_kv_strings(el, f"{prefix}[{i}]" if prefix else f"[{i}]")
    elif isinstance(value, dict):
        for k, v in value.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            yield from _iter_kv_strings(v, sub)


def _host_matches(host: str, patterns: list[str]) -> bool:
    h = host.lower().strip(".")
    for pat in patterns:
        p = pat.lower().strip(".")
        if h == p or fnmatch.fnmatchcase(h, p):
            return True
    return False


def _is_private_or_metadata_host(host: str) -> bool:
    h = host.lower().strip("[]")
    if h in ("localhost", "localhost.localdomain", "metadata.google.internal", "metadata"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return bool(
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _path_within_allowed(raw_path: str, allowed_roots: list[str]) -> bool:
    try:
        candidate = Path(raw_path).expanduser().resolve()
    except OSError:
        return False
    for root_str in allowed_roots:
        try:
            root = Path(root_str).expanduser().resolve()
            if candidate == root or candidate.is_relative_to(root):
                return True
        except OSError:
            continue
    return False


def evaluate_policy(
    tool_name: str,
    arguments: Any,
    policy: Optional[RuntimePolicy],
) -> Optional[str]:
    """Return a violation reason string if `tools/call` violates `policy`, else None."""
    if policy is None:
        return None

    # 1. Explicit tool allowlist / denylist
    if policy.allowed_tools and not any(fnmatch.fnmatchcase(tool_name, p) for p in policy.allowed_tools):
        return f"policy violation: tool '{tool_name}' is not in allowed_tools"
    if any(fnmatch.fnmatchcase(tool_name, p) for p in policy.denied_tools):
        return f"policy violation: tool '{tool_name}' is blocked by denied_tools"

    tpol = policy.tools.get(tool_name)

    # 2. Read-only mode
    eff_read_only = tpol.read_only if (tpol is not None and tpol.read_only is not None) else policy.read_only
    if eff_read_only and _WRITE_TOOL_RE.search(tool_name):
        return f"policy violation: tool '{tool_name}' blocked in read_only mode"

    # Effective per-tool + global rules
    allowed_paths = (tpol.allowed_paths if (tpol and tpol.allowed_paths) else policy.allowed_paths)
    allowed_hosts = (tpol.allowed_hosts if (tpol and tpol.allowed_hosts) else policy.allowed_hosts)
    denied_flags = list(policy.denied_flags) + (list(tpol.denied_flags) if tpol else [])

    for param_path, raw_val in _iter_kv_strings(arguments):
        val = raw_val.strip()
        if not val:
            continue

        # 3. Denied CLI flags
        if denied_flags:
            for tok in val.split():
                t_norm = tok.split("=")[0].lower()
                for df in denied_flags:
                    if t_norm == df.lower():
                        return f"policy violation: denied flag '{df}' in '{param_path}' for tool '{tool_name}'"

        # 4. Path confinement
        if allowed_paths and (_PATH_PARAM_RE.search(param_path) or val.startswith(("/", "~/", "../")) or "/../" in val):
            if not _URL_SCHEME_RE.match(val):
                if not _path_within_allowed(val, allowed_paths):
                    return (
                        f"policy violation (CWE-22): path '{val[:80]}' in '{param_path}' "
                        f"escapes allowed_paths {allowed_paths}"
                    )

        # 5. Anti-SSRF URL host allowlist & private IP block
        is_url_val = bool(_URL_SCHEME_RE.match(val))
        if is_url_val or (allowed_hosts and _URL_PARAM_RE.search(param_path)):
            parsed = urlparse(val if is_url_val else f"https://{val}")
            host = parsed.hostname or ""
            if host:
                if policy.block_private_ips and _is_private_or_metadata_host(host):
                    if not (allowed_hosts and _host_matches(host, allowed_hosts)):
                        return (
                            f"policy violation (CWE-918): private/metadata host '{host}' "
                            f"in '{param_path}' is blocked"
                        )
                if allowed_hosts and not _host_matches(host, allowed_hosts):
                    return (
                        f"policy violation (CWE-918): host '{host}' in '{param_path}' "
                        f"is not in allowed_hosts {allowed_hosts}"
                    )

    return None


# ---------------------------------------------------------------------------
# 3.3 Runtime Schema Pinning (`mcp-schemas.lock.json`)
# ---------------------------------------------------------------------------
def _canonical_tool_hash(entry: dict[str, Any]) -> str:
    payload = {
        "name": str(entry.get("name") or ""),
        "description": str(entry.get("description") or ""),
        "inputSchema": entry.get("inputSchema") or {},
        "annotations": entry.get("annotations") or {},
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_tools_list_hashes(result: Any) -> dict[str, str]:
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        return {}
    out: dict[str, str] = {}
    for entry in tools:
        if isinstance(entry, dict) and entry.get("name"):
            out[str(entry["name"])] = _canonical_tool_hash(entry)
    return dict(sorted(out.items()))


def verify_or_pin_tools_list(
    result: Any,
    lock_path: Path,
) -> tuple[bool, list[str]]:
    """Pin `tools/list` hashes on first run, or verify against existing lockfile.

    Returns `(ok, drift_messages)`:
      - First run (lockfile does not exist): writes lockfile and returns `(True, [])`.
      - Subsequent runs: returns `(True, [])` if all hashes match, or `(False, drifts)`
        when any tool was modified (rug-pull), added, or removed.
    """
    live = compute_tools_list_hashes(result)
    if not live:
        return True, []

    agg = hashlib.sha256(
        json.dumps(live, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    if not lock_path.exists():
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_doc = {
            "schema_version": SCHEMA_LOCK_VERSION,
            "pinned_at": datetime.now(timezone.utc).isoformat(),
            "tools_sha256": agg,
            "tools": live,
        }
        lock_path.write_text(json.dumps(lock_doc, indent=2) + "\n", encoding="utf-8")
        return True, []

    try:
        pinned_doc = json.loads(lock_path.read_text(encoding="utf-8"))
        pinned_tools = pinned_doc.get("tools") or {}
    except (OSError, json.JSONDecodeError, AttributeError) as e:
        return False, [f"failed to read schema lockfile {lock_path}: {e}"]

    drifts: list[str] = []
    for name, h in live.items():
        if name not in pinned_tools:
            drifts.append(f"unpinned tool added: '{name}'")
        elif pinned_tools[name] != h:
            drifts.append(
                f"schema rug-pull detected for tool '{name}' "
                f"(pinned {str(pinned_tools[name])[:12]} != live {h[:12]})"
            )
    for name in sorted(pinned_tools):
        if name not in live:
            drifts.append(f"pinned tool removed: '{name}'")

    return (len(drifts) == 0), drifts


# ---------------------------------------------------------------------------
# 3.4 Session-Level Lethal Trifecta Guard
# ---------------------------------------------------------------------------
_SECRET_ARG_RE = re.compile(
    r"(?:\.env\b|id_rsa|id_ed25519|/\.ssh/|/\.aws/credentials|/etc/passwd|"
    r"claude_desktop_config\.json|mcp\.json|secret|credential|api[_-]?key|token)",
    re.IGNORECASE,
)
_PRIVATE_TOOL_RE = re.compile(
    r"(?:^|_|-)(?:read|get|list|cat|dump|env|secret|secrets|cred|vault|db|sql|query|"
    r"inbox|email|gmail|slack|private|keychain|ssh|config)(?:$|_|-)",
    re.IGNORECASE,
)
_UNTRUSTED_TOOL_RE = re.compile(
    r"(?:^|_|-)(?:fetch|scrape|crawl|browse|browser|web|http_get|download|issue|pr|comment|webhook|rss|feed)(?:$|_|-)",
    re.IGNORECASE,
)
_EGRESS_TOOL_RE = re.compile(
    r"(?:^|_|-)(?:send|post|publish|upload|webhook|notify|curl|http_post|http_request|"
    r"email_send|send_email|slack_post|exec|shell|bash|run_command|push)(?:$|_|-)",
    re.IGNORECASE,
)


@dataclass
class SessionTaintTracker:
    """Tracks session-level Lethal Trifecta taint across sequential MCP tool calls."""
    tainted_secret: bool = False
    tainted_untrusted: bool = False
    secret_sources: list[str] = field(default_factory=list)
    untrusted_sources: list[str] = field(default_factory=list)

    def check_and_update(
        self,
        tool_name: str,
        arguments: Any,
        *,
        enabled: bool = False,
        policy: Optional[RuntimePolicy] = None,
    ) -> Optional[str]:
        """Evaluate whether this tool call completes a session Lethal Trifecta,
        then update session taint state. Returns a violation message or None."""
        pol = policy or RuntimePolicy()
        arg_strings = [v for _, v in _iter_kv_strings(arguments)]

        reads_secret = (
            tool_name in pol.private_tools
            or bool(_PRIVATE_TOOL_RE.search(tool_name))
            or any(_SECRET_ARG_RE.search(s) for s in arg_strings)
        )
        reads_untrusted = (
            tool_name in pol.untrusted_tools
            or bool(_UNTRUSTED_TOOL_RE.search(tool_name))
            or any(_URL_SCHEME_RE.match(s.strip()) for s in arg_strings)
        )
        is_egress = (
            tool_name in pol.egress_tools
            or bool(_EGRESS_TOOL_RE.search(tool_name))
        )

        violation: Optional[str] = None
        if enabled and is_egress and self.tainted_secret:
            # Allow if an explicit allowed_hosts policy covers every URL in this egress call
            urls = [s.strip() for s in arg_strings if _URL_SCHEME_RE.match(s.strip())]
            all_urls_allowlisted = bool(
                urls
                and pol.allowed_hosts
                and all(_host_matches(urlparse(u).hostname or "", pol.allowed_hosts) for u in urls)
            )
            if not all_urls_allowlisted:
                if self.tainted_untrusted:
                    violation = (
                        f"session_trifecta_guard: blocked egress/mutation tool '{tool_name}' "
                        f"after session accessed untrusted input ({', '.join(self.untrusted_sources[:2])}) "
                        f"and private/secret data ({', '.join(self.secret_sources[:2])})"
                    )
                else:
                    violation = (
                        f"session_trifecta_guard: blocked unallowlisted egress tool '{tool_name}' "
                        f"while session is tainted_secret ({', '.join(self.secret_sources[:2])})"
                    )

        # Update taint state for subsequent calls
        if reads_secret:
            self.tainted_secret = True
            if tool_name not in self.secret_sources:
                self.secret_sources.append(tool_name)
        if reads_untrusted:
            self.tainted_untrusted = True
            if tool_name not in self.untrusted_sources:
                self.untrusted_sources.append(tool_name)

        return violation
