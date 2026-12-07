"""v3.2: One-command MCP client config wrapping (`argv-guard wrap` / `unwrap` / `status`).

Safely wraps stdio MCP server entries in Claude Desktop, Cursor, VS Code, and
Claude Code config files with `argv-guard proxy`, generating starter policies,
wiring `--schema-lock`, and optionally probing live `tools/list` schemas.

Zero external dependencies (stdlib only).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Optional

try:
    import tomllib  # Python 3.11+ stdlib
except ImportError:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore[import-not-found,no-redef]
    except ImportError:
        tomllib = None  # type: ignore[assignment]

from .policy import verify_or_pin_tools_list

SUPPORTED_CLIENTS: tuple[str, ...] = ("claude", "cursor", "vscode", "claude-code", "codex")

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_DB_HINT_RE = re.compile(r"(?:postgres|pg|sqlite|mysql|mariadb|mssql|clickhouse|mongo|sql|db)", re.IGNORECASE)
_FS_HINT_RE = re.compile(r"(?:filesystem|files|^fs$|_fs|-fs|git)", re.IGNORECASE)
_HTTP_HINT_RE = re.compile(r"(?:fetch|http|web|curl|browser|scrape|crawl)", re.IGNORECASE)


@dataclass
class DiscoveredConfig:
    client: str
    path: Path
    scope: str          # "project" | "global" | "explicit"
    root_key: str       # "mcpServers" | "servers"


@dataclass
class ServerStatus:
    client: str
    config_path: str
    name: str
    state: str          # "wrapped" | "unwrapped" | "remote"
    command: str = ""
    args: list[str] = field(default_factory=list)
    mode: str = ""
    policy_path: Optional[str] = None
    policy_exists: bool = False
    schema_lock_path: Optional[str] = None
    schema_lock_pinned: bool = False
    pinned_tools_count: int = 0
    trifecta_guard: bool = False
    check_prompts: bool = False


@dataclass
class WrapAction:
    client: str
    config_path: str
    server: str
    action: str         # "wrapped" | "unwrapped" | "already_wrapped" | "not_wrapped" | "skipped_remote" | "error"
    detail: str = ""
    policy_path: Optional[str] = None
    schema_lock_path: Optional[str] = None
    probed_tools: int = 0


@dataclass
class WrapSummary:
    config_path: str
    client: str
    backup_path: Optional[str] = None
    dry_run: bool = False
    changed: bool = False
    actions: list[WrapAction] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "config_path": self.config_path,
            "client": self.client,
            "backup_path": self.backup_path,
            "dry_run": self.dry_run,
            "changed": self.changed,
            "actions": [asdict(a) for a in self.actions],
            "warnings": list(self.warnings),
        }


# ---------------------------------------------------------------------------
# Client config discovery
# ---------------------------------------------------------------------------
def _claude_desktop_config_path(home: Path, platform: Optional[str] = None) -> Path:
    plat = platform or sys.platform
    if plat == "darwin":
        return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    if plat.startswith("win"):
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else (home / "AppData" / "Roaming")
        return base / "Claude" / "claude_desktop_config.json"
    return home / ".config" / "Claude" / "claude_desktop_config.json"


def _parse_toml_scalar(val: str) -> Any:
    """Parse a minimal TOML value (string, bool, int, flat array, or inline table)."""
    s = val.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        if s.startswith('"'):
            try:
                return json.loads(s)
            except json.JSONDecodeError:
                return s[1:-1]
        return s[1:-1]
    if s == "true":
        return True
    if s == "false":
        return False
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        try:
            parsed = json.loads(s)
            if isinstance(parsed, list):
                return parsed
        except json.JSONDecodeError:
            pass
        return [_parse_toml_scalar(part) for part in inner.split(",") if part.strip()]
    if s.startswith("{") and s.endswith("}"):
        out: dict[str, Any] = {}
        inner = s[1:-1].strip()
        if inner:
            for item in inner.split(","):
                if "=" in item:
                    k, v = item.split("=", 1)
                    out[k.strip().strip('"').strip("'")] = _parse_toml_scalar(v)
        return out
    return s


def _strip_toml_comment(line: str) -> str:
    """Remove trailing `# ...` comments outside quoted strings."""
    in_quote: Optional[str] = None
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif ch == "#" and in_quote is None:
            return line[:i]
    return line


def _parse_toml_fallback(raw: str) -> dict[str, Any]:
    """Zero-dependency TOML subset parser for Python 3.10 without tomllib/tomli."""
    root: dict[str, Any] = {}
    cur: dict[str, Any] = root
    for raw_line in raw.splitlines():
        line = _strip_toml_comment(raw_line).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]") and not line.startswith("[["):
            header = line[1:-1].strip()
            parts = [p.strip().strip('"').strip("'") for p in re.findall(r'"[^"]*"|\'[^\']*\'|[^.]+', header) if p.strip()]
            node = root
            for part in parts:
                nxt = node.get(part)
                if not isinstance(nxt, dict):
                    nxt = {}
                    node[part] = nxt
                node = nxt
            cur = node
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            key = k.strip().strip('"').strip("'")
            if key:
                cur[key] = _parse_toml_scalar(v)
    return root


def _load_config_doc(path: Path) -> Optional[dict[str, Any]]:
    """Load a JSON or TOML MCP client config file into a dict (or None on error)."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return None
    if path.suffix.lower() == ".toml":
        if tomllib is not None:
            try:
                doc = tomllib.loads(raw)
                return doc if isinstance(doc, dict) else None
            except Exception:
                return None
        try:
            doc = _parse_toml_fallback(raw)
            return doc if isinstance(doc, dict) else None
        except Exception:
            return None
    try:
        doc = json.loads(raw)
        return doc if isinstance(doc, dict) else None
    except json.JSONDecodeError:
        return None


def _detect_root_key(doc: dict[str, Any], client: str) -> str:
    if "mcpServers" in doc and isinstance(doc["mcpServers"], dict):
        return "mcpServers"
    if "mcp_servers" in doc and isinstance(doc["mcp_servers"], dict):
        return "mcp_servers"
    if "servers" in doc and isinstance(doc["servers"], dict):
        return "servers"
    if client == "vscode":
        return "servers"
    if client == "codex":
        return "mcp_servers"
    return "mcpServers"


def discover_client_configs(
    *,
    cwd: Optional[Path] = None,
    home: Optional[Path] = None,
    clients: Optional[list[str]] = None,
    explicit_config: Optional[Path] = None,
    platform: Optional[str] = None,
) -> list[DiscoveredConfig]:
    """Discover existing MCP client config files for supported clients."""
    if explicit_config is not None:
        p = explicit_config.expanduser()
        client_name = clients[0] if clients else _infer_client_from_path(p)
        root_key = "servers" if client_name == "vscode" else ("mcp_servers" if client_name == "codex" else "mcpServers")
        if p.exists():
            doc = _load_config_doc(p)
            if isinstance(doc, dict):
                root_key = _detect_root_key(doc, client_name)
        return [DiscoveredConfig(client=client_name, path=p, scope="explicit", root_key=root_key)]

    base_cwd = (cwd or Path.cwd()).resolve()
    base_home = (home or Path.home()).expanduser()
    wanted = set(clients) if clients else set(SUPPORTED_CLIENTS)

    candidates: list[DiscoveredConfig] = []
    if "claude-code" in wanted:
        candidates.append(DiscoveredConfig("claude-code", base_cwd / ".mcp.json", "project", "mcpServers"))
        candidates.append(DiscoveredConfig("claude-code", base_home / ".claude.json", "global", "mcpServers"))
    if "cursor" in wanted:
        candidates.append(DiscoveredConfig("cursor", base_cwd / ".cursor" / "mcp.json", "project", "mcpServers"))
        candidates.append(DiscoveredConfig("cursor", base_home / ".cursor" / "mcp.json", "global", "mcpServers"))
    if "vscode" in wanted:
        candidates.append(DiscoveredConfig("vscode", base_cwd / ".vscode" / "mcp.json", "project", "servers"))
    if "claude" in wanted:
        candidates.append(DiscoveredConfig("claude", _claude_desktop_config_path(base_home, platform), "global", "mcpServers"))
    if "codex" in wanted:
        candidates.append(DiscoveredConfig("codex", base_home / ".codex" / "config.toml", "global", "mcp_servers"))

    found: list[DiscoveredConfig] = []
    seen: set[Path] = set()
    for cand in candidates:
        try:
            resolved = cand.path.resolve()
        except OSError:
            resolved = cand.path
        if resolved in seen:
            continue
        if cand.path.is_file():
            seen.add(resolved)
            doc = _load_config_doc(cand.path)
            if isinstance(doc, dict):
                cand.root_key = _detect_root_key(doc, cand.client)
            found.append(cand)
    return found


def _infer_client_from_path(path: Path) -> str:
    s = str(path).lower()
    if "claude_desktop_config.json" in s:
        return "claude"
    if ".cursor" in s:
        return "cursor"
    if ".vscode" in s:
        return "vscode"
    if path.name in (".mcp.json", ".claude.json"):
        return "claude-code"
    if ".codex" in s or path.suffix.lower() == ".toml":
        return "codex"
    return "custom"


# ---------------------------------------------------------------------------
# Wrapping / unwrapping helpers
# ---------------------------------------------------------------------------
def _safe_slug(name: str) -> str:
    slug = _SAFE_NAME_RE.sub("-", name.strip()).strip("-")
    return slug or "server"


def _is_argv_guard_bin(command: str) -> bool:
    base = Path(command).name.lower()
    return base in ("argv-guard", "argv-guard.exe", "argv_guard")


def _parse_wrapped_entry(entry: dict[str, Any]) -> Optional[dict[str, Any]]:
    """If `entry` is wrapped with `argv-guard proxy ... -- <cmd> [args...]`, parse it."""
    cmd = entry.get("command")
    args = entry.get("args")
    if not isinstance(cmd, str) or not isinstance(args, list):
        return None
    if not _is_argv_guard_bin(cmd):
        return None
    if not args or args[0] != "proxy":
        return None
    try:
        sep = args.index("--")
    except ValueError:
        return None
    if sep + 1 >= len(args):
        return None

    proxy_flags = [str(a) for a in args[1:sep]]
    orig_cmd = str(args[sep + 1])
    orig_args = [str(a) for a in args[sep + 2:]]

    mode = "block"
    policy_path: Optional[str] = None
    schema_lock_path: Optional[str] = None
    trifecta_guard = False
    check_prompts = False

    i = 0
    while i < len(proxy_flags):
        tok = proxy_flags[i]
        if tok == "--mode" and i + 1 < len(proxy_flags):
            mode = proxy_flags[i + 1]
            i += 2
        elif tok == "--policy" and i + 1 < len(proxy_flags):
            policy_path = proxy_flags[i + 1]
            i += 2
        elif tok == "--schema-lock" and i + 1 < len(proxy_flags):
            schema_lock_path = proxy_flags[i + 1]
            i += 2
        elif tok == "--trifecta-guard":
            trifecta_guard = True
            i += 1
        elif tok == "--check-prompts":
            check_prompts = True
            i += 1
        else:
            i += 1

    return {
        "orig_command": orig_cmd,
        "orig_args": orig_args,
        "mode": mode,
        "policy_path": policy_path,
        "schema_lock_path": schema_lock_path,
        "trifecta_guard": trifecta_guard,
        "check_prompts": check_prompts,
    }


def _default_state_dir(cfg: DiscoveredConfig, home: Optional[Path] = None) -> Path:
    if cfg.scope == "project":
        parent = cfg.path.parent
        if parent.name in (".cursor", ".vscode"):
            return parent.parent / ".argv-guard"
        return parent / ".argv-guard"
    if cfg.scope == "explicit":
        parent = cfg.path.parent
        if parent.name in (".cursor", ".vscode"):
            return parent.parent / ".argv-guard"
        return parent / ".argv-guard"
    base_home = (home or Path.home()).expanduser()
    return base_home / ".argv-guard"


def _starter_policy_yaml(server_name: str, command: str, args: list[str]) -> str:
    hint = " ".join([server_name, command, *args])
    header = (
        f"# Starter runtime guard policy for MCP server '{server_name}'\n"
        f"# Generated by `argv-guard wrap`. Edit freely to tighten or relax controls.\n"
    )
    if _DB_HINT_RE.search(hint):
        return (
            header
            + "read_only: true\n"
            + "block_private_ips: true\n"
            + "trifecta_guard: true\n"
            + "# denied_flags:\n"
            + "#   - --file\n"
            + "#   - --command\n"
        )
    if _FS_HINT_RE.search(hint):
        return (
            header
            + "read_only: false\n"
            + "block_private_ips: true\n"
            + "trifecta_guard: true\n"
            + "# allowed_paths:\n"
            + "#   - ./workspace\n"
        )
    if _HTTP_HINT_RE.search(hint):
        return (
            header
            + "read_only: false\n"
            + "block_private_ips: true\n"
            + "trifecta_guard: true\n"
            + "# allowed_hosts:\n"
            + "#   - api.github.com\n"
        )
    return (
        header
        + "read_only: false\n"
        + "block_private_ips: true\n"
        + "trifecta_guard: true\n"
    )


def _atomic_write_json(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _create_backup(path: Path) -> Path:
    bak = path.with_name(f"{path.name}.argv-guard.bak")
    if bak.exists():
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bak = path.with_name(f"{path.name}.argv-guard.{ts}.bak")
    bak.write_bytes(path.read_bytes())
    return bak


# ---------------------------------------------------------------------------
# Live MCP tools/list probe (for --probe)
# ---------------------------------------------------------------------------
def probe_and_pin_server(
    command: str,
    args: list[str],
    lock_path: Path,
    *,
    env: Optional[dict[str, str]] = None,
    cwd: Optional[str] = None,
    timeout: float = 8.0,
) -> tuple[bool, int, str]:
    """Spawn a stdio MCP server briefly, query `tools/list`, and pin hashes to `lock_path`.

    Returns `(ok, tool_count, error_message)`.
    """
    proc_env = os.environ.copy()
    if env:
        for k, v in env.items():
            proc_env[str(k)] = str(v)

    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "argv-guard-wrap", "version": "3.2"},
        },
    }
    inited_notif = {
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {},
    }
    list_req = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {},
    }
    stdin_payload = (
        json.dumps(init_req) + "\n"
        + json.dumps(inited_notif) + "\n"
        + json.dumps(list_req) + "\n"
    ).encode("utf-8")

    try:
        proc = subprocess.run(
            [command, *args],
            input=stdin_payload,
            capture_output=True,
            timeout=timeout,
            env=proc_env,
            cwd=cwd or None,
        )
    except FileNotFoundError:
        return False, 0, f"command not found: {command}"
    except subprocess.TimeoutExpired as exc:
        raw_out = exc.stdout or b""
    except OSError as exc:
        return False, 0, f"failed to spawn server: {exc}"
    else:
        raw_out = proc.stdout or b""

    tools_result: Any = None
    for line in raw_out.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(msg, dict) and msg.get("id") == 2 and "result" in msg:
            tools_result = msg["result"]
            break

    if not isinstance(tools_result, dict) or not isinstance(tools_result.get("tools"), list):
        return False, 0, "server did not return a valid tools/list response within timeout"

    ok, drifts = verify_or_pin_tools_list(tools_result, lock_path)
    count = len(tools_result.get("tools") or [])
    if not ok:
        return False, count, "; ".join(drifts)
    return True, count, ""


# ---------------------------------------------------------------------------
# Public operations: wrap, unwrap, status
# ---------------------------------------------------------------------------
def wrap_config(
    cfg: DiscoveredConfig,
    *,
    servers: Optional[list[str]] = None,
    mode: str = "block",
    proxy_bin: str = "argv-guard",
    state_dir: Optional[Path] = None,
    trifecta_guard: bool = True,
    check_prompts: bool = True,
    generate_policy: bool = True,
    force_policy: bool = False,
    probe: bool = False,
    probe_timeout: float = 8.0,
    dry_run: bool = False,
    home: Optional[Path] = None,
) -> WrapSummary:
    """Wrap stdio MCP servers in `cfg.path` with `argv-guard proxy`."""
    summary = WrapSummary(config_path=str(cfg.path), client=cfg.client, dry_run=dry_run)

    if not cfg.path.exists():
        summary.warnings.append(f"config file not found: {cfg.path}")
        return summary
    if cfg.path.suffix.lower() == ".toml":
        summary.warnings.append(
            f"skipping TOML config {cfg.path} for in-place wrap (status & audit-workspace are supported; wrap TOML entries manually)"
        )
        return summary

    try:
        doc = json.loads(cfg.path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        summary.warnings.append(f"failed to parse JSON config {cfg.path}: {exc}")
        return summary

    if not isinstance(doc, dict):
        summary.warnings.append(f"invalid JSON config root in {cfg.path}: expected object")
        return summary

    root_key = _detect_root_key(doc, cfg.client)
    server_map = doc.get(root_key)
    if not isinstance(server_map, dict):
        summary.warnings.append(f"no '{root_key}' mapping found in {cfg.path}")
        return summary

    target_names = set(servers) if servers else None
    if target_names:
        missing = sorted(n for n in target_names if n not in server_map)
        for m in missing:
            summary.warnings.append(f"server '{m}' not found in {cfg.path}")

    base_state = (state_dir or _default_state_dir(cfg, home=home)).resolve()
    locks_dir = base_state / "locks"
    policies_dir = base_state / "policies"

    changed = False
    for name, entry in server_map.items():
        if target_names is not None and name not in target_names:
            continue
        if not isinstance(entry, dict):
            summary.actions.append(WrapAction(cfg.client, str(cfg.path), name, "error", "entry is not a JSON object"))
            continue

        if _parse_wrapped_entry(entry) is not None:
            summary.actions.append(WrapAction(cfg.client, str(cfg.path), name, "already_wrapped", "already wrapped with argv-guard proxy"))
            continue

        cmd = entry.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            # Likely HTTP/SSE URL server
            summary.actions.append(WrapAction(
                cfg.client, str(cfg.path), name, "skipped_remote",
                "non-stdio server (no 'command' field); protect HTTP/SSE servers with `argv-guard proxy --http`",
            ))
            continue

        orig_args_raw = entry.get("args") or []
        orig_args = [str(a) for a in orig_args_raw] if isinstance(orig_args_raw, list) else []
        slug = _safe_slug(name)
        lock_path = locks_dir / f"{slug}.lock.json"
        policy_path = policies_dir / f"{slug}.yaml"

        proxy_args: list[str] = ["proxy", "--mode", mode]
        if check_prompts:
            proxy_args.append("--check-prompts")
        if trifecta_guard:
            proxy_args.append("--trifecta-guard")
        if generate_policy:
            proxy_args.extend(["--policy", str(policy_path)])
        proxy_args.extend(["--schema-lock", str(lock_path), "--", cmd, *orig_args])

        probed_tools = 0
        if not dry_run:
            if generate_policy and (force_policy or not policy_path.exists()):
                policy_path.parent.mkdir(parents=True, exist_ok=True)
                policy_path.write_text(_starter_policy_yaml(name, cmd, orig_args), encoding="utf-8")
            locks_dir.mkdir(parents=True, exist_ok=True)
            if probe:
                env_map = entry.get("env") if isinstance(entry.get("env"), dict) else None
                cwd_val = entry.get("cwd") if isinstance(entry.get("cwd"), str) else None
                ok, cnt, err = probe_and_pin_server(
                    cmd, orig_args, lock_path, env=env_map, cwd=cwd_val, timeout=probe_timeout,
                )
                if ok:
                    probed_tools = cnt
                else:
                    summary.warnings.append(
                        f"probe for '{name}' did not complete ({err}); --schema-lock will pin on first run"
                    )

        entry["command"] = proxy_bin
        entry["args"] = proxy_args
        changed = True
        summary.actions.append(WrapAction(
            client=cfg.client,
            config_path=str(cfg.path),
            server=name,
            action="wrapped",
            detail=f"wrapped `{cmd}` with argv-guard proxy (--mode {mode})",
            policy_path=str(policy_path) if generate_policy else None,
            schema_lock_path=str(lock_path),
            probed_tools=probed_tools,
        ))

    summary.changed = changed
    if changed and not dry_run:
        bak = _create_backup(cfg.path)
        summary.backup_path = str(bak)
        _atomic_write_json(cfg.path, doc)

    return summary


def unwrap_config(
    cfg: DiscoveredConfig,
    *,
    servers: Optional[list[str]] = None,
    dry_run: bool = False,
) -> WrapSummary:
    """Restore wrapped MCP server entries in `cfg.path` to their original command/args."""
    summary = WrapSummary(config_path=str(cfg.path), client=cfg.client, dry_run=dry_run)

    if not cfg.path.exists():
        summary.warnings.append(f"config file not found: {cfg.path}")
        return summary
    if cfg.path.suffix.lower() == ".toml":
        summary.warnings.append(
            f"skipping TOML config {cfg.path} for in-place wrap (status & audit-workspace are supported; wrap TOML entries manually)"
        )
        return summary

    try:
        doc = json.loads(cfg.path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        summary.warnings.append(f"failed to parse JSON config {cfg.path}: {exc}")
        return summary

    if not isinstance(doc, dict):
        summary.warnings.append(f"invalid JSON config root in {cfg.path}: expected object")
        return summary

    root_key = _detect_root_key(doc, cfg.client)
    server_map = doc.get(root_key)
    if not isinstance(server_map, dict):
        summary.warnings.append(f"no '{root_key}' mapping found in {cfg.path}")
        return summary

    target_names = set(servers) if servers else None
    if target_names:
        missing = sorted(n for n in target_names if n not in server_map)
        for m in missing:
            summary.warnings.append(f"server '{m}' not found in {cfg.path}")

    changed = False
    for name, entry in server_map.items():
        if target_names is not None and name not in target_names:
            continue
        if not isinstance(entry, dict):
            continue
        parsed = _parse_wrapped_entry(entry)
        if parsed is None:
            summary.actions.append(WrapAction(cfg.client, str(cfg.path), name, "not_wrapped", "not wrapped with argv-guard"))
            continue

        entry["command"] = parsed["orig_command"]
        entry["args"] = parsed["orig_args"]
        changed = True
        summary.actions.append(WrapAction(
            client=cfg.client,
            config_path=str(cfg.path),
            server=name,
            action="unwrapped",
            detail=f"restored `{parsed['orig_command']}`",
        ))

    summary.changed = changed
    if changed and not dry_run:
        bak = _create_backup(cfg.path)
        summary.backup_path = str(bak)
        _atomic_write_json(cfg.path, doc)

    return summary


def inspect_configs(configs: list[DiscoveredConfig]) -> list[ServerStatus]:
    """Inspect discovered MCP client configs and report protection status per server."""
    statuses: list[ServerStatus] = []
    for cfg in configs:
        if not cfg.path.is_file():
            continue
        doc = _load_config_doc(cfg.path)
        if not isinstance(doc, dict):
            continue
        root_key = _detect_root_key(doc, cfg.client)
        server_map = doc.get(root_key)
        if not isinstance(server_map, dict):
            continue

        for name, entry in server_map.items():
            if not isinstance(entry, dict):
                continue
            parsed = _parse_wrapped_entry(entry)
            if parsed is not None:
                pol_p = parsed["policy_path"]
                lock_p = parsed["schema_lock_path"]
                pol_exists = bool(pol_p and Path(pol_p).is_file())
                lock_pinned = False
                pinned_cnt = 0
                if lock_p and Path(lock_p).is_file():
                    try:
                        ldoc = json.loads(Path(lock_p).read_text(encoding="utf-8"))
                        tools = ldoc.get("tools") if isinstance(ldoc, dict) else None
                        if isinstance(tools, dict) and tools:
                            lock_pinned = True
                            pinned_cnt = len(tools)
                    except (OSError, json.JSONDecodeError):
                        pass
                statuses.append(ServerStatus(
                    client=cfg.client,
                    config_path=str(cfg.path),
                    name=name,
                    state="wrapped",
                    command=parsed["orig_command"],
                    args=parsed["orig_args"],
                    mode=parsed["mode"],
                    policy_path=pol_p,
                    policy_exists=pol_exists,
                    schema_lock_path=lock_p,
                    schema_lock_pinned=lock_pinned,
                    pinned_tools_count=pinned_cnt,
                    trifecta_guard=parsed["trifecta_guard"],
                    check_prompts=parsed["check_prompts"],
                ))
            elif isinstance(entry.get("command"), str) and entry["command"].strip():
                raw_args = entry.get("args") or []
                statuses.append(ServerStatus(
                    client=cfg.client,
                    config_path=str(cfg.path),
                    name=name,
                    state="unwrapped",
                    command=entry["command"],
                    args=[str(a) for a in raw_args] if isinstance(raw_args, list) else [],
                ))
            else:
                statuses.append(ServerStatus(
                    client=cfg.client,
                    config_path=str(cfg.path),
                    name=name,
                    state="remote",
                    command=str(entry.get("url") or entry.get("serverUrl") or ""),
                ))
    return statuses
