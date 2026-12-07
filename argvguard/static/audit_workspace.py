"""v3.5: Cross-Server Workspace Lethal Trifecta analyzer (`argv-guard audit-workspace`).

Parses real MCP client configs (`claude_desktop_config.json`, `.cursor/mcp.json`,
`.vscode/mcp.json`, `.mcp.json`) and analyzes the combined graph of all connected
MCP servers together — offline-first (local paths, `--schema-lock`, proxy policies,
and server/package heuristics) with optional live `--probe`.

Detects cross-server Lethal Trifecta chains where individually safe servers
(e.g. local DB/FS + web/GitHub reader + Slack/git/HTTP egress) combine inside
one AI agent into an end-to-end data exfiltration path, and generates a concrete
mitigation plan plus a Mermaid risk map.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Optional

from ..runtime.policy import load_policy
from ..runtime.wrap import (
    DiscoveredConfig,
    _detect_root_key,
    _parse_wrapped_entry,
)
from . import audit_surface
from . import schema_diff

WORKSPACE_SCHEMA_VERSION = 1

_PRIVATE_SERVER_RE = re.compile(
    r"(?:filesystem|files|^fs$|_fs|-fs|postgres|pg|sqlite|mysql|mariadb|mssql|mongo|"
    r"redis|clickhouse|sql|db|database|git\b|memory|obsidian|notion|drive|gmail|email|"
    r"inbox|slack|jira|confluence|vault|secret|aws|gcp|azure|kubectl|k8s|ssh)",
    re.IGNORECASE,
)
_UNTRUSTED_SERVER_RE = re.compile(
    r"(?:fetch|puppeteer|playwright|browser|web|brave|exa|tavily|firecrawl|search|"
    r"github|gitlab|gmail|email|inbox|slack|linear|jira|rss|feed|crawl|scrape|http)",
    re.IGNORECASE,
)
_EGRESS_SERVER_RE = re.compile(
    r"(?:slack|gmail|email|send|github|gitlab|git\b|filesystem|files|^fs$|_fs|-fs|"
    r"shell|bash|terminal|exec|curl|http|fetch|webhook|postgres|sqlite|mysql|"
    r"kubectl|k8s|docker|aws|linear|jira|notion|publish|upload)",
    re.IGNORECASE,
)
_READONLY_HINT_RE = re.compile(r"(?:read[_-]?only|readonly|\bro\b)", re.IGNORECASE)


@dataclass
class WorkspaceServerNode:
    name: str
    client: str
    config_path: str
    command: str
    args: list[str] = field(default_factory=list)
    wrapped: bool = False
    trifecta_guard: bool = False
    policy_read_only: bool = False
    evidence_source: str = "heuristic"  # "local_code" | "live_probe" | "schema_lock" | "heuristic"
    axes: list[str] = field(default_factory=list)
    tool_count: int = 0
    individual_grade: str = "A"
    signals: list[str] = field(default_factory=list)


@dataclass
class CrossServerChain:
    private_server: str
    untrusted_server: str
    egress_server: str
    cross_server: bool
    summary: str


@dataclass
class MitigationRecommendation:
    priority: str       # "high" | "medium" | "low"
    category: str       # "profile_separation" | "read_only_policy" | "wrap_proxy" | "trifecta_guard"
    servers: list[str]
    action: str


@dataclass
class WorkspaceAuditReport:
    configs_analyzed: list[str]
    servers: list[WorkspaceServerNode]
    workspace_axes: list[str]
    cross_server_trifecta: bool
    single_server_trifecta_servers: list[str]
    chains: list[CrossServerChain]
    score: int
    grade: str
    mitigations: list[MitigationRecommendation]
    mermaid: str
    warnings: list[str] = field(default_factory=list)

    def fails_strict(self, max_grade: str = "C") -> bool:
        order = audit_surface.GRADE_ORDER
        return self.cross_server_trifecta or order.index(self.grade) > order.index(max_grade)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": WORKSPACE_SCHEMA_VERSION,
            "configs_analyzed": list(self.configs_analyzed),
            "summary": {
                "server_count": len(self.servers),
                "wrapped_count": sum(1 for s in self.servers if s.wrapped),
                "workspace_axes": list(self.workspace_axes),
                "cross_server_trifecta": self.cross_server_trifecta,
                "single_server_trifecta_count": len(self.single_server_trifecta_servers),
                "chain_count": len(self.chains),
                "score": self.score,
                "grade": self.grade,
            },
            "servers": [asdict(s) for s in self.servers],
            "chains": [asdict(c) for c in self.chains],
            "mitigations": [asdict(m) for m in self.mitigations],
            "mermaid": self.mermaid,
            "warnings": list(self.warnings),
        }


def _find_local_code_path(command: str, args: list[str], base_dir: Path) -> Optional[Path]:
    """Locate a local source file or directory referenced in a server's args."""
    code_exts = {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".go", ".rs", ".cs", ".java", ".kt"}
    for tok in args:
        if not tok or tok.startswith("-"):
            continue
        p = Path(tok)
        if not p.is_absolute():
            p = (base_dir / p)
        try:
            if p.is_file() and p.suffix.lower() in code_exts:
                return p.resolve()
            if p.is_dir() and any(p.iterdir()):
                # Avoid treating generic workspace root args like "." or "/workspace" as server code
                if any((p / marker).exists() for marker in ("pyproject.toml", "package.json", "go.mod", "Cargo.toml")):
                    return p.resolve()
        except OSError:
            continue
    return None


def _probe_live_tools(
    command: str,
    args: list[str],
    *,
    env: Optional[dict[str, str]] = None,
    cwd: Optional[str] = None,
    timeout: float = 6.0,
) -> Optional[list[dict[str, Any]]]:
    proc_env = os.environ.copy()
    if env:
        for k, v in env.items():
            proc_env[str(k)] = str(v)

    payload = (
        json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "argv-guard", "version": "3.5"}},
        }) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n"
    ).encode("utf-8")

    try:
        proc = subprocess.run(
            [command, *args],
            input=payload,
            capture_output=True,
            timeout=timeout,
            env=proc_env,
            cwd=cwd or None,
        )
        raw_out = proc.stdout or b""
    except subprocess.TimeoutExpired as exc:
        raw_out = exc.stdout or b""
    except OSError:
        return None

    for line in raw_out.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(msg, dict) and msg.get("id") == 2 and isinstance(msg.get("result"), dict):
            tools = msg["result"].get("tools")
            if isinstance(tools, list):
                return [t for t in tools if isinstance(t, dict)]
    return None


def _classify_tool_dicts(tools: list[dict[str, Any]]) -> tuple[set[str], list[str]]:
    axes: set[str] = set()
    signals: list[str] = []
    for t in tools:
        name = str(t.get("name") or "")
        desc = str(t.get("description") or "")
        ann = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}
        if audit_surface._NAME_PRIVATE_RE.search(name) or audit_surface._DESC_PRIVATE_RE.search(desc):
            axes.add("private_data")
            signals.append(f"tool '{name}' -> private_data")
        if (
            ann.get("openWorldHint") is True
            or audit_surface._NAME_UNTRUSTED_RE.search(name)
            or audit_surface._DESC_UNTRUSTED_RE.search(desc)
        ):
            axes.add("untrusted_input")
            signals.append(f"tool '{name}' -> untrusted_input")
        if (
            ann.get("destructiveHint") is True
            or (ann.get("readOnlyHint") is not True and (
                audit_surface._NAME_EXFIL_RE.search(name) or audit_surface._DESC_EXFIL_RE.search(desc)
            ))
        ):
            axes.add("exfiltration_mutation")
            signals.append(f"tool '{name}' -> exfiltration_mutation")
    return axes, signals


def _classify_server_heuristic(name: str, command: str, args: list[str]) -> tuple[set[str], list[str]]:
    hint = " ".join([name, command, *args])
    axes: set[str] = set()
    signals: list[str] = []
    if _PRIVATE_SERVER_RE.search(hint):
        axes.add("private_data")
        signals.append(f"server hint '{name}' -> private_data")
    if _UNTRUSTED_SERVER_RE.search(hint):
        axes.add("untrusted_input")
        signals.append(f"server hint '{name}' -> untrusted_input")
    if _EGRESS_SERVER_RE.search(hint) and not _READONLY_HINT_RE.search(name):
        axes.add("exfiltration_mutation")
        signals.append(f"server hint '{name}' -> exfiltration_mutation")
    return axes, signals


def _individual_grade(axes: set[str], wrapped: bool, trifecta_guard: bool) -> str:
    n = len(axes)
    if n == 3:
        return "C" if (wrapped and trifecta_guard) else "F"
    if n == 2:
        return "B" if wrapped else "C"
    if n == 1:
        return "A" if wrapped else "B"
    return "A"


def _build_mermaid(nodes: list[WorkspaceServerNode], chains: list[CrossServerChain]) -> str:
    lines = ["flowchart LR"]
    node_ids: dict[str, str] = {}
    for idx, nd in enumerate(nodes, start=1):
        nid = f"S{idx}"
        node_ids[nd.name] = nid
        ax_label = ", ".join(nd.axes) if nd.axes else "none"
        wrap_tag = " [proxy]" if nd.wrapped else ""
        safe_label = f"{nd.name}{wrap_tag} ({nd.individual_grade}: {ax_label})".replace('"', "'")
        lines.append(f'    {nid}["{safe_label}"]')

    edges_seen: set[tuple[str, str, str]] = set()
    for ch in chains[:12]:
        u_id = node_ids.get(ch.untrusted_server)
        p_id = node_ids.get(ch.private_server)
        e_id = node_ids.get(ch.egress_server)
        if u_id and p_id and u_id != p_id:
            edge = (u_id, p_id, "prompt injection")
            if edge not in edges_seen:
                edges_seen.add(edge)
                lines.append(f'    {u_id} -->|"untrusted input"| {p_id}')
        if p_id and e_id and p_id != e_id:
            edge = (p_id, e_id, "exfiltrate")
            if edge not in edges_seen:
                edges_seen.add(edge)
                lines.append(f'    {p_id} -->|"private data egress"| {e_id}')
        elif u_id and e_id and u_id != e_id and p_id == u_id:
            edge = (u_id, e_id, "exfiltrate")
            if edge not in edges_seen:
                edges_seen.add(edge)
                lines.append(f'    {u_id} -->|"trifecta egress"| {e_id}')
    return "\n".join(lines)


def analyze_workspace(
    configs: list[DiscoveredConfig],
    *,
    probe: bool = False,
    probe_timeout: float = 6.0,
) -> WorkspaceAuditReport:
    """Analyze all MCP servers across `configs` for cross-server Lethal Trifecta risks."""
    nodes: list[WorkspaceServerNode] = []
    analyzed_paths: list[str] = []
    warnings: list[str] = []

    for cfg in configs:
        if not cfg.path.is_file():
            warnings.append(f"config file not found: {cfg.path}")
            continue
        try:
            doc = json.loads(cfg.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            warnings.append(f"failed to parse {cfg.path}: {exc}")
            continue
        if not isinstance(doc, dict):
            continue
        root_key = _detect_root_key(doc, cfg.client)
        server_map = doc.get(root_key)
        if not isinstance(server_map, dict):
            continue
        analyzed_paths.append(str(cfg.path))

        for name, entry in server_map.items():
            if not isinstance(entry, dict):
                continue

            parsed = _parse_wrapped_entry(entry)
            wrapped = parsed is not None
            if parsed is not None:
                orig_cmd = parsed["orig_command"]
                orig_args = parsed["orig_args"]
                pol_path = parsed["policy_path"]
                lock_path = parsed["schema_lock_path"]
                trifecta_guard = bool(parsed["trifecta_guard"])
            else:
                orig_cmd = str(entry.get("command") or entry.get("url") or entry.get("serverUrl") or "")
                raw_args = entry.get("args") or []
                orig_args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
                pol_path = None
                lock_path = None
                trifecta_guard = False

            policy_read_only = False
            if pol_path and Path(pol_path).is_file():
                try:
                    pol = load_policy(Path(pol_path))
                    policy_read_only = bool(pol.read_only)
                    trifecta_guard = trifecta_guard or bool(pol.trifecta_guard)
                except Exception as exc:
                    warnings.append(f"failed to load policy for '{name}': {exc}")

            axes: set[str] = set()
            signals: list[str] = []
            evidence_source = "heuristic"
            tool_count = 0

            # Source 1: local source code referenced in args
            local_path = _find_local_code_path(orig_cmd, orig_args, cfg.path.parent)
            if local_path is not None:
                try:
                    schemas = schema_diff.load_schemas(local_path)
                    if schemas:
                        surf = audit_surface.analyze_surface(local_path, schemas=schemas)
                        for t in surf.tools:
                            axes.update(t.axes)
                        tool_count = len(surf.tools)
                        signals.append(f"local code scan ({local_path.name}, {tool_count} tools)")
                        evidence_source = "local_code"
                except Exception:
                    pass

            # Source 2: optional live tools/list probe
            if evidence_source == "heuristic" and probe and entry.get("command"):
                env_map = entry.get("env") if isinstance(entry.get("env"), dict) else None
                cwd_val = entry.get("cwd") if isinstance(entry.get("cwd"), str) else None
                probed = _probe_live_tools(orig_cmd, orig_args, env=env_map, cwd=cwd_val, timeout=probe_timeout)
                if probed is not None:
                    p_axes, p_sigs = _classify_tool_dicts(probed)
                    axes.update(p_axes)
                    signals.extend(p_sigs[:6])
                    tool_count = len(probed)
                    evidence_source = "live_probe"

            # Source 3: cached --schema-lock tool names
            if evidence_source == "heuristic" and lock_path and Path(lock_path).is_file():
                try:
                    ldoc = json.loads(Path(lock_path).read_text(encoding="utf-8"))
                    locked_tools = ldoc.get("tools") if isinstance(ldoc, dict) else None
                    if isinstance(locked_tools, dict) and locked_tools:
                        fake_dicts = [{"name": tname} for tname in locked_tools.keys()]
                        l_axes, l_sigs = _classify_tool_dicts(fake_dicts)
                        axes.update(l_axes)
                        signals.extend(l_sigs[:6])
                        tool_count = len(locked_tools)
                        evidence_source = "schema_lock"
                except (OSError, json.JSONDecodeError):
                    pass

            # Source 4: server name / command / package heuristics
            if evidence_source == "heuristic":
                h_axes, h_sigs = _classify_server_heuristic(name, orig_cmd, orig_args)
                axes.update(h_axes)
                signals.extend(h_sigs)

            # Policy mitigation: read_only policy neutralizes mutation/egress on DB/FS servers
            if policy_read_only and "exfiltration_mutation" in axes:
                axes.discard("exfiltration_mutation")
                signals.append("mitigated: proxy policy enforces read_only=true")

            ind_grade = _individual_grade(axes, wrapped, trifecta_guard)
            nodes.append(WorkspaceServerNode(
                name=name,
                client=cfg.client,
                config_path=str(cfg.path),
                command=orig_cmd,
                args=orig_args,
                wrapped=wrapped,
                trifecta_guard=trifecta_guard,
                policy_read_only=policy_read_only,
                evidence_source=evidence_source,
                axes=sorted(axes),
                tool_count=tool_count,
                individual_grade=ind_grade,
                signals=signals,
            ))

    # Build workspace-level axes and cross-server Lethal Trifecta chains
    ws_axes = sorted({ax for nd in nodes for ax in nd.axes})
    priv_nodes = [nd for nd in nodes if "private_data" in nd.axes]
    untr_nodes = [nd for nd in nodes if "untrusted_input" in nd.axes]
    egress_nodes = [nd for nd in nodes if "exfiltration_mutation" in nd.axes]
    single_trifecta = [nd.name for nd in nodes if len(nd.axes) == 3]

    chains: list[CrossServerChain] = []
    seen_chains: set[tuple[str, str, str]] = set()
    for p in priv_nodes:
        for u in untr_nodes:
            for e in egress_nodes:
                distinct = {p.name, u.name, e.name}
                if len(distinct) < 2:
                    continue
                key = (p.name, u.name, e.name)
                if key in seen_chains:
                    continue
                seen_chains.add(key)
                chains.append(CrossServerChain(
                    private_server=p.name,
                    untrusted_server=u.name,
                    egress_server=e.name,
                    cross_server=True,
                    summary=(
                        f"Untrusted content from '{u.name}' can hijack the agent to read "
                        f"private data via '{p.name}' and exfiltrate/mutate via '{e.name}'"
                    ),
                ))

    cross_trifecta = len(chains) > 0

    # Score & Grade
    score = 0
    if "private_data" in ws_axes:
        score += 15
    if "untrusted_input" in ws_axes:
        score += 15
    if "exfiltration_mutation" in ws_axes:
        score += 20
    if cross_trifecta:
        score += 35
    elif single_trifecta:
        score += 25
    unwrapped_risky = [nd for nd in nodes if not nd.wrapped and len(nd.axes) >= 1]
    score += min(15, len(unwrapped_risky) * 5)
    # Credit if all egress servers have proxy + trifecta_guard
    if egress_nodes and all(nd.wrapped and nd.trifecta_guard for nd in egress_nodes):
        score = max(0, score - 25)
    score = min(100, score)

    if score >= 75:
        grade = "F"
    elif score >= 55:
        grade = "D"
    elif score >= 35:
        grade = "C"
    elif score >= 15:
        grade = "B"
    else:
        grade = "A"

    # Actionable mitigation plan
    mitigations: list[MitigationRecommendation] = []
    if cross_trifecta:
        untr_only = [nd.name for nd in untr_nodes if "private_data" not in nd.axes] or [u.name for u in untr_nodes[:2]]
        priv_names = [p.name for p in priv_nodes[:3]]
        mitigations.append(MitigationRecommendation(
            priority="high",
            category="profile_separation",
            servers=sorted(set(untr_only + priv_names)),
            action=(
                f"Separate untrusted-input server(s) ({', '.join(untr_only)}) from private-data "
                f"server(s) ({', '.join(priv_names)}) into distinct client/project profiles so they "
                f"cannot run in the same agent session."
            ),
        ))

    unwrapped_egress = [nd.name for nd in egress_nodes if not nd.wrapped]
    if unwrapped_egress:
        mitigations.append(MitigationRecommendation(
            priority="high",
            category="wrap_proxy",
            servers=unwrapped_egress,
            action=(
                f"Wrap egress/mutation server(s) ({', '.join(unwrapped_egress)}) with "
                f"`argv-guard wrap` to enforce `--trifecta-guard`, `--schema-lock`, and Policy-as-Code."
            ),
        ))

    writable_priv = [
        nd.name for nd in priv_nodes
        if "exfiltration_mutation" in nd.axes and not nd.policy_read_only
    ]
    if writable_priv:
        mitigations.append(MitigationRecommendation(
            priority="medium",
            category="read_only_policy",
            servers=writable_priv,
            action=(
                f"Set `read_only: true` in the proxy policy for {', '.join(writable_priv)} "
                f"to remove the mutation/exfiltration axis where write access is not needed."
            ),
        ))

    no_trifecta_wrapped = [nd.name for nd in egress_nodes if nd.wrapped and not nd.trifecta_guard]
    if no_trifecta_wrapped:
        mitigations.append(MitigationRecommendation(
            priority="medium",
            category="trifecta_guard",
            servers=no_trifecta_wrapped,
            action=(
                f"Enable `--trifecta-guard` on wrapped egress server(s): {', '.join(no_trifecta_wrapped)}."
            ),
        ))

    mermaid = _build_mermaid(nodes, chains)
    return WorkspaceAuditReport(
        configs_analyzed=analyzed_paths,
        servers=nodes,
        workspace_axes=ws_axes,
        cross_server_trifecta=cross_trifecta,
        single_server_trifecta_servers=single_trifecta,
        chains=chains,
        score=score,
        grade=grade,
        mitigations=mitigations,
        mermaid=mermaid,
        warnings=warnings,
    )


def render_json(report: WorkspaceAuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_text(report: WorkspaceAuditReport) -> str:
    lines = [
        f"argv-guard audit-workspace  |  Grade: {report.grade} (Score: {report.score}/100)",
        f"  Configs : {', '.join(report.configs_analyzed) or 'none'}",
        f"  Servers : {len(report.servers)} ({sum(1 for s in report.servers if s.wrapped)} wrapped)",
        f"  Axes    : {', '.join(report.workspace_axes) or 'none'}",
        f"  Cross-Server Lethal Trifecta: {'YES (' + str(len(report.chains)) + ' chain(s))' if report.cross_server_trifecta else 'NO'}",
        "",
        "Servers:",
    ]
    for s in report.servers:
        wrap_lbl = "wrapped" if s.wrapped else "unwrapped"
        ax_lbl = ", ".join(s.axes) if s.axes else "none"
        lines.append(f"  - {s.name:<22} [{s.client:<11} | {wrap_lbl:<9} | Grade {s.individual_grade}] axes={ax_lbl} ({s.evidence_source})")
    if report.chains:
        lines.append("\nCross-Server Lethal Trifecta Chains:")
        for ch in report.chains[:10]:
            lines.append(f"  ! {ch.untrusted_server} -> {ch.private_server} -> {ch.egress_server}")
            lines.append(f"      {ch.summary}")
    if report.mitigations:
        lines.append("\nMitigation Plan:")
        for m in report.mitigations:
            lines.append(f"  [{m.priority.upper()}] ({m.category}) {m.action}")
    return "\n".join(lines) + "\n"


def render_markdown(report: WorkspaceAuditReport) -> str:
    lines = [
        f"# MCP Workspace Security Audit — Grade `{report.grade}` (`{report.score}/100`)",
        "",
        f"- **Configs analyzed:** `{len(report.configs_analyzed)}`",
        f"- **Connected servers:** `{len(report.servers)}` (`{sum(1 for s in report.servers if s.wrapped)}` wrapped with `argv-guard proxy`)",
        f"- **Workspace capability axes:** {', '.join(f'`{a}`' for a in report.workspace_axes) or 'none'}",
        f"- **Cross-Server Lethal Trifecta:** **{'DETECTED' if report.cross_server_trifecta else 'Not detected'}** (`{len(report.chains)}` chain(s))",
        "",
        "## Connected MCP Servers",
        "",
        "| Server | Client | Proxy | Individual Grade | Capability Axes | Source |",
        "| --- | --- | --- | :---: | --- | --- |",
    ]
    for s in report.servers:
        ax = ", ".join(f"`{a}`" for a in s.axes) or "—"
        lines.append(
            f"| `{s.name}` | `{s.client}` | {'yes' if s.wrapped else 'no'} | `{s.individual_grade}` | {ax} | `{s.evidence_source}` |"
        )
    if report.chains:
        lines.extend(["", "## Cross-Server Lethal Trifecta Chains", ""])
        for ch in report.chains[:10]:
            lines.append(f"- **`{ch.untrusted_server}` → `{ch.private_server}` → `{ch.egress_server}`:** {ch.summary}")
    if report.mitigations:
        lines.extend(["", "## Mitigation Plan", ""])
        for m in report.mitigations:
            lines.append(f"- **[{m.priority.upper()}] `{m.category}`:** {m.action}")
    lines.extend(["", "## Workspace Risk Map", "", "```mermaid", report.mermaid, "```", ""])
    return "\n".join(lines)
