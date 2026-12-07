"""v2.2: Lethal Trifecta & Server Blast Radius analyzer (`argv-guard audit-surface`).

Classifies every MCP tool in a server (Python, TypeScript/JavaScript, Go, Rust,
or exported `tools/list` JSON snapshot) along the three Lethal Trifecta axes:

  1. Private Data Access (`private_data`)
     Reading local files, databases, env/secrets, or private APIs/repos/inboxes.
  2. Untrusted Input Exposure (`untrusted_input`)
     Web fetching/scraping, external issues/PRs/emails/logs/webhooks, or
     `openWorldHint=true`.
  3. Exfiltration / State Mutation (`exfiltration_mutation`)
     Outbound HTTP/webhooks/messages, file writes/deletes, shell/CLI execution,
     database writes, or `destructiveHint=true`.

Combines static code-sink evidence (Candidates & Findings from `scan_tree`) with
MCP tool schemas/annotations (`schema_diff.load_schemas`) to compute:
  - Per-tool capability classification + concrete evidence signals
  - Annotation mismatches (e.g. `readOnlyHint=true` on a tool with a write/exec sink)
  - Server-level & single-tool Lethal Trifecta detection + attack chain graph
  - Server Blast Radius Score (0-100) and Grade (`A` through `F`)
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
from typing import Any, Optional

from ..model import Effect, Finding
from .base import Candidate
from . import schema_diff

SURFACE_SCHEMA_VERSION = 1

GRADE_ORDER: tuple[str, ...] = ("A", "B", "C", "D", "F")

# ---------------------------------------------------------------------------
# Sink classification helpers (strong code evidence)
# ---------------------------------------------------------------------------
_FS_WRITE_SINK_RE = re.compile(
    r"(write|append|unlink|remove|delete|rmdir|rmtree|mkdir|makedirs|rename|replace|"
    r"chmod|chown|truncate|create|copy|move|put|save)",
    re.IGNORECASE,
)
_FS_READ_SINK_RE = re.compile(
    r"(read|open|list|walk|glob|stat|load|cat|get|scan|exists|readdir)",
    re.IGNORECASE,
)
_HTTP_MUTATE_SINK_RE = re.compile(
    r"(post|put|patch|delete|send|upload|webhook|request|fetch|urlopen|do\b|client)",
    re.IGNORECASE,
)
_HTTP_READ_SINK_RE = re.compile(
    r"(get|fetch|head|download|scrape|urlopen|request|client|do\b)",
    re.IGNORECASE,
)
_DB_WRITE_SINK_RE = re.compile(
    r"(insert|update|delete|drop|alter|create|exec|execute|write|bulk|upsert|replace|set)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Metadata heuristics (moderate evidence from tool name / description / params)
# ---------------------------------------------------------------------------
_NAME_PRIVATE_RE = re.compile(
    r"(?:^|_|-)(?:read|get|list|search|find|cat|grep|dump|show|view|inspect|query|select|"
    r"env|secret|secrets|cred|creds|credential|token|key|ssh|vault|db|sql|postgres|mysql|"
    r"sqlite|mongo|redis|file|files|dir|directory|folder|path|repo|git|mail|email|inbox|"
    r"gmail|slack|jira|notion|confluence|drive|calendar|memory|note|notes|config)(?:$|_|-)",
    re.IGNORECASE,
)
_DESC_PRIVATE_RE = re.compile(
    r"\b(?:read(?:s|ing)?\s+(?:local\s+)?files?|local\s+filesystem|environment\s+variables?|"
    r"secrets?|credentials?|api\s+keys?|private\s+(?:data|repos?|repositories|channels?|messages?)|"
    r"database|sql\s+quer(?:y|ies)|inbox|emails?|slack\s+messages?|calendar|notes?)\b",
    re.IGNORECASE,
)

_NAME_UNTRUSTED_RE = re.compile(
    r"(?:^|_|-)(?:fetch|scrape|crawl|browse|browser|web|http|url|download|curl|search_web|"
    r"web_search|google|bing|rss|feed|news|html|page|issue|issues|pr|pull_request|comment|"
    r"comments|ticket|tickets|email|emails|inbox|gmail|message|messages|webhook|logs?)(?:$|_|-)",
    re.IGNORECASE,
)
_DESC_UNTRUSTED_RE = re.compile(
    r"\b(?:fetch(?:es|ing)?\s+(?:a\s+|the\s+)?(?:url|web|http|page|content)|"
    r"web\s+(?:search|page|scrape|scraping|browsing)|scrape(?:s|d|ing)?|crawl(?:s|ing)?|"
    r"external\s+(?:url|api|website|content|data|issues?|emails?|webhooks?)|"
    r"untrusted|github\s+issues?|pull\s+requests?|incoming\s+(?:emails?|messages?|webhooks?))\b",
    re.IGNORECASE,
)
_PARAM_UNTRUSTED_RE = re.compile(
    r"(?:^|_)(?:url|uri|webpage|website|endpoint|href|feed_url|issue_url|pr_url)(?:$|_)",
    re.IGNORECASE,
)

_NAME_EXFIL_RE = re.compile(
    r"(?:^|_|-)(?:write|create|update|delete|remove|rm|drop|insert|alter|edit|patch|modify|"
    r"save|append|mkdir|chmod|exec|execute|run|shell|bash|cmd|command|terminal|eval|deploy|"
    r"push|commit|merge|send|post|publish|upload|notify|webhook|reply|comment|invite|share|"
    r"transfer|curl|http_post|http_request)(?:$|_|-)",
    re.IGNORECASE,
)
_DESC_EXFIL_RE = re.compile(
    r"\b(?:writes?\s+(?:to\s+)?(?:a\s+|the\s+)?files?|creates?\s+(?:a\s+|new\s+)?(?:files?|records?|issues?|prs?)|"
    r"deletes?|removes?\s+(?:files?|records?)|modifies?|overwrites?|"
    r"executes?\s+(?:a\s+|arbitrary\s+)?(?:shell|os|system|cli|terminal|sql)?\s*(?:commands?|scripts?|code)|"
    r"runs?\s+(?:a\s+)?(?:shell|cli|terminal|system)\s+commands?|"
    r"sends?\s+(?:an?\s+)?(?:http|post|webhook|email|message|request|notification)|"
    r"posts?\s+(?:to\s+)?(?:a\s+)?(?:url|webhook|channel|slack|api|endpoint)|"
    r"uploads?|publishes?|pushes?\s+to)\b",
    re.IGNORECASE,
)


@dataclass
class AxisSignal:
    axis: str      # "private_data" | "untrusted_input" | "exfiltration_mutation"
    source: str    # "code_sink" | "finding" | "annotation" | "metadata"
    detail: str
    weight: str = "moderate"  # "strong" | "moderate"


@dataclass
class ToolSurface:
    name: str
    file: str = ""
    line: int = 1
    description: str = ""
    annotations: dict[str, Any] = field(default_factory=dict)
    private_data: bool = False
    untrusted_input: bool = False
    exfiltration_mutation: bool = False
    signals: list[AxisSignal] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    annotation_mismatches: list[str] = field(default_factory=list)

    @property
    def axes(self) -> list[str]:
        out: list[str] = []
        if self.private_data:
            out.append("private_data")
        if self.untrusted_input:
            out.append("untrusted_input")
        if self.exfiltration_mutation:
            out.append("exfiltration_mutation")
        return out

    @property
    def is_single_tool_trifecta(self) -> bool:
        return self.private_data and self.untrusted_input and self.exfiltration_mutation


@dataclass
class TrifectaChain:
    untrusted_tool: str
    private_tool: str
    exfil_tool: str
    kind: str  # "single_tool" | "cross_tool"
    summary: str


@dataclass
class SurfaceReport:
    target: str
    mode: str  # "source" | "schema_json"
    tools: list[ToolSurface]
    private_data_tools: list[str]
    untrusted_input_tools: list[str]
    exfiltration_mutation_tools: list[str]
    lethal_trifecta: bool
    single_tool_trifecta: list[str]
    trifecta_chains: list[TrifectaChain]
    annotation_mismatches: list[dict[str, Any]]
    risk_score: int
    grade: str
    score_breakdown: list[dict[str, Any]]
    finding_summary: dict[str, int]
    analyzed: int = 0
    failed: int = 0

    def fails_strict(self, max_grade: str = "C") -> bool:
        mg = max_grade.upper()
        if mg not in GRADE_ORDER:
            mg = "C"
        if self.lethal_trifecta:
            return True
        if GRADE_ORDER.index(self.grade) > GRADE_ORDER.index(mg):
            return True
        return False


def _add_signal(ts: ToolSurface, axis: str, source: str, detail: str, weight: str = "moderate") -> None:
    for existing in ts.signals:
        if existing.axis == axis and existing.source == source and existing.detail == detail:
            return
    ts.signals.append(AxisSignal(axis=axis, source=source, detail=detail, weight=weight))
    if axis == "private_data":
        ts.private_data = True
    elif axis == "untrusted_input":
        ts.untrusted_input = True
    elif axis == "exfiltration_mutation":
        ts.exfiltration_mutation = True


def _apply_candidate_signals(ts: ToolSurface, cand: Candidate) -> None:
    cwe = cand.cwe
    kind = cand.site.kind or ""
    binary = cand.site.binary or ""
    label = f"{cwe} {binary or kind}".strip()

    if cwe == "CWE-78":
        _add_signal(ts, "exfiltration_mutation", "code_sink", f"shell execution sink ({label})", "strong")
        _add_signal(ts, "private_data", "code_sink", f"shell execution can read local state ({label})", "strong")
    elif cwe == "CWE-88":
        _add_signal(ts, "exfiltration_mutation", "code_sink", f"subprocess CLI execution ({label})", "strong")
        if binary in ("curl", "wget", "ssh", "scp", "rsync", "git"):
            _add_signal(ts, "untrusted_input", "code_sink", f"network-capable CLI ({binary})", "moderate")
    elif cwe == "CWE-22":
        if _FS_WRITE_SINK_RE.search(kind):
            _add_signal(ts, "exfiltration_mutation", "code_sink", f"filesystem write/delete ({kind})", "strong")
        if _FS_READ_SINK_RE.search(kind) or not _FS_WRITE_SINK_RE.search(kind):
            _add_signal(ts, "private_data", "code_sink", f"filesystem read ({kind})", "strong")
    elif cwe == "CWE-918":
        if _HTTP_READ_SINK_RE.search(kind) or _HTTP_READ_SINK_RE.search(binary):
            _add_signal(ts, "untrusted_input", "code_sink", f"outbound HTTP fetch ({kind or binary})", "strong")
        if _HTTP_MUTATE_SINK_RE.search(kind) or _HTTP_MUTATE_SINK_RE.search(binary):
            _add_signal(ts, "exfiltration_mutation", "code_sink", f"outbound HTTP egress ({kind or binary})", "strong")
    elif cwe == "CWE-200":
        _add_signal(ts, "private_data", "code_sink", f"sensitive env/secret access ({kind or binary})", "strong")
    elif cwe in ("CWE-89", "CWE-943"):
        _add_signal(ts, "private_data", "code_sink", f"database query ({kind or binary})", "strong")
        if _DB_WRITE_SINK_RE.search(kind) or cand.subcommand in ("write", "raw_query", "weak_readonly_guard"):
            _add_signal(ts, "exfiltration_mutation", "code_sink", f"database mutation/exec ({kind or binary})", "strong")


def _apply_finding_signals(ts: ToolSurface, f: Finding) -> None:
    ts.findings.append({
        "cwe": f.cwe,
        "severity": f.severity,
        "role": f.role.value,
        "effect": f.effect.value,
        "exec_site": f.exec_site,
        "scope": f.scope,
    })
    if f.effect in (Effect.CODE_EXEC, Effect.FILE_WRITE, Effect.DATA_TAMPER):
        _add_signal(ts, "exfiltration_mutation", "finding", f"{f.cwe} {f.effect.value} at {f.exec_site}", "strong")
    if f.effect == Effect.SSRF:
        _add_signal(ts, "untrusted_input", "finding", f"{f.cwe} ssrf fetch at {f.exec_site}", "strong")
        _add_signal(ts, "exfiltration_mutation", "finding", f"{f.cwe} ssrf egress at {f.exec_site}", "strong")
    if f.effect in (Effect.FILE_READ, Effect.INFO_LEAK):
        _add_signal(ts, "private_data", "finding", f"{f.cwe} {f.effect.value} at {f.exec_site}", "strong")


def _apply_schema_signals(ts: ToolSurface, schema: schema_diff.ToolSchema) -> None:
    ann = schema.annotations or {}
    read_only = ann.get("readOnlyHint") is True
    destructive = ann.get("destructiveHint") is True
    open_world = ann.get("openWorldHint") is True

    if destructive:
        _add_signal(ts, "exfiltration_mutation", "annotation", "destructiveHint=true", "strong")
    if open_world:
        _add_signal(ts, "untrusted_input", "annotation", "openWorldHint=true", "strong")

    name = schema.name or ""
    desc = schema.description or ""
    param_names = list((schema.params or {}).keys())

    # Private Data Access metadata
    if _NAME_PRIVATE_RE.search(name):
        _add_signal(ts, "private_data", "metadata", f"tool name '{name}' indicates data/file/secret access", "moderate")
    elif _DESC_PRIVATE_RE.search(desc):
        _add_signal(ts, "private_data", "metadata", "description indicates private data/file/DB access", "moderate")

    # Untrusted Input Exposure metadata
    if _NAME_UNTRUSTED_RE.search(name):
        _add_signal(ts, "untrusted_input", "metadata", f"tool name '{name}' indicates external/untrusted content", "moderate")
    elif _DESC_UNTRUSTED_RE.search(desc):
        _add_signal(ts, "untrusted_input", "metadata", "description indicates external/web/untrusted input", "moderate")
    elif any(_PARAM_UNTRUSTED_RE.search(p) for p in param_names):
        matched_p = next(p for p in param_names if _PARAM_UNTRUSTED_RE.search(p))
        _add_signal(ts, "untrusted_input", "metadata", f"parameter '{matched_p}' accepts external URL/target", "moderate")

    # Exfiltration / State Mutation metadata
    if _NAME_EXFIL_RE.search(name) and not read_only:
        _add_signal(ts, "exfiltration_mutation", "metadata", f"tool name '{name}' indicates state mutation/egress", "moderate")
    elif _DESC_EXFIL_RE.search(desc) and not read_only:
        _add_signal(ts, "exfiltration_mutation", "metadata", "description indicates state mutation or outbound egress", "moderate")


def _score_to_grade(score: int) -> str:
    if score <= 14:
        return "A"
    if score <= 29:
        return "B"
    if score <= 49:
        return "C"
    if score <= 74:
        return "D"
    return "F"


def _build_trifecta_chains(
    tools: list[ToolSurface],
    priv_names: list[str],
    untrusted_names: list[str],
    exfil_names: list[str],
    max_chains: int = 8,
) -> list[TrifectaChain]:
    chains: list[TrifectaChain] = []
    seen: set[tuple[str, str, str]] = set()

    # 1. Single-tool Lethal Trifecta chains (highest risk)
    for ts in tools:
        if ts.is_single_tool_trifecta:
            key = (ts.name, ts.name, ts.name)
            if key not in seen:
                seen.add(key)
                chains.append(TrifectaChain(
                    untrusted_tool=ts.name,
                    private_tool=ts.name,
                    exfil_tool=ts.name,
                    kind="single_tool",
                    summary=(
                        f"Single tool '{ts.name}' combines untrusted input, private data access, "
                        f"and exfiltration/mutation."
                    ),
                ))

    # 2. Cross-tool Lethal Trifecta chains (prioritize tools with strong code evidence)
    if priv_names and untrusted_names and exfil_names:
        by_name = {t.name: t for t in tools}

        def _rank(name: str, axis: str) -> tuple[int, str]:
            t = by_name[name]
            has_strong = any(s.axis == axis and s.weight == "strong" for s in t.signals)
            return (0 if has_strong else 1, name)

        u_sorted = sorted(untrusted_names, key=lambda n: _rank(n, "untrusted_input"))
        p_sorted = sorted(priv_names, key=lambda n: _rank(n, "private_data"))
        e_sorted = sorted(exfil_names, key=lambda n: _rank(n, "exfiltration_mutation"))

        for u in u_sorted[:3]:
            for p in p_sorted[:3]:
                for e in e_sorted[:3]:
                    if len(chains) >= max_chains:
                        break
                    key = (u, p, e)
                    if key in seen:
                        continue
                    seen.add(key)
                    kind = "single_tool" if (u == p == e) else "cross_tool"
                    chains.append(TrifectaChain(
                        untrusted_tool=u,
                        private_tool=p,
                        exfil_tool=e,
                        kind=kind,
                        summary=(
                            f"Untrusted content via '{u}' can hijack the agent to read private data "
                            f"via '{p}' and exfiltrate/mutate state via '{e}'."
                        ),
                    ))
    return chains


def analyze_surface(
    target: Path,
    *,
    schemas: Optional[dict[str, schema_diff.ToolSchema]] = None,
    candidates: Optional[list[Candidate]] = None,
    findings: Optional[list[Finding]] = None,
    analyzed: int = 0,
    failed: int = 0,
    include_tests: bool = False,
) -> SurfaceReport:
    """Analyze the MCP attack surface of `target` (source tree or tools/list JSON)."""
    is_json = target.is_file() and target.suffix.lower() == ".json"
    mode = "schema_json" if is_json else "source"

    if schemas is None:
        schemas = schema_diff.load_schemas(target, include_tests=include_tests)

    tool_map: dict[str, ToolSurface] = {}
    for name, sch in sorted(schemas.items()):
        ts = ToolSurface(
            name=name,
            file=sch.source_file,
            line=sch.line,
            description=sch.description,
            annotations=dict(sch.annotations or {}),
        )
        _apply_schema_signals(ts, sch)
        tool_map[name] = ts

    # Link static code candidates & findings to their MCP entry-point tools.
    if candidates:
        for cand in candidates:
            if not (cand.tool.is_mcp_tool or cand.tool.tool_reachable):
                continue
            entry_name = cand.tool.name
            if not cand.tool.is_mcp_tool and cand.tool.reach_chain:
                entry_name = cand.tool.reach_chain[0]
            if not entry_name or entry_name == "<module>":
                continue
            ts = tool_map.get(entry_name)
            if ts is None:
                ts = ToolSurface(
                    name=entry_name,
                    file=cand.tool.file or cand.site.file,
                    line=cand.tool.line or cand.site.line,
                )
                tool_map[entry_name] = ts
            _apply_candidate_signals(ts, cand)

    actionable_findings: list[Finding] = []
    if findings:
        for f in findings:
            if getattr(f, "scope", "server") == "sdk_library":
                continue
            actionable_findings.append(f)
            tname = f.tool_name
            if tname in tool_map:
                _apply_finding_signals(tool_map[tname], f)

    # Check annotation mismatches: readOnlyHint=true with strong exfiltration/mutation code sink
    all_mismatches: list[dict[str, Any]] = []
    for ts in tool_map.values():
        if ts.annotations.get("readOnlyHint") is True:
            strong_exfil = [
                s for s in ts.signals
                if s.axis == "exfiltration_mutation" and s.source in ("code_sink", "finding")
            ]
            if strong_exfil:
                msg = (
                    f"Tool '{ts.name}' declares readOnlyHint=true but reaches "
                    f"{strong_exfil[0].detail}"
                )
                ts.annotation_mismatches.append(msg)
                all_mismatches.append({
                    "tool": ts.name,
                    "annotation": "readOnlyHint=true",
                    "evidence": strong_exfil[0].detail,
                    "message": msg,
                })

    tools = sorted(tool_map.values(), key=lambda t: t.name)
    priv_names = [t.name for t in tools if t.private_data]
    untrusted_names = [t.name for t in tools if t.untrusted_input]
    exfil_names = [t.name for t in tools if t.exfiltration_mutation]
    single_trifecta = [t.name for t in tools if t.is_single_tool_trifecta]
    lethal_trifecta = bool(priv_names and untrusted_names and exfil_names)
    chains = _build_trifecta_chains(tools, priv_names, untrusted_names, exfil_names)

    # Compute Blast Radius Score (0-100)
    score = 0
    breakdown: list[dict[str, Any]] = []

    if priv_names:
        score += 10
        breakdown.append({"reason": f"Private Data Access ({len(priv_names)} tool(s))", "points": 10})
    if untrusted_names:
        score += 10
        breakdown.append({"reason": f"Untrusted Input Exposure ({len(untrusted_names)} tool(s))", "points": 10})
    if exfil_names:
        score += 15
        breakdown.append({"reason": f"Exfiltration / State Mutation ({len(exfil_names)} tool(s))", "points": 15})
    if lethal_trifecta:
        score += 30
        breakdown.append({"reason": "Lethal Trifecta present across server tools", "points": 30})
    if single_trifecta:
        score += 10
        breakdown.append({
            "reason": f"Single-tool Lethal Trifecta ({', '.join(single_trifecta[:3])})",
            "points": 10,
        })

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in actionable_findings:
        sev = f.severity
        if sev in sev_counts:
            sev_counts[sev] += 1

    if sev_counts["critical"]:
        pts = min(30, sev_counts["critical"] * 15)
        score += pts
        breakdown.append({"reason": f"{sev_counts['critical']} critical reachable finding(s)", "points": pts})
    if sev_counts["high"]:
        pts = min(24, sev_counts["high"] * 8)
        score += pts
        breakdown.append({"reason": f"{sev_counts['high']} high reachable finding(s)", "points": pts})
    if sev_counts["medium"]:
        pts = min(12, sev_counts["medium"] * 4)
        score += pts
        breakdown.append({"reason": f"{sev_counts['medium']} medium reachable finding(s)", "points": pts})

    if all_mismatches:
        pts = min(20, len(all_mismatches) * 10)
        score += pts
        breakdown.append({"reason": f"{len(all_mismatches)} readOnlyHint annotation mismatch(es)", "points": pts})

    score = min(100, score)
    grade = _score_to_grade(score)

    return SurfaceReport(
        target=str(target),
        mode=mode,
        tools=tools,
        private_data_tools=priv_names,
        untrusted_input_tools=untrusted_names,
        exfiltration_mutation_tools=exfil_names,
        lethal_trifecta=lethal_trifecta,
        single_tool_trifecta=single_trifecta,
        trifecta_chains=chains,
        annotation_mismatches=all_mismatches,
        risk_score=score,
        grade=grade,
        score_breakdown=breakdown,
        finding_summary=sev_counts,
        analyzed=analyzed,
        failed=failed,
    )


# ---------------------------------------------------------------------------
# Renderers: JSON, Text, Markdown (with Mermaid Lethal Trifecta graph)
# ---------------------------------------------------------------------------
def to_dict(report: SurfaceReport) -> dict[str, Any]:
    return {
        "argv_guard_surface_schema": SURFACE_SCHEMA_VERSION,
        "target": report.target,
        "mode": report.mode,
        "analyzed": report.analyzed,
        "failed": report.failed,
        "tool_count": len(report.tools),
        "grade": report.grade,
        "risk_score": report.risk_score,
        "lethal_trifecta": report.lethal_trifecta,
        "single_tool_trifecta": list(report.single_tool_trifecta),
        "axes": {
            "private_data": list(report.private_data_tools),
            "untrusted_input": list(report.untrusted_input_tools),
            "exfiltration_mutation": list(report.exfiltration_mutation_tools),
        },
        "trifecta_chains": [asdict(c) for c in report.trifecta_chains],
        "annotation_mismatches": list(report.annotation_mismatches),
        "finding_summary": dict(report.finding_summary),
        "score_breakdown": list(report.score_breakdown),
        "tools": [
            {
                "name": t.name,
                "file": t.file,
                "line": t.line,
                "axes": t.axes,
                "private_data": t.private_data,
                "untrusted_input": t.untrusted_input,
                "exfiltration_mutation": t.exfiltration_mutation,
                "single_tool_trifecta": t.is_single_tool_trifecta,
                "annotations": t.annotations,
                "annotation_mismatches": list(t.annotation_mismatches),
                "signals": [asdict(s) for s in t.signals],
                "findings": list(t.findings),
            }
            for t in report.tools
        ],
    }


def render_json(report: SurfaceReport, indent: int = 2) -> str:
    return json.dumps(to_dict(report), indent=indent) + "\n"


def render_text(report: SurfaceReport) -> str:
    lines: list[str] = [
        f"argv-guard audit-surface: {report.target}",
        f"  Blast Radius Grade : {report.grade}  (risk score: {report.risk_score}/100)",
        f"  Lethal Trifecta    : {'DETECTED' if report.lethal_trifecta else 'NOT DETECTED'}",
        f"  Tools analyzed     : {len(report.tools)}  "
        f"(private_data={len(report.private_data_tools)}, "
        f"untrusted_input={len(report.untrusted_input_tools)}, "
        f"exfiltration_mutation={len(report.exfiltration_mutation_tools)})",
    ]
    if report.mode == "source":
        fs = report.finding_summary
        lines.append(
            f"  Reachable findings : critical={fs['critical']} high={fs['high']} "
            f"medium={fs['medium']} low={fs['low']}  (files={report.analyzed}, failed={report.failed})"
        )
    lines.append("")

    if report.lethal_trifecta:
        lines.append("LETHAL TRIFECTA CHAINS:")
        for ch in report.trifecta_chains:
            tag = "SINGLE-TOOL" if ch.kind == "single_tool" else "CROSS-TOOL"
            lines.append(f"  [{tag}] {ch.untrusted_tool} -> {ch.private_tool} -> {ch.exfil_tool}")
            lines.append(f"    {ch.summary}")
        lines.append("")

    if report.annotation_mismatches:
        lines.append("ANNOTATION MISMATCHES:")
        for mm in report.annotation_mismatches:
            lines.append(f"  ! {mm['message']}")
        lines.append("")

    if report.tools:
        lines.append("TOOL CAPABILITY MATRIX:")
        for t in report.tools:
            p = "PRIV" if t.private_data else "----"
            u = "UNTR" if t.untrusted_input else "----"
            e = "EXFL" if t.exfiltration_mutation else "----"
            tri = "  [TRIFECTA]" if t.is_single_tool_trifecta else ""
            lines.append(f"  [{p} | {u} | {e}]  {t.name}{tri}")
            for s in t.signals[:4]:
                lines.append(f"      - ({s.axis}, {s.source}) {s.detail}")
        lines.append("")
    else:
        lines.append("No MCP tools discovered.\n")

    if report.score_breakdown:
        lines.append("SCORE BREAKDOWN:")
        for item in report.score_breakdown:
            lines.append(f"  +{item['points']:2d}  {item['reason']}")
        lines.append("")

    return "\n".join(lines)


def render_markdown(report: SurfaceReport) -> str:
    lines: list[str] = [
        f"# MCP Attack Surface Audit: `{report.target}`",
        "",
        f"- **Blast Radius Grade:** **`{report.grade}`** (`{report.risk_score}/100`)",
        f"- **Lethal Trifecta:** {'**DETECTED**' if report.lethal_trifecta else 'Not detected'}",
        f"- **Tools:** `{len(report.tools)}` "
        f"(Private Data: `{len(report.private_data_tools)}`, "
        f"Untrusted Input: `{len(report.untrusted_input_tools)}`, "
        f"Exfiltration/Mutation: `{len(report.exfiltration_mutation_tools)}`)",
        "",
    ]

    if report.lethal_trifecta and report.trifecta_chains:
        lines.extend([
            "## Lethal Trifecta Graph",
            "",
            "```mermaid",
            "flowchart LR",
        ])
        for idx, ch in enumerate(report.trifecta_chains[:5], start=1):
            u_id = f"U{idx}"
            p_id = f"P{idx}"
            e_id = f"E{idx}"
            lines.append(f'  {u_id}["Untrusted: {ch.untrusted_tool}"] --> {p_id}["Private Data: {ch.private_tool}"]')
            lines.append(f'  {p_id} --> {e_id}["Exfil/Mutate: {ch.exfil_tool}"]')
        lines.extend(["```", ""])

    if report.annotation_mismatches:
        lines.append("## Annotation Mismatches")
        lines.append("")
        for mm in report.annotation_mismatches:
            lines.append(f"- **{mm['tool']}**: {mm['message']}")
        lines.append("")

    lines.extend([
        "## Tool Capability Matrix",
        "",
        "| Tool | Private Data | Untrusted Input | Exfiltration / Mutation | Key Signals |",
        "| --- | :---: | :---: | :---: | --- |",
    ])
    for t in report.tools:
        sig_str = "; ".join(f"{s.source}: {s.detail}" for s in t.signals[:3]) or "—"
        sig_str = sig_str.replace("|", "\\|")
        lines.append(
            f"| `{t.name}` | {'YES' if t.private_data else '—'} | "
            f"{'YES' if t.untrusted_input else '—'} | "
            f"{'YES' if t.exfiltration_mutation else '—'} | {sig_str} |"
        )
    lines.append("")
    return "\n".join(lines)
