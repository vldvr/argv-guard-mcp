"""Human-readable terminal report."""
from __future__ import annotations

import sys

from ..model import Finding

_COLOR = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


_SEV_COLOR = {
    "critical": "1;31", "high": "31", "medium": "33", "low": "36",
}


def render(findings: list[Finding]) -> str:
    if not findings:
        return _c("32", "argv-guard: no findings") + "\n"

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings = sorted(findings, key=lambda f: (order.get(f.severity, 9), f.exec_site))

    lines = [_c("1", f"argv-guard: {len(findings)} finding(s)"), ""]
    for f in findings:
        sev = _c(_SEV_COLOR.get(f.severity, "0"), f.severity.upper())
        sub = f"/{f.subcommand}" if f.subcommand else ""
        scope_tag = f"  [{f.scope}]" if getattr(f, "scope", "server") != "server" else ""
        lines.append(f"[{sev}] {f.cwe}  {f.binary}{sub}  ({f.effect.value}){scope_tag}")
        lines.append(f"  tool      : {f.tool_name}  (param '{f.source_param}')")
        lines.append(f"  at        : {f.exec_site}")
        lines.append(f"  role      : {f.role.value}   confidence: {f.confidence.value}")
        if f.dangerous_options:
            label = "reachable" if f.cwe == "CWE-88" else "sink     "
            lines.append(f"  {label} : {', '.join(f.dangerous_options)}")
        if f.mitigations_seen:
            ms = ", ".join(f"{m.kind}" for m in f.mitigations_seen)
            lines.append(f"  mitigations seen: {ms}")
        lines.append("  taint     : " + "  ->  ".join(f.evidence.taint_path))
        if f.evidence.dynamic:
            dyn = f.evidence.dynamic
            st = (dyn.get("status") or "skipped").upper()
            st_color = "1;31" if st == "CONFIRMED" else ("33" if st == "SKIPPED" else "32")
            method = dyn.get("method", "sandbox")
            dur = dyn.get("duration_ms", 0)
            lines.append(
                f"  dynamic   : {_c(st_color, st)}  ({method}, {dyn.get('sandbox', 'local')}, {dur}ms)"
            )
            if dyn.get("observed"):
                lines.append(f"  observed  : {dyn['observed']}")
            if dyn.get("repro_cmd"):
                lines.append(f"  repro     : {dyn['repro_cmd']}")
        lines.append(_c("2", f"  fix       : {f.suggested_fix}"))
        lines.append("")
    return "\n".join(lines) + "\n"


def render_report_dict(report: dict) -> str:
    """Render a JSON-report-shaped dict (used by `argv-guard verify-poc`)."""
    findings = report.get("findings") or []
    if not findings:
        return _c("32", "argv-guard: no findings") + "\n"

    summary = report.get("dynamic_summary")
    header = f"argv-guard: {len(findings)} finding(s)"
    if summary:
        header += (
            f"  [confirmed={summary.get('confirmed', 0)}, "
            f"not_reproduced={summary.get('not_reproduced', 0)}, "
            f"skipped={summary.get('skipped', 0)}]"
        )
    lines = [_c("1", header), ""]
    for f in findings:
        sev = _c(_SEV_COLOR.get(f.get("severity", "medium"), "0"), str(f.get("severity", "medium")).upper())
        sub = f"/{f['subcommand']}" if f.get("subcommand") else ""
        lines.append(f"[{sev}] {f.get('cwe', 'CWE-88')}  {f.get('binary', '')}{sub}  ({f.get('effect', '')})")
        lines.append(f"  tool      : {f.get('tool', '')}  (param '{f.get('param')}')")
        lines.append(f"  at        : {f.get('exec_site', '')}")
        lines.append(f"  role      : {f.get('role', '')}   confidence: {f.get('confidence', '')}")
        opts = f.get("dangerous_options") or []
        if opts:
            label = "reachable" if f.get("cwe", "CWE-88") == "CWE-88" else "sink     "
            lines.append(f"  {label} : {', '.join(opts)}")
        taint = f.get("taint_path") or []
        if taint:
            lines.append("  taint     : " + "  ->  ".join(taint))
        dyn = f.get("dynamic")
        if dyn:
            st = (dyn.get("status") or "skipped").upper()
            st_color = "1;31" if st == "CONFIRMED" else ("33" if st == "SKIPPED" else "32")
            lines.append(
                f"  dynamic   : {_c(st_color, st)}  ({dyn.get('method', 'sandbox')}, "
                f"{dyn.get('sandbox', 'local')}, {dyn.get('duration_ms', 0)}ms)"
            )
            if dyn.get("observed"):
                lines.append(f"  observed  : {dyn['observed']}")
            if dyn.get("repro_cmd"):
                lines.append(f"  repro     : {dyn['repro_cmd']}")
        lines.append(_c("2", f"  fix       : {f.get('suggested_fix', '')}"))
        lines.append("")
    return "\n".join(lines) + "\n"
