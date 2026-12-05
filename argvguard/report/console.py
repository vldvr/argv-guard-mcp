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
        lines.append(f"[{sev}] {f.cwe}  {f.binary}{sub}  ({f.effect.value})")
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
        lines.append(_c("2", f"  fix       : {f.suggested_fix}"))
        lines.append("")
    return "\n".join(lines) + "\n"
