"""Machine-readable (JSON) report for a scan.

Built from CANDIDATES via detect.analyze (not from Finding alone) so the output
carries what the ecosystem harness needs to triage: whether the sink sits in a
real MCP tool (`is_mcp_tool`), the review bucket of each finding, how many sites
were cleared, and a histogram of every exec-site binary — including binaries not
in the KB and dynamic (unresolved) binaries, which tell us what to cover next.

Schema is versioned (`argv_guard_schema`) so the harness can detect drift.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Optional

from .. import config as config_mod
from .. import kb
from ..static import detect
from ..static.base import Candidate

SCHEMA_VERSION = 1

_DYNAMIC = "<dynamic>"
_UNKNOWN = "<unknown>"


def _review_bucket(finding) -> str:
    """Mirror cli._is_unproven / _is_review_only without importing cli."""
    kinds = {m.kind for m in finding.mitigations_seen}
    if "wrapper_unproven" in kinds:
        return "unproven"
    if "residual_subcommand_unresolved" in kinds:
        return "review"
    return "finding"


def _finding_dict(f, dynamic: Optional[dict] = None) -> dict:
    dyn = dynamic if dynamic is not None else f.evidence.dynamic
    d = {
        "tool": f.tool_name,
        "param": f.source_param,
        "exec_site": f.exec_site,
        "binary": f.binary,
        "subcommand": f.subcommand,
        "dangerous_options": list(f.dangerous_options),
        "effect": f.effect.value,
        "role": f.role.value,
        "confidence": f.confidence.value,
        "severity": f.severity,
        "review_bucket": _review_bucket(f),
        "mitigations_seen": [m.kind for m in f.mitigations_seen],
        "taint_path": list(f.evidence.taint_path),
        "suggested_fix": f.suggested_fix,
        "cwe": f.cwe,
        "scope": f.scope,
    }
    if dyn is not None:
        d["dynamic"] = dict(dyn)
        if dyn.get("status") == "confirmed" and d["confidence"] == "medium":
            d["confidence"] = "high"
    return d


def _binary_key(cand: Candidate) -> str:
    if cand.site.binary_dynamic:
        return _DYNAMIC
    return cand.site.binary or _UNKNOWN


def build_report(candidates: list[Candidate], analyzed: int, failed: int,
                 root: Optional[str] = None,
                 reachable_only: bool = False,
                 cwes: Optional[set[str]] = None,
                 dynamic_map: Optional[dict[tuple, dict]] = None,
                 suppressions: Optional[list[config_mod.Suppression]] = None) -> dict:
    """Aggregate a scan into a JSON-serializable dict.

    `failed > 0` means some files could not be fully analyzed — the harness must
    treat that as 'incomplete', never as 'clean'.
    """
    findings: list[dict] = []
    cleared = 0
    # exec-site histogram (CWE-88 subprocess sites): binary -> counts
    site_counts: Counter[str] = Counter()
    tool_site_counts: Counter[str] = Counter()      # exec site IS in a tool entry point
    reachable_site_counts: Counter[str] = Counter()  # entry point OR reached from one

    for c in candidates:
        if cwes is not None and c.cwe not in cwes:
            continue
        is_reachable = c.tool.is_mcp_tool or c.tool.tool_reachable
        if c.cwe == "CWE-88":
            key = _binary_key(c)
            site_counts[key] += 1
            if c.tool.is_mcp_tool:
                tool_site_counts[key] += 1
            if is_reachable:
                reachable_site_counts[key] += 1
        if reachable_only and not is_reachable:
            continue
        for v in detect.analyze(c):
            if v.status == "finding" and v.finding is not None:
                f_key = (v.finding.cwe, v.finding.exec_site, v.finding.source_param, v.finding.role.value)
                dyn = dynamic_map.get(f_key) if dynamic_map is not None else None
                d = _finding_dict(v.finding, dynamic=dyn)
                d["is_mcp_tool"] = c.tool.is_mcp_tool
                d["tool_reachable"] = is_reachable
                d["reach_grade"] = c.tool.reach_grade
                d["reach_chain"] = list(c.tool.reach_chain)
                findings.append(d)
            elif v.status == "cleared":
                cleared += 1

    # dedupe findings the same way detect.detect does (cwe, exec_site, param, role),
    # keeping the first — analyze can emit the same site twice across candidates.
    seen = {}
    for d in findings:
        seen.setdefault((d["cwe"], d["exec_site"], d["param"], d["role"]), d)
    deduped = list(seen.values())

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    deduped.sort(key=lambda d: (sev_order.get(d["severity"], 9), d["exec_site"]))

    suppressed: list[dict] = []
    if suppressions:
        sup_root = Path(root) if root is not None else None
        deduped, suppressed = config_mod.apply_suppressions(
            deduped, suppressions, root=sup_root,
        )

    cwe_counts = Counter(d["cwe"] for d in deduped)

    exec_binaries = []
    for b, n in site_counts.most_common():
        covered = b not in (_DYNAMIC, _UNKNOWN) and kb.lookup(b) is not None
        exec_binaries.append({
            "binary": b,
            "kb_covered": covered,
            "sites": n,
            "tool_sites": tool_site_counts.get(b, 0),
            "reachable_sites": reachable_site_counts.get(b, 0),
        })

    report = {
        "argv_guard_schema": SCHEMA_VERSION,
        "analyzed": analyzed,
        "failed": failed,
        "complete": failed == 0,
        "findings": deduped,
        "finding_count": len(deduped),
        "cleared_count": cleared,
        "cwe_counts": dict(sorted(cwe_counts.items())),
        "exec_binaries": exec_binaries,
    }
    if root is not None:
        report["root"] = root
    if suppressions:
        report["suppressed_count"] = len(suppressed)
        report["suppressed"] = suppressed
    if dynamic_map is not None:
        confirmed = sum(1 for d in deduped if (d.get("dynamic") or {}).get("status") == "confirmed")
        not_repro = sum(1 for d in deduped if (d.get("dynamic") or {}).get("status") == "not_reproduced")
        skipped = sum(1 for d in deduped if (d.get("dynamic") or {}).get("status") not in ("confirmed", "not_reproduced"))
        report["dynamic_summary"] = {
            "total": len(deduped),
            "confirmed": confirmed,
            "not_reproduced": not_repro,
            "skipped": skipped,
        }
    return report


def render(candidates: list[Candidate], analyzed: int, failed: int,
           root: Optional[str] = None, indent: Optional[int] = 2,
           reachable_only: bool = False,
           cwes: Optional[set[str]] = None,
           dynamic_map: Optional[dict[tuple, dict]] = None,
           suppressions: Optional[list[config_mod.Suppression]] = None,
           suggest_fix: bool = False) -> str:
    rep = build_report(
        candidates, analyzed, failed, root,
        reachable_only=reachable_only, cwes=cwes,
        dynamic_map=dynamic_map,
        suppressions=suppressions,
    )
    if suggest_fix:
        from . import fix_suggest
        fixes = fix_suggest.generate_fixes_from_findings(rep.get("findings") or [])
        rep["suggested_fixes"] = [fx.to_dict() for fx in fixes]
    return json.dumps(rep, indent=indent)
