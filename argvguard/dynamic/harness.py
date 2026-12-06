"""Orchestrator for dynamic PoC verification of argv-guard findings."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Union

from ..model import Confidence, Finding
from . import probes


@dataclass
class DynamicConfig:
    sandbox: str = "local"          # "local" | "docker"
    timeout: float = 5.0
    docker_image: str = "python:3.12-slim"
    boost_confidence: bool = True   # upgrade MEDIUM -> HIGH when confirmed


@dataclass
class DynamicSummary:
    total: int = 0
    confirmed: int = 0
    not_reproduced: int = 0
    skipped: int = 0

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "confirmed": self.confirmed,
            "not_reproduced": self.not_reproduced,
            "skipped": self.skipped,
        }


def finding_key(item: Union[Finding, dict]) -> tuple:
    """Canonical key matching json_report deduplication: (cwe, exec_site, param, role)."""
    if isinstance(item, Finding):
        return (item.cwe, item.exec_site, item.source_param, item.role.value)
    return (
        item.get("cwe", "CWE-88"),
        item.get("exec_site", ""),
        item.get("param"),
        item.get("role", ""),
    )


def _dispatch_probe(
    *,
    cwe: str,
    binary: str,
    subcommand: Optional[str],
    dangerous_options: list[str],
    cfg: DynamicConfig,
) -> dict:
    if cwe == "CWE-88":
        return probes.probe_cwe88(
            binary,
            subcommand,
            dangerous_options,
            sandbox_mode=cfg.sandbox,
            timeout=cfg.timeout,
            docker_image=cfg.docker_image,
        )
    if cwe == "CWE-78":
        return probes.probe_cwe78(
            sandbox_mode=cfg.sandbox,
            timeout=cfg.timeout,
            docker_image=cfg.docker_image,
        )
    if cwe == "CWE-22":
        return probes.probe_cwe22(
            sandbox_mode=cfg.sandbox,
            timeout=cfg.timeout,
        )
    if cwe == "CWE-918":
        return probes.probe_cwe918(
            sandbox_mode=cfg.sandbox,
            timeout=cfg.timeout,
        )
    if cwe == "CWE-200":
        return probes.probe_cwe200(
            sandbox_mode=cfg.sandbox,
            timeout=cfg.timeout,
        )
    if cwe == "CWE-209":
        return probes.probe_cwe209(
            sandbox_mode=cfg.sandbox,
            timeout=cfg.timeout,
        )
    return {
        "status": "skipped",
        "method": "unsupported",
        "cwe": cwe,
        "payload": "",
        "canary": "",
        "observed": f"No dynamic probe registered for {cwe}.",
        "repro_cmd": "",
        "sandbox": cfg.sandbox,
        "duration_ms": 0,
        "reason": f"unsupported cwe: {cwe}",
    }


def _probe_cache_key(cwe: str, binary: str, subcommand: Optional[str],
                     dangerous_options: list[str], cfg: DynamicConfig) -> tuple:
    if cwe == "CWE-88":
        return (cwe, binary, subcommand, tuple(sorted(dangerous_options)), cfg.sandbox)
    return (cwe, cfg.sandbox)


def verify_finding(finding: Finding, config: Optional[DynamicConfig] = None) -> dict:
    """Run the appropriate canary probe for a single Finding and attach Evidence.dynamic."""
    cfg = config or DynamicConfig()
    dyn = _dispatch_probe(
        cwe=finding.cwe,
        binary=finding.binary,
        subcommand=finding.subcommand,
        dangerous_options=list(finding.dangerous_options),
        cfg=cfg,
    )
    finding.evidence.dynamic = dict(dyn)
    if cfg.boost_confidence and dyn.get("status") == "confirmed":
        if finding.confidence == Confidence.MEDIUM:
            finding.confidence = Confidence.HIGH
    return dyn


def verify_findings(
    findings: list[Finding],
    config: Optional[DynamicConfig] = None,
) -> dict[tuple, dict]:
    """Verify a list of Findings in-place and return a map `finding_key -> dynamic_dict`.

    Identical probe signatures are memoized within the batch so scanning a repo with
    many similar sites (e.g. multiple `git show` findings) stays fast.
    """
    cfg = config or DynamicConfig()
    memo: dict[tuple, dict] = {}
    dynamic_map: dict[tuple, dict] = {}

    for f in findings:
        pkey = _probe_cache_key(f.cwe, f.binary, f.subcommand, list(f.dangerous_options), cfg)
        if pkey not in memo:
            memo[pkey] = _dispatch_probe(
                cwe=f.cwe,
                binary=f.binary,
                subcommand=f.subcommand,
                dangerous_options=list(f.dangerous_options),
                cfg=cfg,
            )
        dyn = dict(memo[pkey])
        f.evidence.dynamic = dyn
        if cfg.boost_confidence and dyn.get("status") == "confirmed":
            if f.confidence == Confidence.MEDIUM:
                f.confidence = Confidence.HIGH
        dynamic_map[finding_key(f)] = dyn

    return dynamic_map


def summarize_dynamic(items: list[dict]) -> DynamicSummary:
    """Count confirmed / not_reproduced / skipped across dynamic result dicts."""
    s = DynamicSummary(total=len(items))
    for d in items:
        st = (d or {}).get("status")
        if st == "confirmed":
            s.confirmed += 1
        elif st == "not_reproduced":
            s.not_reproduced += 1
        else:
            s.skipped += 1
    return s


def verify_report_dict(
    report: dict,
    config: Optional[DynamicConfig] = None,
    *,
    cwes: Optional[set[str]] = None,
) -> dict:
    """Enrich an existing JSON scan report dict with dynamic PoC verification results."""
    cfg = config or DynamicConfig()
    memo: dict[tuple, dict] = {}
    out = dict(report)
    findings = []
    dyn_items: list[dict] = []

    for raw in report.get("findings") or []:
        f = dict(raw)
        cwe = f.get("cwe", "CWE-88")
        if cwes is not None and cwe not in cwes:
            continue
        binary = f.get("binary", "")
        subcommand = f.get("subcommand")
        opts = list(f.get("dangerous_options") or [])
        pkey = _probe_cache_key(cwe, binary, subcommand, opts, cfg)
        if pkey not in memo:
            memo[pkey] = _dispatch_probe(
                cwe=cwe,
                binary=binary,
                subcommand=subcommand,
                dangerous_options=opts,
                cfg=cfg,
            )
        dyn = dict(memo[pkey])
        f["dynamic"] = dyn
        if cfg.boost_confidence and dyn.get("status") == "confirmed":
            if f.get("confidence") == "medium":
                f["confidence"] = "high"
        dyn_items.append(dyn)
        findings.append(f)

    out["findings"] = findings
    out["finding_count"] = len(findings)
    out["dynamic_summary"] = summarize_dynamic(dyn_items).to_dict()
    return out
