"""Dynamic / PoC verification harness for argv-guard findings.

Executes safe, deterministic canary probes inside an isolated temporary sandbox
(local tmpdir with scrubbed env, or optional Docker container with --network=none)
to confirm exploitability and populate `Finding.evidence.dynamic`.
"""
from __future__ import annotations

from .harness import (
    DynamicConfig,
    DynamicSummary,
    finding_key,
    summarize_dynamic,
    verify_finding,
    verify_findings,
    verify_report_dict,
)

__all__ = [
    "DynamicConfig",
    "DynamicSummary",
    "finding_key",
    "summarize_dynamic",
    "verify_finding",
    "verify_findings",
    "verify_report_dict",
]
