"""Shared types for static backends."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..model import ExecSite, Mitigation, Tool, WrapperPolicy


SUPPORTED_CWES: tuple[str, ...] = (
    "CWE-88",
    "CWE-78",
    "CWE-22",
    "CWE-918",
    "CWE-200",
    "CWE-209",
    "CWE-306",
    "CWE-346",
    "CWE-942",
    "CWE-89",
    "CWE-943",
    "CWE-74",
    "CWE-287",
    "CWE-863",
)


def normalize_cwes(raw: Optional[list[str] | set[str] | str]) -> Optional[set[str]]:
    """Parse CWE filter tokens ('CWE-88', '78', 'cwe-22,cwe-78') into canonical set.

    Returns None when no filter is specified (meaning all CWEs are enabled).
    Raises ValueError on unknown CWE identifiers.
    """
    if raw is None:
        return None
    items = [raw] if isinstance(raw, str) else list(raw)
    out: set[str] = set()
    for item in items:
        for tok in item.split(","):
            s = tok.strip().upper()
            if not s:
                continue
            if s.isdigit():
                s = f"CWE-{s}"
            elif not s.startswith("CWE-") and s.startswith("CWE"):
                s = "CWE-" + s[3:].lstrip("-")
            if s not in SUPPORTED_CWES:
                raise ValueError(
                    f"unsupported CWE '{tok.strip()}'; supported: {', '.join(SUPPORTED_CWES)}"
                )
            out.add(s)
    return out or None


@dataclass
class ScanResult:
    """Candidates plus whether analysis completed. error != None means the file
    could not be fully analyzed (parse failure, missing toolchain, extractor
    crash) — the caller must surface it, never silently treat it as 'clean'."""
    candidates: list["Candidate"] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class Candidate:
    """A security sink reached from a tool handler, with what the analyzer saw.

    detect.py turns a Candidate into a Finding (or discards it).
    """
    tool: Tool
    site: ExecSite
    subcommand: Optional[str]
    subcommand_index: Optional[int] = None
    mitigations: list[Mitigation] = field(default_factory=list)
    # params that carry a schema-level enum/Literal constraint (a mitigation)
    constrained_params: set[str] = field(default_factory=set)
    # set when this exec site is a call to a project-local exec wrapper whose
    # argv guard argv-guard was able (or unable) to read; applies to the whole argv
    wrapper: Optional[WrapperPolicy] = None
    # Threat class for this candidate (default CWE-88 for argument injection).
    cwe: str = "CWE-88"
    # Deployment scope ("server" | "sdk_library"); transport findings inside
    # SDK libraries are downgraded to low severity and do not fail --strict.
    scope: str = "server"
