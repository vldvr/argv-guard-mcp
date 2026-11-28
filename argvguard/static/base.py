"""Shared types for static backends."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..model import ExecSite, Mitigation, Tool, WrapperPolicy


@dataclass
class ScanResult:
    """Candidates plus whether analysis completed. error != None means the file
    could not be fully analyzed (parse failure, missing toolchain, extractor
    crash) — the caller must surface it, never silently treat it as 'clean'."""
    candidates: list["Candidate"] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class Candidate:
    """An exec site reached from a tool handler, with what the analyzer saw.

    detect.py turns a Candidate into a Finding (or discards it) using the KB.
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
