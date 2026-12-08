"""Shared types for static backends."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Optional
import ast

from ..model import ExecSite, Mitigation, Tool, WrapperPolicy

_SOURCE_LINES_CACHE: "OrderedDict[tuple[int, int, str], list[str]]" = OrderedDict()
_SOURCE_LINES_MAX = 16


def _cached_source_lines(source: str) -> list[str]:
    key = (id(source), len(source), source[:32])
    lines = _SOURCE_LINES_CACHE.get(key)
    if lines is not None:
        _SOURCE_LINES_CACHE.move_to_end(key)
        return lines
    lines = source.splitlines()
    _SOURCE_LINES_CACHE[key] = lines
    if len(_SOURCE_LINES_CACHE) > _SOURCE_LINES_MAX:
        _SOURCE_LINES_CACHE.popitem(last=False)
    return lines


def fast_source_segment(source: str, node: ast.AST) -> str:
    """O(1)-amortized replacement for `ast.get_source_segment(source, node)`.

    Stdlib `ast.get_source_segment` splits the entire source file on every call,
    which becomes quadratic on large (>1 MB) Python modules.
    """
    lineno = getattr(node, "lineno", None)
    end_lineno = getattr(node, "end_lineno", None)
    col = getattr(node, "col_offset", None)
    end_col = getattr(node, "end_col_offset", None)
    if lineno is None or end_lineno is None or col is None or end_col is None:
        return ""
    lines = _cached_source_lines(source)
    if lineno < 1 or end_lineno > len(lines) or lineno > end_lineno:
        return ""
    if lineno == end_lineno:
        line_bytes = lines[lineno - 1].encode("utf-8")
        return line_bytes[col:end_col].decode("utf-8", errors="replace")
    first = lines[lineno - 1].encode("utf-8")[col:].decode("utf-8", errors="replace")
    last = lines[end_lineno - 1].encode("utf-8")[:end_col].decode("utf-8", errors="replace")
    if end_lineno == lineno + 1:
        return first + "\n" + last
    return "\n".join([first, *lines[lineno : end_lineno - 1], last])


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
