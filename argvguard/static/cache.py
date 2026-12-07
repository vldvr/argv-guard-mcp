"""Content-addressed JSON cache for static scan candidates.

Caches per-language (`py` / `tsjs`) Candidate lists keyed by:
  - engine fingerprint (SHA-256 of analyzer + KB source files)
  - root path + sorted (relative_path, content_sha256) of all scanned files

Pure JSON serialization (no pickle) so cache files are safe and portable.
Invalidates automatically whenever any scanned file, analyzer module, or KB
entry changes.
"""
from __future__ import annotations

import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool, WrapperPolicy
from .base import Candidate
from . import treesitter_ext

_CACHE_SCHEMA_VERSION = 2


@lru_cache(maxsize=1)
def engine_fingerprint() -> str:
    """Hash analyzer implementation files and KB data so code/KB edits bust cache."""
    pkg_root = Path(__file__).resolve().parents[1]  # argvguard/
    repo_root = pkg_root.parent
    h = hashlib.sha256()
    h.update(f"schema:{_CACHE_SCHEMA_VERSION}\n".encode())
    watched = [
        pkg_root / "static" / "python_backend.py",
        pkg_root / "static" / "python_reach.py",
        pkg_root / "static" / "python_q3.py",
        pkg_root / "static" / "python_db.py",
        pkg_root / "static" / "python_transport.py",
        pkg_root / "static" / "tsjs_backend.py",
        pkg_root / "static" / "go_backend.py",
        pkg_root / "static" / "rust_backend.py",
        pkg_root / "static" / "csharp_backend.py",
        pkg_root / "static" / "java_backend.py",
        pkg_root / "static" / "treesitter_ext.py",
        pkg_root / "static" / "detect.py",
        repo_root / "tsjs" / "extract.bundle.cjs",
        repo_root / "tsjs" / "extract.js",
        repo_root / "tsjs" / "q3_extract.js",
    ]
    goext_dir = repo_root / "goext"
    if goext_dir.is_dir():
        watched.extend(sorted(goext_dir.glob("*.go")))
    kb_dir = pkg_root / "kb" / "data"
    if kb_dir.is_dir():
        watched.extend(sorted(kb_dir.glob("*.json")))
    for p in watched:
        if p.is_file():
            h.update(p.name.encode("utf-8"))
            h.update(b"\0")
            h.update(p.read_bytes())
            h.update(b"\n")
    return h.hexdigest()[:24]


def files_fingerprint(lang: str, files: list[Path], root: Path) -> str:
    """Compute a deterministic content hash for a language's file set."""
    h = hashlib.sha256()
    pmode = treesitter_ext.get_parser_mode() if lang in ("rs", "cs", "jvm") else "default"
    h.update(f"{engine_fingerprint()}:{lang}:{pmode}:{root.resolve()}\n".encode("utf-8"))
    for p in sorted(files):
        try:
            rel = str(p.resolve().relative_to(root.resolve()))
        except (OSError, ValueError):
            rel = str(p)
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        try:
            h.update(p.read_bytes())
        except OSError:
            h.update(b"<unreadable>")
        h.update(b"\n")
    return h.hexdigest()


def _cand_to_dict(c: Candidate) -> dict:
    return {
        "tool": {
            "name": c.tool.name,
            "params": list(c.tool.params),
            "is_mcp_tool": c.tool.is_mcp_tool,
            "file": c.tool.file,
            "line": c.tool.line,
            "tool_reachable": c.tool.tool_reachable,
            "reach_grade": c.tool.reach_grade,
            "reach_chain": list(c.tool.reach_chain),
        },
        "site": {
            "kind": c.site.kind,
            "binary": c.site.binary,
            "binary_dynamic": c.site.binary_dynamic,
            "file": c.site.file,
            "line": c.site.line,
            "argv": [
                {
                    "index": e.index,
                    "is_literal": e.is_literal,
                    "literal_value": e.literal_value,
                    "tainted": e.tainted,
                    "source_param": e.source_param,
                    "role": e.role.value,
                    "src": e.src,
                }
                for e in c.site.argv
            ],
        },
        "subcommand": c.subcommand,
        "subcommand_index": c.subcommand_index,
        "mitigations": [
            {"kind": m.kind, "detail": m.detail, "param": m.param, "line": m.line}
            for m in c.mitigations
        ],
        "constrained_params": sorted(c.constrained_params),
        "cwe": c.cwe,
        "wrapper": (
            {
                "name": c.wrapper.name,
                "kind": c.wrapper.kind,
                "flags": sorted(c.wrapper.flags),
                "short": sorted(c.wrapper.short),
                "detail": c.wrapper.detail,
            }
            if c.wrapper is not None
            else None
        ),
    }


def _cand_from_dict(d: dict) -> Candidate:
    t = d["tool"]
    tool = Tool(
        name=t["name"],
        params=list(t.get("params", [])),
        is_mcp_tool=bool(t.get("is_mcp_tool", False)),
        file=t["file"],
        line=int(t["line"]),
        tool_reachable=bool(t.get("tool_reachable", False)),
        reach_grade=t.get("reach_grade", ""),
        reach_chain=list(t.get("reach_chain", [])),
    )
    s = d["site"]
    argv = [
        ArgvElem(
            index=int(e["index"]),
            is_literal=bool(e["is_literal"]),
            literal_value=e.get("literal_value"),
            tainted=bool(e.get("tainted", False)),
            source_param=e.get("source_param"),
            role=Role(e.get("role", "unknown")),
            src=e.get("src", ""),
        )
        for e in s["argv"]
    ]
    site = ExecSite(
        kind=s["kind"],
        binary=s.get("binary"),
        binary_dynamic=bool(s.get("binary_dynamic", False)),
        argv=argv,
        file=s["file"],
        line=int(s["line"]),
    )
    mitigs = [
        Mitigation(
            kind=m["kind"],
            detail=m.get("detail", ""),
            param=m.get("param"),
            line=m.get("line"),
        )
        for m in d.get("mitigations", [])
    ]
    w = d.get("wrapper")
    wrapper = (
        WrapperPolicy(
            name=w["name"],
            kind=w["kind"],
            flags=set(w.get("flags", [])),
            short=set(w.get("short", [])),
            detail=w.get("detail", ""),
        )
        if w is not None
        else None
    )
    return Candidate(
        tool=tool,
        site=site,
        subcommand=d.get("subcommand"),
        subcommand_index=d.get("subcommand_index"),
        mitigations=mitigs,
        constrained_params=set(d.get("constrained_params", [])),
        wrapper=wrapper,
        cwe=d.get("cwe", "CWE-88"),
    )


def resolve_cache_dir(cache_dir: Optional[Path], no_cache: bool = False) -> Optional[Path]:
    """Resolve effective cache directory from explicit flag or ARGV_GUARD_CACHE_DIR env."""
    if no_cache:
        return None
    if cache_dir is not None:
        return Path(cache_dir)
    env_val = os.environ.get("ARGV_GUARD_CACHE_DIR", "").strip()
    return Path(env_val) if env_val else None


def load_cached(cache_dir: Path, key: str) -> Optional[tuple[list[Candidate], int, int, list[str]]]:
    """Return (candidates, analyzed, failed, warnings) on cache hit, else None."""
    path = cache_dir / f"{key}.json"
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if raw.get("schema") != _CACHE_SCHEMA_VERSION:
            return None
        cands = [_cand_from_dict(c) for c in raw["candidates"]]
        return cands, int(raw["analyzed"]), int(raw["failed"]), list(raw.get("warnings", []))
    except (OSError, KeyError, ValueError, TypeError):
        return None


def save_cached(
    cache_dir: Path,
    key: str,
    candidates: list[Candidate],
    analyzed: int,
    failed: int,
    warnings: list[str],
) -> None:
    """Atomically persist scan candidates into `cache_dir`."""
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": _CACHE_SCHEMA_VERSION,
            "candidates": [_cand_to_dict(c) for c in candidates],
            "analyzed": analyzed,
            "failed": failed,
            "warnings": warnings,
        }
        tmp = cache_dir / f".{key}.{os.getpid()}.tmp"
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        tmp.replace(cache_dir / f"{key}.json")
    except OSError:
        # Cache write errors must never break a scan
        pass
