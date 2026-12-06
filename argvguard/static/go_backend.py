"""Go backend: runs the stdlib go/ast extractor and adapts its JSON to Candidates.

The Go side (goext/) uses only the Go standard library (go/parser, go/ast) with
zero external dependencies. It performs two-pass package-aware analysis (MCP
tool discovery, struct tags, exec wrappers, guard helpers, reachability, and
multi-CWE sink extraction) and emits Candidate JSON identical to tsjs_backend.

Requires either a prebuilt `goext/argv-guard-go` binary or `go` on PATH; if
neither is available, Go files are skipped with a clear error on ScanResult.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool, WrapperPolicy
from .base import Candidate, ScanResult


def _find_goext_dir() -> Path:
    """Locate goext/ in both the source tree and an installed wheel."""
    here = Path(__file__).resolve()
    for base in (here.parents[2], here.parents[1]):
        cand = base / "goext"
        if (cand / "main.go").exists() or (cand / "argv-guard-go").exists():
            return cand
    return here.parents[2] / "goext"


_GOEXT_DIR = _find_goext_dir()


@lru_cache(maxsize=1)
def go_available() -> Optional[str]:
    prebuilt = _GOEXT_DIR / ("argv-guard-go.exe" if os.name == "nt" else "argv-guard-go")
    if prebuilt.is_file() and os.access(prebuilt, os.X_OK):
        return str(prebuilt)
    return shutil.which("go")


def _source_hash(goext_dir: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(goext_dir.glob("*.go")):
        h.update(p.name.encode("utf-8"))
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\n")
    gomod = goext_dir / "go.mod"
    if gomod.is_file():
        h.update(gomod.read_bytes())
    return h.hexdigest()[:16]


@lru_cache(maxsize=1)
def _ensure_binary() -> tuple[Optional[Path], Optional[str]]:
    """Return path to executable Go extractor binary, compiling once into tempdir if needed."""
    exe_name = "argv-guard-go.exe" if os.name == "nt" else "argv-guard-go"
    prebuilt = _GOEXT_DIR / exe_name
    if prebuilt.is_file() and os.access(prebuilt, os.X_OK):
        return prebuilt, None

    if not (_GOEXT_DIR / "main.go").exists():
        return None, f"Go extractor source missing: {_GOEXT_DIR}"

    go_bin = shutil.which("go")
    if not go_bin:
        return None, "Go toolchain not found on PATH"

    src_hash = _source_hash(_GOEXT_DIR)
    cache_root = Path(tempfile.gettempdir()) / "argv-guard-goext"
    cache_root.mkdir(parents=True, exist_ok=True)
    ext = ".exe" if os.name == "nt" else ""
    target = cache_root / f"argv-guard-go-{src_hash}{ext}"
    if target.is_file() and os.access(target, os.X_OK):
        return target, None

    tmp_out = cache_root / f"argv-guard-go-{src_hash}-{os.getpid()}{ext}"
    try:
        proc = subprocess.run(
            [go_bin, "build", "-o", str(tmp_out), "."],
            cwd=str(_GOEXT_DIR),
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"failed to compile Go extractor: {e}"
    if proc.returncode != 0:
        tmp_out.unlink(missing_ok=True)
        return None, f"go build failed ({proc.returncode}): {proc.stderr.strip()[:200]}"
    try:
        os.replace(tmp_out, target)
    except OSError:
        if target.is_file():
            tmp_out.unlink(missing_ok=True)
        else:
            return tmp_out, None
    return target, None


def _role(v: str) -> Role:
    try:
        return Role(v)
    except ValueError:
        return Role.UNKNOWN


def _policy_from_json(d: Optional[dict]) -> Optional[WrapperPolicy]:
    if not d:
        return None
    return WrapperPolicy(
        name=d.get("name", "<wrapper>"),
        kind=d.get("kind", "unknown"),
        flags=set(d.get("flags", [])),
        short=set(d.get("short", [])),
        detail=d.get("detail", ""),
    )


def _candidate_from_json(d: dict) -> Candidate:
    s = d["site"]
    argv = [
        ArgvElem(
            index=e["index"],
            is_literal=e["is_literal"],
            literal_value=e.get("literal_value"),
            tainted=e.get("tainted", False),
            source_param=e.get("source_param"),
            role=_role(e.get("role", "unknown")),
            src=e.get("src", ""),
        )
        for e in s["argv"]
    ]
    site = ExecSite(
        kind=s["kind"],
        binary=s.get("binary"),
        binary_dynamic=s.get("binary_dynamic", False),
        argv=argv,
        file=s["file"],
        line=s["line"],
    )
    t = d["tool"]
    tool = Tool(
        name=t["name"],
        params=t.get("params", []),
        is_mcp_tool=t.get("is_mcp_tool", False),
        file=t["file"],
        line=t["line"],
        tool_reachable=t.get("tool_reachable", False),
        reach_grade=t.get("reach_grade", ""),
        reach_chain=t.get("reach_chain", []),
    )
    mitig = [
        Mitigation(
            kind=m["kind"],
            detail=m.get("detail", ""),
            param=m.get("param"),
            line=m.get("line"),
        )
        for m in d.get("mitigations", [])
    ]
    return Candidate(
        tool=tool,
        site=site,
        subcommand=d.get("subcommand"),
        subcommand_index=d.get("subcommand_index"),
        mitigations=mitig,
        constrained_params=set(d.get("constrained_params", [])),
        wrapper=_policy_from_json(d.get("via_wrapper")),
        cwe=d.get("cwe", "CWE-88"),
    )


def scan_files(paths: list[Path], timeout: int = 120) -> list[tuple[Path, ScanResult]]:
    """Batch-scan Go files with package-aware analysis in one extractor invocation."""
    if not paths:
        return []
    binary, err = _ensure_binary()
    if err or binary is None:
        return [(p, ScanResult(error=err or "Go extractor unavailable")) for p in paths]

    resolved = [str(p.resolve()) for p in paths]
    payload = json.dumps({"files": resolved})
    try:
        proc = subprocess.run(
            [str(binary), "--stdin"],
            input=payload,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        msg = f"Go extractor failed to run: {e}"
        return [(p, ScanResult(error=msg)) for p in paths]

    if proc.returncode != 0:
        msg = f"Go extractor exit {proc.returncode}: {proc.stderr.strip()[:200]}"
        return [(p, ScanResult(error=msg)) for p in paths]

    if not proc.stdout.strip():
        return [(p, ScanResult(error="Go extractor produced no output")) for p in paths]

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        return [(p, ScanResult(error=f"bad Go extractor JSON: {e}")) for p in paths]

    files_map = data.get("files", {})
    out: list[tuple[Path, ScanResult]] = []
    for orig, res_path in zip(paths, resolved):
        entry = files_map.get(res_path)
        if entry is None:
            out.append((orig, ScanResult(error="file missing from Go extractor output")))
            continue
        file_err = entry.get("error") or None
        cands = [_candidate_from_json(c) for c in entry.get("candidates", [])]
        out.append((orig, ScanResult(candidates=cands, error=file_err)))
    return out


def scan_file(path: Path, timeout: int = 60) -> ScanResult:
    """Scan a single Go source file."""
    results = scan_files([path], timeout=timeout)
    return results[0][1] if results else ScanResult()
