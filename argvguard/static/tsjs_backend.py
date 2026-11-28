"""TS/JS backend: runs the Node/@babel extractor and adapts its JSON to Candidates.

The Node side (tsjs/extract.js) does parsing, taint and mitigation collection and
emits argv-guard Candidate JSON. This module just shells out and rebuilds the Python
dataclasses so detect.py + the KB produce findings exactly as for Python code.
Requires Node.js on PATH; if absent, TS/JS files are skipped with a warning.
"""
from __future__ import annotations

import json
import os.path
import shutil
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Optional

from ..model import ArgvElem, ExecSite, Mitigation, Role, Tool, WrapperPolicy
from .base import Candidate, ScanResult

def _find_extractor() -> Path:
    """Locate tsjs/extract.js in both the source tree and an installed wheel.

    Source checkout:  <repo>/argvguard/static/ -> parents[2] == <repo>, so
                      <repo>/tsjs/extract.js.
    Installed wheel:  the tsjs/ assets are force-included at the top level, so
                      they land beside the argvguard/ package in site-packages;
                      parents[2] is that site-packages dir -> site-packages/tsjs/.
    parents[2] covers both, but we also try parents[1] as a fallback for any
    layout that nests the package one level deeper.
    """
    here = Path(__file__).resolve()
    for base in (here.parents[2], here.parents[1]):
        cand = base / "tsjs" / "extract.js"
        if cand.exists():
            return cand
    # Nothing on disk: return the primary path for a clear "missing" message.
    return here.parents[2] / "tsjs" / "extract.js"


_EXTRACTOR = _find_extractor()

# weaker (less coverage claimed) wins a name collision, so a wrapper that
# validates in one file never masks an unvalidated one of the same name.
_POLICY_WEAKNESS = {"passthrough": 0, "unknown": 1, "allowlist": 2, "denylist": 3, "deny_dash": 4}


@lru_cache(maxsize=1)
def node_available() -> Optional[str]:
    return shutil.which("node")


def _role(v: str) -> Role:
    try:
        return Role(v)
    except ValueError:
        return Role.UNKNOWN


def _policy_from_json(d: Optional[dict]) -> Optional[WrapperPolicy]:
    if not d:
        return None
    return WrapperPolicy(
        name=d.get("name", "<wrapper>"), kind=d.get("kind", "unknown"),
        flags=set(d.get("flags", [])), short=set(d.get("short", [])),
        detail=d.get("detail", ""),
    )


def _candidate_from_json(d: dict) -> Candidate:
    s = d["site"]
    argv = [
        ArgvElem(
            index=e["index"], is_literal=e["is_literal"], literal_value=e.get("literal_value"),
            tainted=e.get("tainted", False), source_param=e.get("source_param"),
            role=_role(e.get("role", "unknown")), src=e.get("src", ""),
        )
        for e in s["argv"]
    ]
    site = ExecSite(
        kind=s["kind"], binary=s.get("binary"), binary_dynamic=s.get("binary_dynamic", False),
        argv=argv, file=s["file"], line=s["line"],
    )
    t = d["tool"]
    tool = Tool(name=t["name"], params=t.get("params", []),
                is_mcp_tool=t.get("is_mcp_tool", False), file=t["file"], line=t["line"],
                tool_reachable=t.get("tool_reachable", False),
                reach_grade=t.get("reach_grade", ""),
                reach_chain=t.get("reach_chain", []))
    mitig = [Mitigation(kind=m["kind"], detail=m.get("detail", ""), param=m.get("param"))
             for m in d.get("mitigations", [])]
    return Candidate(
        tool=tool, site=site, subcommand=d.get("subcommand"),
        subcommand_index=d.get("subcommand_index"),
        mitigations=mitig, constrained_params=set(d.get("constrained_params", [])),
        wrapper=_policy_from_json(d.get("via_wrapper")),
    )


def _run_extractor(args: list[str]) -> tuple[Optional[dict], Optional[str]]:
    node = node_available()
    if not node:
        return None, "Node.js not found on PATH"
    if not _EXTRACTOR.exists():
        return None, f"extractor missing: {_EXTRACTOR}"
    if not (_EXTRACTOR.parent / "node_modules").exists():
        return None, "tsjs/node_modules missing (run `npm install` in tsjs/)"
    try:
        proc = subprocess.run(
            [node, str(_EXTRACTOR), *args],
            capture_output=True, text=True, timeout=60,
            cwd=str(_EXTRACTOR.parent),  # so require() resolves node_modules
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"extractor failed to run: {e}"
    if proc.returncode != 0:
        return None, f"extractor exit {proc.returncode}: {proc.stderr.strip()[:200]}"
    if not proc.stdout.strip():
        return None, "extractor produced no output"
    try:
        return json.loads(proc.stdout), None
    except json.JSONDecodeError as e:
        return None, f"bad extractor JSON: {e}"


_RAW_SINK_NAMES = {"execFile", "execFileSync", "spawn", "spawnSync", "execa", "execaSync"}


def _compose_policies(policies: list[dict]) -> dict:
    """Combine the argv policies along a wrapper chain (mirrors extract.js)."""
    ps = [p for p in policies if p]
    if not ps:
        return {"kind": "passthrough", "flags": [], "short": [], "detail": "no argv validation"}
    if any(p.get("kind") == "unknown" for p in ps):
        return {"kind": "unknown", "flags": [], "short": [], "detail": "guard present, policy unreadable"}
    real = [p for p in ps if p.get("kind") != "passthrough"]
    if not real:
        return {"kind": "passthrough", "flags": [], "short": [], "detail": "no argv validation"}
    if len(real) == 1 and real[0].get("kind") == "allowlist":
        return dict(real[0])
    if any(p.get("kind") == "allowlist" for p in real):
        return {"kind": "unknown", "flags": [], "short": [], "detail": "allowlist combined with another policy"}
    if all(p.get("kind") == "deny_dash" for p in real):
        return {"kind": "deny_dash", "flags": [], "short": [], "detail": "rejects any token starting with '-'"}
    flags, short = set(), set()
    for p in real:
        flags |= set(p.get("flags", []))
        short |= set(p.get("short", []))
    return {"kind": "denylist", "flags": sorted(flags), "short": sorted(short), "detail": "flag-name denylist"}


def _weaker_policy(pa: dict, pb: dict) -> dict:
    """The policy that clears FEWER findings (the safe choice on a name collision).
    Lower-ranked kind wins; between two same-kind sets, a denylist takes the
    intersection (covers fewer flags), an allowlist the union (allows more)."""
    ra, rb = _POLICY_WEAKNESS.get(pa.get("kind"), 1), _POLICY_WEAKNESS.get(pb.get("kind"), 1)
    if ra != rb:
        return pa if ra < rb else pb
    # same kind but bound to DIFFERENT parameter indices in different definitions:
    # the name cannot be reliably bound to one argv param, so it is unreadable
    # (finding #1/#2). Policies with no testsParam (composed wrapper policies)
    # compare equal here and are unaffected.
    if pa.get("testsParam") != pb.get("testsParam"):
        return {"kind": "unknown", "flags": [], "short": [], "testsParam": None}
    if pa.get("kind") == "denylist":
        pol = dict(pa)
        pol["flags"] = sorted(set(pa.get("flags", [])) & set(pb.get("flags", [])))
        pol["short"] = sorted(set(pa.get("short", [])) & set(pb.get("short", [])))
        return pol
    if pa.get("kind") == "allowlist":
        pol = dict(pa)
        pol["flags"] = sorted(set(pa.get("flags", [])) | set(pb.get("flags", [])))
        pol["short"] = sorted(set(pa.get("short", [])) | set(pb.get("short", [])))
        return pol
    return pa


def _weaker(a: dict, b: dict) -> dict:
    """`_weaker_policy` lifted to a resolved wrapper entry ({'policy': ...})."""
    return {**a, "policy": _weaker_policy(a["policy"], b["policy"])}


def _resolve_spec(from_file: str, spec: str, def_files: set[str]) -> Optional[str]:
    """Resolve a relative import specifier to a known definition file.

    Bare specifiers (node_modules) are external -> None. TS compiles to `.js`, so
    an `import ... from './x.js'` really points at `./x.ts`; we try the TS variants
    and index files, and accept only a path we actually collected defs for."""
    if not spec.startswith("."):
        return None
    stem = os.path.normpath(Path(from_file).parent / spec)
    stems = [stem]
    for ext in (".js", ".jsx", ".mjs", ".cjs"):
        if stem.endswith(ext):
            stems.append(stem[: -len(ext)])
    for s in stems:
        for ext in (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ""):
            if s + ext in def_files:
                return s + ext
        for idx in ("/index.ts", "/index.tsx", "/index.js"):
            if s + idx in def_files:
                return s + idx
    return None


def _compute_reachability(reach_by_file: list[dict]) -> dict:
    """Cross-file tool-reachability closure.

    Input: each file's {fnDefs, fnEdges, imports, entries} from `--collect`.
    Output: {file: {fnName: {"reachable": True, "grade": ..., "chain": [...]}}}.

    An edge is resolved ONLY to a same-file definition or an imported binding;
    a name-only match is dropped (it would tag every same-named function in a
    monorepo). The chain grade is 'resolved' when every edge on it passes a
    non-literal argument, else 'ambiguous' (data may not flow) — only 'resolved'
    chains raise confidence in detect.py."""
    defs: dict[tuple[str, str], None] = {}
    edges: dict[tuple[str, str], list[dict]] = {}
    imports: dict[str, dict[str, str]] = {}
    entries: list[dict] = []
    def_files: set[str] = set()
    for r in reach_by_file:
        f = r.get("file")
        if not f:
            continue
        def_files.add(f)
        imports[f] = r.get("imports", {}) or {}
        for d in r.get("fnDefs", []) or []:
            defs[(f, d["name"])] = None
        for name, es in (r.get("fnEdges", {}) or {}).items():
            edges[(f, name)] = es
        for e in r.get("entries", []) or []:
            entries.append({**e, "file": f})

    def resolve(from_file: str, callee: str) -> Optional[tuple[str, str]]:
        if (from_file, callee) in defs:
            return (from_file, callee)
        spec = imports.get(from_file, {}).get(callee)
        if spec:
            tgt = _resolve_spec(from_file, spec, def_files)
            if tgt and (tgt, callee) in defs:
                return (tgt, callee)
        return None  # name-only match deliberately dropped

    # best-grade-wins over a worklist ('resolved' beats 'ambiguous'); chain is the
    # path taken when the node was first reached at its best grade.
    best: dict[tuple[str, str], dict] = {}
    work: list[tuple[tuple[str, str], str, list[str]]] = []
    for e in entries:
        label = e["root"] if e.get("named") else _entry_label(e["root"])
        for edge in e.get("edges", []):
            tgt = resolve(e["file"], edge["callee"])
            if tgt is None:
                continue
            grade = "resolved" if edge.get("nonLiteral") else "ambiguous"
            work.append((tgt, grade, [label, tgt[1]]))

    while work:
        node, grade, chain = work.pop()
        prev = best.get(node)
        if prev and not (grade == "resolved" and prev["grade"] != "resolved"):
            continue  # already reached at an equal-or-better grade
        best[node] = {"reachable": True, "grade": grade, "chain": chain}
        for edge in edges.get(node, []):
            tgt = resolve(node[0], edge["callee"])
            if tgt is None or tgt == node:
                continue
            ngrade = "resolved" if (grade == "resolved" and edge.get("nonLiteral")) else "ambiguous"
            work.append((tgt, ngrade, chain + [tgt[1]]))

    out: dict[str, dict] = {}
    for (f, name), info in best.items():
        out.setdefault(f, {})[name] = info
    return out


def _entry_label(root: str) -> str:
    """A short, stable chain label for an anonymous tool entry point."""
    if "#calltool" in root:
        return "CallTool dispatch"
    if "#reg" in root:
        return "tool registration"
    return "tool entry"


def collect_registry(paths: list[Path]) -> dict:
    """Pass 1: discover project-local exec wrappers AND argv guards across files.

    Returns {"wrappers": {name: {binIdx, argvIdx, policy}}, "guards": {name: policy},
    "errors": n}. A wrapper that forwards to ANOTHER wrapper is resolved
    transitively; only chains reaching a real child_process sink are kept. When a
    name has several definitions, EACH is resolved to its effective policy and the
    WEAKEST is kept, so a validated copy never masks an unvalidated one. `errors`
    counts files whose collect pass failed (a lost wrapper could hide a sink).
    """
    raw: dict[str, list[dict]] = {}   # name -> [ {binIdx, argvIdx, forwards, ownPolicy}, ... ]
    guards: dict[str, dict] = {}
    reach_by_file: list[dict] = []
    fixed_by_file: dict[str, dict] = {}
    errors = 0
    for p in paths:
        data, err = _run_extractor([str(p.resolve()), "--collect"])
        if data is None or data.get("error"):
            errors += 1
            continue
        for name, w in (data.get("wrappers") or {}).items():
            raw.setdefault(name, []).append(w)
        for name, g in (data.get("guards") or {}).items():
            # weakest-wins on a name collision, exactly like wrappers: a validated
            # guard copy must never mask an unvalidated one of the same name.
            guards[name] = _weaker_policy(guards[name], g) if name in guards else g
        if data.get("reach"):
            reach_by_file.append(data["reach"])
        if data.get("fixedWrappers"):
            fixed_by_file[str(p.resolve())] = data["fixedWrappers"]

    memo: dict[str, Optional[dict]] = {}

    def eff_of_def(name: str, defn: dict, stack: frozenset) -> Optional[dict]:
        own = defn.get("ownPolicy") or {}
        forwards = sorted(defn.get("forwards", []), key=lambda f: 0 if f.get("rawSink") else 1)
        for f in forwards:
            if f.get("rawSink"):
                return {"binIdx": f.get("binIdx", 0), "argvIdx": f.get("argvIdx", 1),
                        "policy": _compose_policies([own])}
            ft = f.get("forwardsTo")
            if ft in raw and ft not in stack:
                sub = weakest(ft, stack | {name})
                if sub is not None:
                    return {"binIdx": f.get("binIdx", 0), "argvIdx": f.get("argvIdx", 1),
                            "policy": _compose_policies([own, sub["policy"]])}
        return None  # no forward reaches a raw child_process sink

    def weakest(name: str, stack: frozenset) -> Optional[dict]:
        if name in memo:
            return memo[name]
        if name in stack:
            return None
        memo[name] = None  # cycle guard
        cands = [e for e in (eff_of_def(name, d, stack | {name}) for d in raw.get(name, [])) if e]
        if not cands:
            return None
        res = cands[0]
        for c in cands[1:]:
            res = _weaker(res, c)
        res["policy"]["name"] = name
        memo[name] = res
        return res

    wrappers = {}
    for name in raw:
        r = weakest(name, frozenset())
        if r is not None:
            wrappers[name] = r
    reachable = _compute_reachability(reach_by_file)
    fixed_wrappers = {}
    fixed_files = set(fixed_by_file)
    for file, summary in fixed_by_file.items():
        local = dict(summary["local"])
        for binding in summary["imports"]:
            target = _resolve_spec(file, binding["spec"], fixed_files)
            if target is not None:
                wrapper = fixed_by_file[target]["exported"].get(binding["name"])
                if wrapper is not None:
                    local[binding["offset"]] = wrapper
        if local:
            fixed_wrappers[file] = local
    return {"wrappers": wrappers, "guards": guards, "errors": errors,
            "reachable": reachable, "fixed_wrappers": fixed_wrappers}


# back-compat alias (older callers)
def collect_wrappers(paths: list[Path]) -> dict[str, dict]:
    return collect_registry(paths)["wrappers"]


def scan_file(path: Path, registry: Optional[dict] = None) -> ScanResult:
    """Scan one TS/JS file. If `registry` is None, wrappers/guards defined in this
    same file are auto-discovered first (so a self-contained fixture works); for a
    project scan the caller passes the merged registry from collect_registry()."""
    args = [str(path.resolve())]
    tmps: list[str] = []
    reg = registry if registry is not None else collect_registry([path])
    wrappers = reg.get("wrappers") or {}
    guards = reg.get("guards") or {}
    reach_map = (reg.get("reachable") or {}).get(str(path.resolve()), {})
    fixed_wrappers = (reg.get("fixed_wrappers") or {}).get(str(path.resolve()), {})
    try:
        for flag, config in (("--wrappers", wrappers), ("--guards", guards),
                             ("--tool-reachable", reach_map), ("--fixed-wrappers", fixed_wrappers)):
            if config:
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
                    tmps.append(tmp.name)
                    json.dump(config, tmp)
                args.extend([flag, tmp.name])
        data, err = _run_extractor(args)
    finally:
        for t in tmps:
            Path(t).unlink(missing_ok=True)
    if data is None:
        return ScanResult([], err)
    if data.get("error"):
        return ScanResult([], f"parse error: {data['error'][:200]}")
    cands = [_candidate_from_json(c) for c in data.get("candidates", [])]
    fn_errors = data.get("fnErrors") or []
    err = f"{len(fn_errors)} function(s) not analyzed" if fn_errors else None
    return ScanResult(cands, err)
