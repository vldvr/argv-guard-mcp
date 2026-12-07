"""TS/JS backend: runs the Node/@babel extractor and adapts its JSON to Candidates.

The Node side (tsjs/extract.js) does parsing, taint and mitigation collection and
emits argv-guard Candidate JSON. This module just shells out and rebuilds the Python
dataclasses so detect.py + the KB produce findings exactly as for Python code.
Requires Node.js on PATH; if absent, TS/JS files are skipped with a warning.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import os.path
import shutil
import subprocess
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
        cwe=d.get("cwe", "CWE-88"),
    )


def _run_extractor(args: list[str], stdin_data: Optional[str] = None,
                   timeout: int = 60) -> tuple[Optional[dict], Optional[str]]:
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
            input=stdin_data,
            capture_output=True, text=True, timeout=timeout,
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


def _run_extractor_sharded(
    resolved: list[str],
    base_payload: dict,
    timeout: int,
    *,
    shard_threshold: int = 120,
) -> tuple[dict[str, dict], Optional[str], bool]:
    """Run Node `--batch` extractor, sharding large file lists across parallel workers."""
    n = len(resolved)
    workers = min(4, os.cpu_count() or 1)
    if n < shard_threshold or workers <= 1:
        payload = dict(base_payload)
        payload["files"] = resolved
        batch, err = _run_extractor(["--batch"], stdin_data=json.dumps(payload), timeout=timeout)
        if batch is None:
            return {}, err, False
        return (batch.get("results") or {}), None, True

    chunk_size = (n + workers - 1) // workers
    chunks = [resolved[i : i + chunk_size] for i in range(0, n, chunk_size)]

    def _run_chunk(files_chunk: list[str]):
        payload = dict(base_payload)
        payload["files"] = files_chunk
        return _run_extractor(["--batch"], stdin_data=json.dumps(payload), timeout=timeout)

    merged: dict[str, dict] = {}
    any_ok = False
    first_err: Optional[str] = None
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(chunks)) as ex:
        for batch, err in ex.map(_run_chunk, chunks):
            if batch is None:
                if first_err is None:
                    first_err = err
            else:
                any_ok = True
                merged.update(batch.get("results") or {})
    return merged, first_err, any_ok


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
    if not paths:
        return {"wrappers": {}, "guards": {}, "errors": 0,
                "reachable": {}, "fixed_wrappers": {},
                "guard_wrappers": {}, "argv_helpers": {}, "return_deps": {}}

    raw: dict[str, list[dict]] = {}   # name -> [ {binIdx, argvIdx, forwards, ownPolicy}, ... ]
    guards: dict[str, dict] = {}
    guard_calls_raw: dict[str, list[list[dict]]] = {}
    argv_helpers_raw: dict[str, list[dict]] = {}
    return_deps_raw: dict[str, list[list[int]]] = {}
    q3_helpers_raw: dict[str, list[dict]] = {}
    q3_calls_raw: dict[str, dict[int, list[set[str]]]] = {}
    reach_by_file: list[dict] = []
    fixed_by_file: dict[str, dict] = {}
    errors = 0
    resolved = [str(p.resolve()) for p in paths]
    batch_timeout = max(60, min(300, len(resolved) * 2))
    results, _err, ok = _run_extractor_sharded(
        resolved, {"mode": "collect"}, timeout=batch_timeout
    )
    if not ok:
        errors = len(resolved)
    for rpath in resolved:
        data = results.get(rpath)
        if data is None or data.get("error"):
            if ok:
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
            fixed_by_file[rpath] = data["fixedWrappers"]
        for name, calls in (data.get("guardCalls") or {}).items():
            guard_calls_raw.setdefault(name, []).append(calls)
        for name, helper in (data.get("argvHelpers") or {}).items():
            argv_helpers_raw.setdefault(name, []).append(helper)
        for name, deps in (data.get("returnDeps") or {}).items():
            return_deps_raw.setdefault(name, []).append(deps)
        q3_info = data.get("q3Info") or {}
        for name, h in (q3_info.get("helpers") or {}).items():
            q3_helpers_raw.setdefault(name, []).append(h)
        for c in (q3_info.get("calls") or []):
            callee = c.get("callee")
            if not callee:
                continue
            for idx, tags in enumerate(c.get("args") or []):
                q3_calls_raw.setdefault(callee, {}).setdefault(idx, []).append(set(tags or ()))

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
    # Transitive fixpoint for custom guard wrappers (e.g. assertOperandsNotFlagLike
    # calling assertNotFlagLike on params.name, params.chart, ...).
    # Seed from direct deny_dash guards; intersect on name collisions (weakest-wins).
    guarded_targets: dict[str, set[tuple[int, Optional[str]]]] = {}
    for name, g in guards.items():
        if g.get("kind") == "deny_dash" and g.get("testsParam") is not None:
            guarded_targets[name] = {(int(g["testsParam"]), None)}

    changed = True
    while changed:
        changed = False
        for name, call_lists in guard_calls_raw.items():
            if name in wrappers:
                continue
            per_def_sets = []
            for calls in call_lists:
                s: set[tuple[int, Optional[str]]] = set()
                for c in calls:
                    callee_targets = guarded_targets.get(c.get("callee"))
                    if not callee_targets:
                        continue
                    aidx = c.get("argIdx")
                    pidx = c.get("paramIdx")
                    prop = c.get("prop")
                    if (aidx, None) in callee_targets and pidx is not None:
                        s.add((int(pidx), prop))
                per_def_sets.append(s)
            if not per_def_sets:
                continue
            merged = set.intersection(*per_def_sets)
            if not merged:
                continue
            prev = guarded_targets.get(name, set())
            if not merged.issubset(prev):
                guarded_targets[name] = prev | merged
                changed = True

    guard_wrappers = {
        name: [{"paramIdx": p, "prop": prop} for p, prop in sorted(targets, key=lambda x: (x[0], x[1] or ""))]
        for name, targets in guarded_targets.items()
        if name not in guards and targets
    }

    # Merge argv-template helpers (drop on conflicting templates)
    argv_helpers = {}
    for name, defs in argv_helpers_raw.items():
        if not defs:
            continue
        first_json = json.dumps(defs[0], sort_keys=True)
        if all(json.dumps(d, sort_keys=True) == first_json for d in defs[1:]):
            argv_helpers[name] = defs[0]

    # Merge returnDeps (union on name collisions = fail-closed)
    return_deps = {}
    for name, dep_lists in return_deps_raw.items():
        if not dep_lists:
            continue
        merged_deps: set[int] = set()
        for dl in dep_lists:
            merged_deps.update(int(i) for i in dl)
        return_deps[name] = sorted(merged_deps)

    # Merge Q3 interprocedural helpers (intersect on name collisions = fail-closed)
    q3_helpers: dict[str, dict] = {}
    for name, defs in q3_helpers_raw.items():
        if not defs:
            continue
        is_redactor = all(bool(d.get("isRedactor")) for d in defs)
        guarded_out: dict[str, list[str]] = {}
        pred_out: dict[str, list[str]] = {}
        first_g = defs[0].get("guarded") or {}
        for idx, kinds in first_g.items():
            inter = set(kinds)
            for d in defs[1:]:
                inter &= set((d.get("guarded") or {}).get(idx) or ())
            if inter:
                guarded_out[idx] = sorted(inter)
        first_p = defs[0].get("predicate") or {}
        for idx, kinds in first_p.items():
            inter = set(kinds)
            for d in defs[1:]:
                inter &= set((d.get("predicate") or {}).get(idx) or ())
            if inter:
                pred_out[idx] = sorted(inter)
        if guarded_out or pred_out or is_redactor:
            q3_helpers[name] = {
                "params": defs[0].get("params") or [],
                "guarded": guarded_out,
                "predicate": pred_out,
                "isRedactor": is_redactor,
            }

    # Merge Q3 caller-safety guarantees (only safe if ALL resolved call sites are safe)
    q3_caller_safe: dict[str, dict[str, list[str]]] = {}
    for callee, by_idx in q3_calls_raw.items():
        safe_map: dict[str, list[str]] = {}
        for idx, tag_lists in by_idx.items():
            if not tag_lists:
                continue
            if all("const_arg" in tl for tl in tag_lists):
                safe_map[str(idx)] = ["const_arg"]
            else:
                non_const = [tl for tl in tag_lists if "const_arg" not in tl]
                if non_const and all(tl for tl in non_const):
                    inter = set.intersection(*non_const)
                    if inter:
                        safe_map[str(idx)] = sorted(inter)
        if safe_map:
            q3_caller_safe[callee] = safe_map

    return {"wrappers": wrappers, "guards": guards, "errors": errors,
            "reachable": reachable, "fixed_wrappers": fixed_wrappers,
            "guard_wrappers": guard_wrappers, "argv_helpers": argv_helpers,
            "return_deps": return_deps, "q3_helpers": q3_helpers,
            "q3_caller_safe": q3_caller_safe}


# back-compat alias (older callers)
def collect_wrappers(paths: list[Path]) -> dict[str, dict]:
    return collect_registry(paths)["wrappers"]


def _result_from_data(data: Optional[dict], err: Optional[str]) -> ScanResult:
    if data is None:
        return ScanResult([], err or "extractor returned no result")
    if data.get("error"):
        return ScanResult([], f"parse error: {data['error'][:200]}")
    cands = [_candidate_from_json(c) for c in data.get("candidates", [])]
    fn_errors = data.get("fnErrors") or []
    err_msg = f"{len(fn_errors)} function(s) not analyzed" if fn_errors else None
    return ScanResult(cands, err_msg)


def scan_files(paths: list[Path], registry: Optional[dict] = None):
    """Scan a list of TS/JS files in a single Node batch invocation."""
    if not paths:
        return
    reg = registry if registry is not None else collect_registry(paths)
    resolved = [str(p.resolve()) for p in paths]
    payload = {
        "mode": "analyze",
        "files": resolved,
        "wrappers": reg.get("wrappers") or {},
        "guards": reg.get("guards") or {},
        "guard_wrappers": reg.get("guard_wrappers") or {},
        "argv_helpers": reg.get("argv_helpers") or {},
        "return_deps": reg.get("return_deps") or {},
        "q3_helpers": reg.get("q3_helpers") or {},
        "q3_caller_safe": reg.get("q3_caller_safe") or {},
        "reachable": reg.get("reachable") or {},
        "fixed_wrappers": reg.get("fixed_wrappers") or {},
    }
    batch_timeout = max(60, min(300, len(resolved) * 2))
    results, err, ok = _run_extractor_sharded(
        resolved, payload, timeout=batch_timeout
    )
    for p, rpath in zip(paths, resolved):
        if not ok:
            yield p, ScanResult([], err)
        else:
            yield p, _result_from_data(results.get(rpath), err)


def scan_file(path: Path, registry: Optional[dict] = None) -> ScanResult:
    """Scan one TS/JS file. If `registry` is None, wrappers/guards defined in this
    same file are auto-discovered first (so a self-contained fixture works); for a
    project scan the caller passes the merged registry from collect_registry()."""
    return next(scan_files([path], registry=registry))[1]
