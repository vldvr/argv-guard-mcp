"""argv-guard command line entry point."""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
import os
import sys
from pathlib import Path

from . import __version__
from . import config as config_mod
from .dynamic import DynamicConfig, verify_findings, verify_report_dict
from .report import console
from .report import json_report
from .report import sarif_report
from .runtime import (
    HttpProxyConfig,
    PolicyError,
    ProxyConfig,
    load_policy,
    run_http_proxy,
    run_stdio_proxy,
)
from .static import audit_surface
from .static import cache as scan_cache
from .static import csharp_backend
from .static import detect
from .static import go_backend
from .static import java_backend
from .static import prompt_poison
from .static import rust_backend
from .static import schema_diff
from .static import scope as scope_mod
from .static import sql_guard
from .static import tsjs_backend
from .static.base import SUPPORTED_CWES, normalize_cwes
from .static.python_backend import scan_files as scan_python_files

_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", "dist", "build", "vendor", "_vendor", "target", "bin", "obj"}
_TEST_DIRS = {"tests", "test", "__tests__", "servertest", "testdata", "test-data", "__fixtures__"}
_ALL_EXT = frozenset({".py", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".cs", ".java", ".kt"})
_PY_EXT = {".py"}
_TS_EXT = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
_GO_EXT = {".go"}
_RS_EXT = {".rs"}
_CS_EXT = {".cs"}
_JVM_EXT = {".java", ".kt"}


def _is_test_file(rel_path: Path) -> bool:
    if any(part in _TEST_DIRS for part in rel_path.parts[:-1]):
        return True
    name = rel_path.name
    stem = rel_path.stem
    if rel_path.suffix in _PY_EXT:
        return name == "tests.py" or name.startswith("test_") or stem.endswith("_test")
    if rel_path.suffix in _TS_EXT:
        return stem.endswith(".test") or stem.endswith(".spec")
    if rel_path.suffix in _GO_EXT:
        return stem.endswith("_test")
    if rel_path.suffix in _RS_EXT:
        return stem.endswith("_test") or stem.endswith("_tests")
    if rel_path.suffix in _CS_EXT:
        return stem.endswith("Tests") or stem.endswith("Test")
    if rel_path.suffix in _JVM_EXT:
        return stem.endswith("Test") or stem.endswith("Tests") or stem.endswith("Spec")
    return False


def _iter_files(root: Path, include_tests: bool = False,
                ignore_paths: list[str] | None = None):
    if root.is_file():
        yield root
        return
    import os
    skip = _SKIP_DIRS if include_tests else (_SKIP_DIRS | _TEST_DIRS)
    root_str = str(root)
    for dirpath, dirnames, filenames in os.walk(root_str):
        # Prune skipped/test directories in-place so os.walk never descends into
        # .git, node_modules, target, vendor, or test trees.
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        for fname in sorted(filenames):
            dot = fname.rfind(".")
            if dot == -1 or fname[dot:] not in _ALL_EXT:
                continue
            p = Path(dirpath) / fname
            rel = p.relative_to(root)
            if not include_tests and _is_test_file(rel):
                continue
            if ignore_paths and config_mod.matches_ignore_path(rel, ignore_paths):
                continue
            yield p


def _is_reachable(cand) -> bool:
    return bool(cand.tool.is_mcp_tool or cand.tool.tool_reachable)


def _prepare_candidates(raw_cands, scan_root: Path, *, is_dir: bool,
                        include_examples: bool, root_is_sdk: bool):
    """Filter example transport candidates (when not include_examples) and tag SDK scope."""
    out = []
    for cand in raw_cands:
        if (
            is_dir
            and not include_examples
            and cand.cwe in scope_mod.TRANSPORT_SCOPE_CWES
            and scope_mod.is_example_path(cand.site.file, scan_root)
        ):
            continue
        sc = scope_mod.classify_scope(
            cand.site.file, scan_root, root_is_sdk=root_is_sdk, cwe=cand.cwe,
        )
        if cand.scope != sc:
            cand = replace(cand, scope=sc)
        out.append(cand)
    return out


def scan_tree(root: Path, warn=lambda m: None, include_tests: bool = False,
              reachable_only: bool = False, cache_dir: Path | None = None,
              no_cache: bool = False, cwes: set[str] | None = None,
              check_prompts: bool = False, include_examples: bool = False,
              ignore_paths: list[str] | None = None):
    """Scan a file or directory. Returns (findings, candidates, analyzed, failed).

    TS/JS is a two-pass project scan: pass 1 discovers project-local exec wrappers
    across every file, pass 2 scans each file knowing those wrappers (so a call
    through a custom wrapper is analyzed, not silently skipped). Python also
    links direct calls across modules for tool reachability.

    When `cache_dir` (or `ARGV_GUARD_CACHE_DIR`) is set, per-language Candidate
    lists are cached on disk keyed by content hashes of all scanned files + engine
    fingerprint.
    """
    files = list(_iter_files(root, include_tests=include_tests, ignore_paths=ignore_paths))
    py_files = [f for f in files if f.suffix in _PY_EXT]
    ts_files = [f for f in files if f.suffix in _TS_EXT]
    go_files = [f for f in files if f.suffix in _GO_EXT]
    rs_files = [f for f in files if f.suffix in _RS_EXT]
    cs_files = [f for f in files if f.suffix in _CS_EXT]
    jvm_files = [f for f in files if f.suffix in _JVM_EXT]
    eff_cache = scan_cache.resolve_cache_dir(cache_dir, no_cache=no_cache)
    scan_root = root.parent if root.is_file() else root
    is_dir = root.is_dir()
    root_is_sdk = scope_mod.detect_root_is_sdk(scan_root) if is_dir else False

    findings, candidates = [], []
    analyzed = failed = 0

    # --- Python ---
    if py_files:
        py_hit = None
        py_key = None
        if eff_cache is not None:
            py_key = scan_cache.files_fingerprint("py", py_files, scan_root)
            py_hit = scan_cache.load_cached(eff_cache, py_key)
        if py_hit is not None:
            py_cands, py_analyzed, py_failed, py_warns = py_hit
            for m in py_warns:
                warn(m)
        else:
            py_cands, py_warns = [], []
            py_analyzed = py_failed = 0
            for f, res in scan_python_files(py_files, scan_root):
                py_analyzed += 1
                if res.error:
                    py_failed += 1
                    msg = f"argv-guard: could not fully analyze {f}: {res.error}"
                    py_warns.append(msg)
                    warn(msg)
                py_cands.extend(res.candidates)
            if eff_cache is not None and py_key is not None:
                scan_cache.save_cached(eff_cache, py_key, py_cands, py_analyzed, py_failed, py_warns)
        analyzed += py_analyzed
        failed += py_failed
        py_cands = _prepare_candidates(
            py_cands, scan_root, is_dir=is_dir,
            include_examples=include_examples, root_is_sdk=root_is_sdk,
        )
        candidates.extend(py_cands)
        for cand in py_cands:
            if cwes is not None and cand.cwe not in cwes:
                continue
            if reachable_only and not _is_reachable(cand):
                continue
            findings.extend(detect.detect(cand))

    # --- TypeScript / JavaScript ---
    if ts_files:
        ts_hit = None
        ts_key = None
        if eff_cache is not None:
            ts_key = scan_cache.files_fingerprint("tsjs", ts_files, scan_root)
            ts_hit = scan_cache.load_cached(eff_cache, ts_key)
        if ts_hit is not None:
            ts_cands, ts_analyzed, ts_failed, ts_warns = ts_hit
            for m in ts_warns:
                warn(m)
        else:
            ts_cands, ts_warns = [], []
            ts_analyzed = ts_failed = 0
            registry = tsjs_backend.collect_registry(ts_files)
            collect_errs = registry.get("errors", 0) if registry else 0
            if collect_errs:
                ts_failed += collect_errs
                msg = (
                    f"argv-guard: wrapper/guard collect pass failed on {collect_errs} file(s) "
                    f"(a missed wrapper can hide a sink; results may be incomplete)"
                )
                ts_warns.append(msg)
                warn(msg)
            for f, res in tsjs_backend.scan_files(ts_files, registry=registry):
                ts_analyzed += 1
                if res.error:
                    ts_failed += 1
                    msg = f"argv-guard: could not fully analyze {f}: {res.error}"
                    ts_warns.append(msg)
                    warn(msg)
                ts_cands.extend(res.candidates)
            if eff_cache is not None and ts_key is not None:
                scan_cache.save_cached(eff_cache, ts_key, ts_cands, ts_analyzed, ts_failed, ts_warns)
        analyzed += ts_analyzed
        failed += ts_failed
        ts_cands = _prepare_candidates(
            ts_cands, scan_root, is_dir=is_dir,
            include_examples=include_examples, root_is_sdk=root_is_sdk,
        )
        candidates.extend(ts_cands)
        for cand in ts_cands:
            if cwes is not None and cand.cwe not in cwes:
                continue
            if reachable_only and not _is_reachable(cand):
                continue
            findings.extend(detect.detect(cand))

    # --- Go ---
    if go_files:
        go_hit = None
        go_key = None
        if eff_cache is not None:
            go_key = scan_cache.files_fingerprint("go", go_files, scan_root)
            go_hit = scan_cache.load_cached(eff_cache, go_key)
        if go_hit is not None:
            go_cands, go_analyzed, go_failed, go_warns = go_hit
            for m in go_warns:
                warn(m)
        else:
            go_cands, go_warns = [], []
            go_analyzed = go_failed = 0
            for f, res in go_backend.scan_files(go_files):
                go_analyzed += 1
                if res.error:
                    go_failed += 1
                    msg = f"argv-guard: could not fully analyze {f}: {res.error}"
                    go_warns.append(msg)
                    warn(msg)
                go_cands.extend(res.candidates)
            if eff_cache is not None and go_key is not None:
                scan_cache.save_cached(eff_cache, go_key, go_cands, go_analyzed, go_failed, go_warns)
        analyzed += go_analyzed
        failed += go_failed
        go_cands = _prepare_candidates(
            go_cands, scan_root, is_dir=is_dir,
            include_examples=include_examples, root_is_sdk=root_is_sdk,
        )
        candidates.extend(go_cands)
        for cand in go_cands:
            if cwes is not None and cand.cwe not in cwes:
                continue
            if reachable_only and not _is_reachable(cand):
                continue
            findings.extend(detect.detect(cand))

    # --- Rust ---
    if rs_files:
        rs_hit = None
        rs_key = None
        if eff_cache is not None:
            rs_key = scan_cache.files_fingerprint("rs", rs_files, scan_root)
            rs_hit = scan_cache.load_cached(eff_cache, rs_key)
        if rs_hit is not None:
            rs_cands, rs_analyzed, rs_failed, rs_warns = rs_hit
            for m in rs_warns:
                warn(m)
        else:
            rs_cands, rs_warns = [], []
            rs_analyzed = rs_failed = 0
            for f, res in rust_backend.scan_files(rs_files):
                rs_analyzed += 1
                if res.error:
                    rs_failed += 1
                    msg = f"argv-guard: could not fully analyze {f}: {res.error}"
                    rs_warns.append(msg)
                    warn(msg)
                rs_cands.extend(res.candidates)
            if eff_cache is not None and rs_key is not None:
                scan_cache.save_cached(eff_cache, rs_key, rs_cands, rs_analyzed, rs_failed, rs_warns)
        analyzed += rs_analyzed
        failed += rs_failed
        rs_cands = _prepare_candidates(
            rs_cands, scan_root, is_dir=is_dir,
            include_examples=include_examples, root_is_sdk=root_is_sdk,
        )
        candidates.extend(rs_cands)
        for cand in rs_cands:
            if cwes is not None and cand.cwe not in cwes:
                continue
            if reachable_only and not _is_reachable(cand):
                continue
            findings.extend(detect.detect(cand))

    # --- C# / .NET ---
    if cs_files:
        cs_hit = None
        cs_key = None
        if eff_cache is not None:
            cs_key = scan_cache.files_fingerprint("cs", cs_files, scan_root)
            cs_hit = scan_cache.load_cached(eff_cache, cs_key)
        if cs_hit is not None:
            cs_cands, cs_analyzed, cs_failed, cs_warns = cs_hit
            for m in cs_warns:
                warn(m)
        else:
            cs_cands, cs_warns = [], []
            cs_analyzed = cs_failed = 0
            for f, res in csharp_backend.scan_files(cs_files):
                cs_analyzed += 1
                if res.error:
                    cs_failed += 1
                    msg = f"argv-guard: could not fully analyze {f}: {res.error}"
                    cs_warns.append(msg)
                    warn(msg)
                cs_cands.extend(res.candidates)
            if eff_cache is not None and cs_key is not None:
                scan_cache.save_cached(eff_cache, cs_key, cs_cands, cs_analyzed, cs_failed, cs_warns)
        analyzed += cs_analyzed
        failed += cs_failed
        cs_cands = _prepare_candidates(
            cs_cands, scan_root, is_dir=is_dir,
            include_examples=include_examples, root_is_sdk=root_is_sdk,
        )
        candidates.extend(cs_cands)
        for cand in cs_cands:
            if cwes is not None and cand.cwe not in cwes:
                continue
            if reachable_only and not _is_reachable(cand):
                continue
            findings.extend(detect.detect(cand))

    # --- Java / Kotlin ---
    if jvm_files:
        jvm_hit = None
        jvm_key = None
        if eff_cache is not None:
            jvm_key = scan_cache.files_fingerprint("jvm", jvm_files, scan_root)
            jvm_hit = scan_cache.load_cached(eff_cache, jvm_key)
        if jvm_hit is not None:
            jvm_cands, jvm_analyzed, jvm_failed, jvm_warns = jvm_hit
            for m in jvm_warns:
                warn(m)
        else:
            jvm_cands, jvm_warns = [], []
            jvm_analyzed = jvm_failed = 0
            for f, res in java_backend.scan_files(jvm_files):
                jvm_analyzed += 1
                if res.error:
                    jvm_failed += 1
                    msg = f"argv-guard: could not fully analyze {f}: {res.error}"
                    jvm_warns.append(msg)
                    warn(msg)
                jvm_cands.extend(res.candidates)
            if eff_cache is not None and jvm_key is not None:
                scan_cache.save_cached(eff_cache, jvm_key, jvm_cands, jvm_analyzed, jvm_failed, jvm_warns)
        analyzed += jvm_analyzed
        failed += jvm_failed
        jvm_cands = _prepare_candidates(
            jvm_cands, scan_root, is_dir=is_dir,
            include_examples=include_examples, root_is_sdk=root_is_sdk,
        )
        candidates.extend(jvm_cands)
        for cand in jvm_cands:
            if cwes is not None and cand.cwe not in cwes:
                continue
            if reachable_only and not _is_reachable(cand):
                continue
            findings.extend(detect.detect(cand))

    # --- v2.2: Unified 6-language SQL/NoSQL Guard Analyzer v2 (CWE-89 weak read_only) ---
    if cwes is None or "CWE-89" in cwes:
        existing_cwe89_sites = {
            (c.site.file, c.site.line)
            for c in candidates
            if c.cwe == "CWE-89" and c.subcommand == "weak_readonly_guard"
        }
        for f in files:
            g_cands = sql_guard.scan_file_sql_guards(f)
            for cand in g_cands:
                if (cand.site.file, cand.site.line) in existing_cwe89_sites:
                    continue
                existing_cwe89_sites.add((cand.site.file, cand.site.line))
                candidates.append(cand)
                if reachable_only and not _is_reachable(cand):
                    continue
                findings.extend(detect.detect(cand))

    # --- v1.5: Tool Poisoning & Description Injection (--check-prompts or --cwe CWE-74) ---
    run_prompts = check_prompts or (cwes is not None and "CWE-74" in cwes)
    if run_prompts:
        for f in files:
            p_cands = prompt_poison.scan_file_prompts(f)
            candidates.extend(p_cands)
            for cand in p_cands:
                if cwes is not None and cand.cwe not in cwes:
                    continue
                if reachable_only and not _is_reachable(cand):
                    continue
                findings.extend(detect.detect(cand))

    return findings, candidates, analyzed, failed


def _write_output(text: str, output_path: str | None) -> None:
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
    else:
        print(text, end="" if text.endswith("\n") else "\n")


def cmd_scan(args) -> int:
    raw_paths = getattr(args, "paths", None)
    if not raw_paths:
        single = getattr(args, "path", None)
        raw_paths = [single] if single else []
    roots = [Path(p) for p in raw_paths]
    if not roots:
        print("argv-guard: at least one path is required", file=sys.stderr)
        return 2
    for root in roots:
        if not root.exists():
            print(f"argv-guard: path not found: {root}", file=sys.stderr)
            return 2

    if args.json and args.format and args.format != "json":
        print(f"argv-guard: --json conflicts with --format {args.format}", file=sys.stderr)
        return 2
    fmt = args.format or ("json" if args.json else "text")

    # Load project configuration (.argv-guard.yml) unless --no-config is set.
    cfg = config_mod.ProjectConfig()
    if not getattr(args, "no_config", False):
        explicit_cfg = getattr(args, "config", None)
        if explicit_cfg:
            cfg_path = Path(explicit_cfg)
            if not cfg_path.is_file():
                print(f"argv-guard: config file not found: {cfg_path}", file=sys.stderr)
                return 2
            try:
                cfg = config_mod.load_config(cfg_path)
            except config_mod.ConfigError as e:
                print(f"argv-guard: invalid config: {e}", file=sys.stderr)
                return 2
        else:
            discovered = config_mod.discover_config(roots[0])
            if discovered is not None:
                try:
                    cfg = config_mod.load_config(discovered)
                except config_mod.ConfigError as e:
                    print(f"argv-guard: invalid config: {e}", file=sys.stderr)
                    return 2

    def _opt_bool(cli_val, cfg_val, default: bool = False) -> bool:
        if cli_val is True:
            return True
        if cfg_val is not None:
            return bool(cfg_val)
        return bool(cli_val) if cli_val is not None else default

    reachable_only = _opt_bool(getattr(args, "reachable_only", None), cfg.reachable_only)
    check_prompts = _opt_bool(getattr(args, "check_prompts", None), cfg.check_prompts)
    include_examples = _opt_bool(getattr(args, "include_examples", None), cfg.include_examples)
    include_tests = _opt_bool(getattr(args, "include_tests", None), cfg.include_tests)

    try:
        cli_cwes = normalize_cwes(getattr(args, "cwe", None))
    except ValueError as e:
        print(f"argv-guard: {e}", file=sys.stderr)
        return 2
    cwes = cli_cwes if cli_cwes is not None else cfg.cwes

    cache_dir = Path(args.cache_dir) if getattr(args, "cache_dir", None) else None
    no_cache = getattr(args, "no_cache", False)

    findings, cands, analyzed, failed = [], [], 0, 0
    for root in roots:
        f_part, c_part, a_part, fail_part = scan_tree(
            root, warn=lambda m: print(m, file=sys.stderr),
            include_tests=include_tests,
            reachable_only=reachable_only,
            cache_dir=cache_dir,
            no_cache=no_cache,
            cwes=cwes,
            check_prompts=check_prompts,
            include_examples=include_examples,
            ignore_paths=cfg.ignore_paths or None)
        findings.extend(f_part)
        cands.extend(c_part)
        analyzed += a_part
        failed += fail_part

    root_label = str(roots[0]) if len(roots) == 1 else str(Path.cwd())
    sup_root = roots[0] if len(roots) == 1 else Path.cwd()
    findings, _suppressed = config_mod.apply_suppressions(
        findings,
        cfg.suppressions,
        root=sup_root,
        warn=lambda m: print(m, file=sys.stderr),
    )

    dynamic_map = None
    if getattr(args, "verify_dynamic", False):
        cfg_dyn = DynamicConfig(
            sandbox=getattr(args, "sandbox", "local") or "local",
            timeout=float(getattr(args, "dynamic_timeout", 5.0) or 5.0),
        )
        dynamic_map = verify_findings(findings, config=cfg_dyn)

    if fmt == "json":
        # machine-readable: findings + cleared count + exec-site binary histogram.
        # Warnings still go to stderr so stdout stays valid JSON.
        rendered = json_report.render(
            cands, analyzed, failed, root=root_label,
            reachable_only=reachable_only, cwes=cwes,
            dynamic_map=dynamic_map,
            suppressions=cfg.suppressions or None)
    elif fmt == "sarif":
        rendered = sarif_report.render(
            cands, analyzed, failed, root=root_label,
            reachable_only=reachable_only, cwes=cwes,
            dynamic_map=dynamic_map,
            suppressions=cfg.suppressions or None)
    else:
        rendered = console.render(findings)
    _write_output(rendered, getattr(args, "output", None))

    if failed:
        print(f"argv-guard: {failed}/{analyzed} file(s) not fully analyzed "
              f"(results may be incomplete)", file=sys.stderr)
    # strict fails on actionable findings (excluding low-noise sdk_library transport
    # advisories) AND on incomplete analysis, so CI never greenlights a scan that
    # silently skipped files.
    strict_findings = [f for f in findings if getattr(f, "scope", "server") != "sdk_library"]
    if args.strict and (strict_findings or failed):
        return 1
    return 0


def _rel_file(file_path: str, root: Path) -> str:
    """Normalize a candidate file path relative to the scanned root (or filename if single-file)."""
    try:
        p = Path(file_path).resolve()
        r = root.resolve()
        if r.is_file():
            return p.name
        return str(p.relative_to(r))
    except (OSError, ValueError):
        return Path(file_path).name


def _verdict_index(candidates, root: Path):
    """key (tool, param, binary, subcommand, role) -> {"finding":[...], "cleared":[...], "files": set()}."""
    from collections import defaultdict
    idx = defaultdict(lambda: {"finding": [], "cleared": [], "files": set()})
    for c in candidates:
        rel = _rel_file(c.site.file, root)
        for v in detect.analyze(c):
            key = (c.tool.name, v.source_param, v.binary, v.subcommand, v.role.value)
            idx[key][v.status].append(v)
            idx[key]["files"].add(rel)
    return idx


def _refactor_note(bk: tuple, ak: tuple) -> str:
    parts = []
    if bk[0] != ak[0]:
        parts.append(f"tool '{bk[0]}' -> '{ak[0]}'")
    if bk[1] != ak[1]:
        parts.append(f"param '{bk[1]}' -> '{ak[1]}'")
    if bk[4] != ak[4]:
        parts.append(f"role '{bk[4]}' -> '{ak[4]}'")
    return ", ".join(parts)


def _match_after_keys(bidx: dict, aidx: dict, before_keys: set[tuple]):
    """Pair each pre-fix finding key with an after-tree key in 3 deterministic tiers:
      1. Exact key match: (tool, param, binary, subcommand, role)
      2. Unique param/role refactor in the same function: same (tool, binary, subcommand)
      3. Unique function rename/extract in the same relative file: same (rel_file, param, binary, subcommand)

    Returns (matches: dict[bk, ak], refactors: dict[bk, {"after_key", "tier", "note"}]).
    Ambiguous candidates (>1) are never guessed (fail-closed -> vanished + new).
    """
    matches: dict[tuple, tuple] = {}
    refactors: dict[tuple, dict] = {}
    claimed_after: set[tuple] = set()

    # Tier 1: exact key match
    for bk in sorted(before_keys):
        if bk in aidx:
            matches[bk] = bk
            claimed_after.add(bk)

    unmatched_before = [bk for bk in sorted(before_keys) if bk not in matches]
    available_after = [ak for ak in sorted(aidx) if ak not in claimed_after]

    # Tier 2: same (tool, binary, subcommand) — parameter renamed or role changed
    still_unmatched = []
    for bk in unmatched_before:
        b_tool, _b_param, b_bin, b_sub, _b_role = bk
        b_files = bidx[bk]["files"]
        cands = [
            ak for ak in available_after
            if ak not in claimed_after and ak[0] == b_tool and ak[2] == b_bin and ak[3] == b_sub
        ]
        # Prefer same-file candidate when multiple files contain a same-named tool
        same_file = [ak for ak in cands if aidx[ak]["files"] & b_files]
        if len(same_file) == 1:
            cands = same_file
        if len(cands) == 1:
            ak = cands[0]
            matches[bk] = ak
            claimed_after.add(ak)
            refactors[bk] = {"after_key": ak, "tier": "param_or_role_refactor", "note": _refactor_note(bk, ak)}
        else:
            still_unmatched.append(bk)

    # Tier 3: same relative file + (param, binary, subcommand) — function renamed/extracted
    for bk in still_unmatched:
        _b_tool, b_param, b_bin, b_sub, _b_role = bk
        b_files = bidx[bk]["files"]
        cands = [
            ak for ak in available_after
            if ak not in claimed_after
            and ak[1] == b_param and ak[2] == b_bin and ak[3] == b_sub
            and (aidx[ak]["files"] & b_files)
        ]
        if len(cands) == 1:
            ak = cands[0]
            matches[bk] = ak
            claimed_after.add(ak)
            refactors[bk] = {"after_key": ak, "tier": "function_refactor", "note": _refactor_note(bk, ak)}

    return matches, refactors, claimed_after


def _is_unproven(finding) -> bool:
    # a wrapper whose argv policy argv-guard could not read: unverified, so it must
    # NOT be treated leniently (it may be genuinely bypassable).
    return any(m.kind == "wrapper_unproven" for m in finding.mitigations_seen)


def _is_review_only(finding) -> bool:
    # only the low-confidence subcommand-unresolved residual is lenient
    return any(m.kind == "residual_subcommand_unresolved" for m in finding.mitigations_seen)


def verify_fix(before: Path, after: Path, warn=lambda m: None,
               include_tests: bool = False, reachable_only: bool = False,
               cache_dir: Path | None = None, no_cache: bool = False,
               cwes: set[str] | None = None) -> dict:
    """Scan both trees and classify every pre-fix finding by what the fix did to
    it. Classification is from the AFTER tree's CANDIDATES (not just its findings),
    so a 'cleared' site is distinguished from one that simply vanished from view."""
    bf, bc, _ba, bfail = scan_tree(before, warn=warn, include_tests=include_tests,
                                   reachable_only=reachable_only,
                                   cache_dir=cache_dir, no_cache=no_cache,
                                   cwes=cwes)
    af, ac, _aa, afail = scan_tree(after, warn=warn, include_tests=include_tests,
                                   reachable_only=reachable_only,
                                   cache_dir=cache_dir, no_cache=no_cache,
                                   cwes=cwes)
    if cwes is not None:
        bc = [c for c in bc if c.cwe in cwes]
        ac = [c for c in ac if c.cwe in cwes]
    if reachable_only:
        bc = [c for c in bc if _is_reachable(c)]
        ac = [c for c in ac if _is_reachable(c)]
    bidx, aidx = _verdict_index(bc, before), _verdict_index(ac, after)

    before_keys = {k for k, v in bidx.items() if v["finding"]}
    matches, refactors, claimed_after = _match_after_keys(bidx, aidx, before_keys)
    fixed, remaining, review, unproven, vanished = [], [], [], [], []
    for k in sorted(before_keys):
        ak = matches.get(k)
        a = aidx.get(ak) if ak is not None else None
        if a and a["finding"]:
            fnd = a["finding"][0].finding
            if _is_unproven(fnd):
                unproven.append((k, fnd))
            elif _is_review_only(fnd):
                review.append((k, fnd))
            else:
                remaining.append((k, fnd))
        elif a and a["cleared"]:
            fixed.append((k, a["cleared"][0].reason))
        else:
            vanished.append(k)

    new = [(k, v["finding"][0].finding) for k, v in sorted(aidx.items())
           if v["finding"] and k not in claimed_after]
    return {
        "before_findings": len(bf), "after_findings": len(af),
        "before_keys": before_keys,
        "fixed": fixed, "remaining": remaining, "review": review,
        "unproven": unproven, "vanished": vanished, "new": new,
        "matched_refactors": refactors,
        "bfail": bfail, "afail": afail,
    }


def cmd_verify_fix(args) -> int:
    from .report import verify_report

    before, after = Path(args.before), Path(args.after)
    for p in (before, after):
        if not p.exists():
            print(f"argv-guard: path not found: {p}", file=sys.stderr)
            return 2

    try:
        cwes = normalize_cwes(getattr(args, "cwe", None))
    except ValueError as e:
        print(f"argv-guard: {e}", file=sys.stderr)
        return 2

    r = verify_fix(before, after, warn=lambda m: print(m, file=sys.stderr),
                   include_tests=args.include_tests,
                   reachable_only=getattr(args, "reachable_only", False),
                   cache_dir=Path(args.cache_dir) if getattr(args, "cache_dir", None) else None,
                   no_cache=getattr(args, "no_cache", False),
                   cwes=cwes)
    remaining, unproven, vanished, new = r["remaining"], r["unproven"], r["vanished"], r["new"]
    bfail, afail = r["bfail"], r["afail"]

    fmt = getattr(args, "format", None) or "text"
    if fmt == "json":
        rendered = verify_report.render_json(r, before, after)
    elif fmt == "markdown":
        rendered = verify_report.render_markdown(r, before, after)
    else:
        rendered = verify_report.render_text(r, before, after)

    out_path = getattr(args, "output", None)
    if out_path:
        Path(out_path).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if bfail or afail:
        print(f"argv-guard: incomplete analysis (before={bfail}, after={afail} file(s))", file=sys.stderr)
    # strict: fail on an incomplete fix, an unproven wrapper, an unverified vanish,
    # a new regression, or incomplete analysis. The low-confidence subcommand-unresolved
    # review bucket is intentionally lenient.
    if args.strict and (remaining or unproven or vanished or new or bfail or afail):
        return 1
    return 0


def cmd_verify_poc(args) -> int:
    target = Path(args.target)
    if not target.exists():
        print(f"argv-guard: path not found: {target}", file=sys.stderr)
        return 2

    try:
        cwes = normalize_cwes(getattr(args, "cwe", None))
    except ValueError as e:
        print(f"argv-guard: {e}", file=sys.stderr)
        return 2

    cfg = DynamicConfig(
        sandbox=getattr(args, "sandbox", "local") or "local",
        timeout=float(getattr(args, "timeout", 5.0) or 5.0),
    )
    fmt = getattr(args, "format", None) or "text"

    if target.is_file() and target.suffix.lower() == ".json":
        try:
            raw_report = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"argv-guard: invalid JSON report {target}: {e}", file=sys.stderr)
            return 2
        if not isinstance(raw_report, dict) or "findings" not in raw_report:
            print(f"argv-guard: {target} does not look like an argv-guard JSON report", file=sys.stderr)
            return 2
        report = verify_report_dict(raw_report, config=cfg, cwes=cwes)
        root_str = report.get("root")
    else:
        reachable_only = getattr(args, "reachable_only", False)
        findings, cands, analyzed, failed = scan_tree(
            target,
            warn=lambda m: print(m, file=sys.stderr),
            include_tests=getattr(args, "include_tests", False),
            reachable_only=reachable_only,
            cache_dir=Path(args.cache_dir) if getattr(args, "cache_dir", None) else None,
            no_cache=getattr(args, "no_cache", False),
            cwes=cwes,
        )
        dynamic_map = verify_findings(findings, config=cfg)
        report = json_report.build_report(
            cands, analyzed, failed, root=str(target),
            reachable_only=reachable_only, cwes=cwes,
            dynamic_map=dynamic_map,
        )
        root_str = str(target)

    if fmt == "json":
        rendered = json.dumps(report, indent=2)
    elif fmt == "sarif":
        rendered = json.dumps(sarif_report.build_sarif_from_report(report, root=root_str), indent=2)
    else:
        rendered = console.render_report_dict(report)

    _write_output(rendered, getattr(args, "output", None))

    confirmed = (report.get("dynamic_summary") or {}).get("confirmed", 0)
    if getattr(args, "strict", False) and confirmed > 0:
        return 1
    return 0


def cmd_rules(args) -> int:
    rules = sarif_report.list_rules()
    fmt = getattr(args, "format", None) or "text"
    if fmt == "json":
        payload = [
            {
                "id": r["id"],
                "name": r["name"],
                "cwe": next(
                    (t.split("/")[-1].upper() for t in r["properties"]["tags"] if t.startswith("external/cwe/")),
                    "",
                ),
                "level": r["defaultConfiguration"]["level"],
                "security_severity": r["properties"]["security-severity"],
                "description": r["shortDescription"]["text"],
                "help_uri": r["helpUri"],
            }
            for r in rules
        ]
        rendered = json.dumps(payload, indent=2)
    else:
        lines = [f"argv-guard rules ({len(rules)} canonical SARIF rules):", ""]
        for r in rules:
            cwe = next(
                (t.split("/")[-1].upper() for t in r["properties"]["tags"] if t.startswith("external/cwe/")),
                "",
            )
            lvl = r["defaultConfiguration"]["level"].upper()
            sev = r["properties"]["security-severity"]
            lines.append(f"  {r['id']:40s}  {cwe:7s}  {lvl:7s}  score={sev}")
            lines.append(f"    {r['shortDescription']['text']}")
            lines.append(f"    docs: {r['helpUri']}")
        rendered = "\n".join(lines) + "\n"
    _write_output(rendered, getattr(args, "output", None))
    return 0


def cmd_verify_schema(args) -> int:
    before = Path(args.before)
    after = Path(args.after)
    for label, p in (("before", before), ("after", after)):
        if not p.exists():
            print(f"argv-guard: {label} path not found: {p}", file=sys.stderr)
            return 2

    include_tests = getattr(args, "include_tests", False)
    try:
        before_schemas = schema_diff.load_schemas(before, include_tests=include_tests)
        after_schemas = schema_diff.load_schemas(after, include_tests=include_tests)
    except (ValueError, json.JSONDecodeError, OSError) as e:
        print(f"argv-guard: failed to load MCP schemas: {e}", file=sys.stderr)
        return 2

    report = schema_diff.diff_schemas(
        before_schemas,
        after_schemas,
        before_path=str(before),
        after_path=str(after),
    )

    fmt = getattr(args, "format", None) or "text"
    if fmt == "json":
        rendered = schema_diff.render_json(report)
    elif fmt == "markdown":
        rendered = schema_diff.render_markdown(report)
    else:
        rendered = schema_diff.render_text(report)
    _write_output(rendered, getattr(args, "output", None))

    if getattr(args, "strict", False) and report.strict_failures:
        return 1
    return 0


def cmd_proxy(args) -> int:
    policy_obj = None
    policy_path = getattr(args, "policy", None)
    if policy_path:
        try:
            policy_obj = load_policy(Path(policy_path))
        except PolicyError as e:
            print(f"argv-guard proxy: invalid policy: {e}", file=sys.stderr)
            return 2

    cfg = ProxyConfig(
        mode=getattr(args, "mode", "block") or "block",
        audit_log=Path(args.audit_log) if getattr(args, "audit_log", None) else None,
        otel_log=Path(args.otel_log) if getattr(args, "otel_log", None) else None,
        check_prompts=bool(getattr(args, "check_prompts", False)),
        extra_binaries=list(getattr(args, "binary", None) or []),
        policy=policy_obj,
        schema_lock=Path(args.schema_lock) if getattr(args, "schema_lock", None) else None,
        trifecta_guard=bool(getattr(args, "trifecta_guard", False)),
    )

    if getattr(args, "http", False):
        upstream = getattr(args, "upstream", None)
        if not upstream:
            print("argv-guard proxy --http: --upstream URL is required (e.g. --upstream http://127.0.0.1:3000)", file=sys.stderr)
            return 2
        listen = getattr(args, "listen", "127.0.0.1:8080") or "127.0.0.1:8080"
        if ":" in listen:
            lhost, lport_str = listen.rsplit(":", 1)
            try:
                lport = int(lport_str)
            except ValueError:
                print(f"argv-guard proxy --http: invalid --listen port: {listen}", file=sys.stderr)
                return 2
        else:
            lhost, lport = listen, 8080
        token = getattr(args, "bearer_token", None) or os.environ.get("ARGV_GUARD_PROXY_TOKEN")
        http_cfg = HttpProxyConfig(
            listen_host=lhost or "127.0.0.1",
            listen_port=lport,
            upstream_url=upstream,
            allowed_origins=list(getattr(args, "allow_origin", None) or []),
            allowed_hosts=list(getattr(args, "allow_host", None) or []),
            bearer_token=token,
            proxy_config=cfg,
        )
        return run_http_proxy(http_cfg)

    cmd = list(getattr(args, "command", None) or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("argv-guard proxy: target command required (e.g. argv-guard proxy -- python server.py)", file=sys.stderr)
        return 2
    return run_stdio_proxy(cmd, config=cfg)


def cmd_audit_surface(args) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"argv-guard audit-surface: path not found: {target}", file=sys.stderr)
        return 2

    include_tests = bool(getattr(args, "include_tests", False))
    include_examples = bool(getattr(args, "include_examples", False))
    check_prompts = bool(getattr(args, "check_prompts", False))
    cache_dir = Path(args.cache_dir) if getattr(args, "cache_dir", None) else None
    no_cache = bool(getattr(args, "no_cache", False))

    is_json = target.is_file() and target.suffix.lower() == ".json"
    try:
        schemas = schema_diff.load_schemas(target, include_tests=include_tests)
    except (ValueError, json.JSONDecodeError, OSError) as e:
        print(f"argv-guard audit-surface: failed to load MCP schemas: {e}", file=sys.stderr)
        return 2

    findings, cands, analyzed, failed = [], [], 0, 0
    if not is_json:
        findings, cands, analyzed, failed = scan_tree(
            target,
            warn=lambda m: print(m, file=sys.stderr),
            include_tests=include_tests,
            reachable_only=True,
            cache_dir=cache_dir,
            no_cache=no_cache,
            check_prompts=check_prompts,
            include_examples=include_examples,
        )

    report = audit_surface.analyze_surface(
        target,
        schemas=schemas,
        candidates=cands,
        findings=findings,
        analyzed=analyzed,
        failed=failed,
        include_tests=include_tests,
    )

    fmt = getattr(args, "format", None) or "text"
    if fmt == "json":
        rendered = audit_surface.render_json(report)
    elif fmt == "markdown":
        rendered = audit_surface.render_markdown(report)
    else:
        rendered = audit_surface.render_text(report)
    _write_output(rendered, getattr(args, "output", None))

    if getattr(args, "strict", False):
        max_grade = getattr(args, "max_grade", "C") or "C"
        if report.fails_strict(max_grade=max_grade) or failed:
            return 1
    return 0


def cmd_init(args) -> int:
    target = Path(getattr(args, "path", ".") or ".").resolve()
    if not target.is_dir():
        print(f"argv-guard init: directory not found: {target}", file=sys.stderr)
        return 2

    cfg_path = target / ".argv-guard.yml"
    force = bool(getattr(args, "force", False))
    if cfg_path.exists() and not force:
        print(
            f"argv-guard init: {cfg_path} already exists (pass --force to overwrite)",
            file=sys.stderr,
        )
        return 1

    langs = config_mod.detect_repo_languages(target)
    cfg_path.write_text(config_mod.render_init_config(langs), encoding="utf-8")
    lang_label = ", ".join(langs) if langs else "none detected (multi-language defaults)"
    print(f"Created {cfg_path} (languages: {lang_label})")

    if not getattr(args, "no_pre_commit", False):
        pre_commit_path = target / ".pre-commit-config.yaml"
        snippet = config_mod.render_pre_commit_snippet(__version__)
        if not pre_commit_path.exists():
            pre_commit_path.write_text(snippet, encoding="utf-8")
            print(f"Created {pre_commit_path}")
        else:
            print(
                f"\nExisting {pre_commit_path} detected; add this hook entry to enable argv-guard:\n\n"
                f"{snippet}",
                end="",
            )
    return 0


def cmd_ui(args) -> int:
    # imported lazily so the web package (which imports this module) never forms
    # an import cycle at CLI load time.
    from .web.server import serve
    return serve(host=args.host, port=args.port, open_browser=not args.no_browser)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="argv-guard",
        description=(
            "Static security analyzer for MCP servers: CWE-88 (argument injection), "
            "CWE-78 (command injection), CWE-22 (path traversal), CWE-918 (SSRF), "
            "and CWE-200/209 (sensitive data & error leaks)."
        ),
    )
    parser.add_argument("-V", "--version", action="version", version=f"argv-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sc = sub.add_parser("scan", help="scan file(s) or directory(ies) of Python/TS/JS/Go MCP server code")
    sc.add_argument("paths", nargs="+", metavar="path", help="file(s) or directory(ies) to scan")
    sc.add_argument("--format", choices=("text", "json", "sarif"), default=None,
                    help="output format (default: text; sarif emits SARIF 2.1.0)")
    sc.add_argument("--json", action="store_true",
                    help="alias for --format json (findings + cleared count + exec-site binary histogram)")
    sc.add_argument("-o", "--output", default=None,
                    help="write report to file instead of stdout")
    sc.add_argument("--cwe", action="append", default=None,
                    help=f"filter to specific CWE(s), comma-separated or repeatable "
                         f"(supported: {', '.join(SUPPORTED_CWES)}; default: all)")
    sc.add_argument("--reachable-only", action="store_true",
                    help="only report findings reachable from MCP tool entry points")
    sc.add_argument("--check-prompts", action="store_true",
                    help="check MCP tool docstrings, descriptions, and inputSchema for tool poisoning / prompt injection (CWE-74)")
    sc.add_argument("--strict", action="store_true",
                    help="exit non-zero when findings are present (for CI)")
    sc.add_argument("--include-tests", action="store_true",
                    help="include test directories and test files when scanning a directory")
    sc.add_argument("--include-examples", action="store_true",
                    help="include examples/samples/demo directories in transport security rules (CWE-346/306)")
    sc.add_argument("--config", default=None,
                    help="path to .argv-guard.yml project config (auto-discovered if omitted)")
    sc.add_argument("--no-config", action="store_true",
                    help="ignore .argv-guard.yml even if present in the repository")
    sc.add_argument("--cache-dir", default=None,
                    help="directory for content-addressed scan cache (or set ARGV_GUARD_CACHE_DIR)")
    sc.add_argument("--no-cache", action="store_true",
                    help="disable scan cache even if ARGV_GUARD_CACHE_DIR is set")
    sc.add_argument("--verify-dynamic", action="store_true",
                    help="run isolated canary PoC probes to confirm findings (populates Evidence.dynamic)")
    sc.add_argument("--sandbox", choices=("local", "docker"), default="local",
                    help="sandbox backend for --verify-dynamic (default: local)")
    sc.add_argument("--dynamic-timeout", type=float, default=5.0,
                    help="per-probe timeout in seconds for --verify-dynamic (default: 5.0)")
    sc.set_defaults(func=cmd_scan)

    vp = sub.add_parser(
        "verify-poc",
        help="run isolated canary PoC probes against a source tree or saved JSON scan report")
    vp.add_argument("target", help="source file/directory to scan & verify, or an argv-guard JSON report")
    vp.add_argument("--format", choices=("text", "json", "sarif"), default="text",
                    help="output format (default: text)")
    vp.add_argument("-o", "--output", default=None,
                    help="write verified report to file instead of stdout")
    vp.add_argument("--cwe", action="append", default=None,
                    help=f"filter to specific CWE(s), comma-separated or repeatable "
                         f"(supported: {', '.join(SUPPORTED_CWES)}; default: all)")
    vp.add_argument("--reachable-only", action="store_true",
                    help="only verify findings reachable from MCP tool entry points (source mode)")
    vp.add_argument("--include-tests", action="store_true",
                    help="include test files when scanning a directory (source mode)")
    vp.add_argument("--sandbox", choices=("local", "docker"), default="local",
                    help="sandbox backend (default: local)")
    vp.add_argument("--timeout", type=float, default=5.0,
                    help="per-probe timeout in seconds (default: 5.0)")
    vp.add_argument("--strict", action="store_true",
                    help="exit non-zero when one or more findings are dynamically confirmed")
    vp.add_argument("--cache-dir", default=None,
                    help="directory for content-addressed scan cache (source mode)")
    vp.add_argument("--no-cache", action="store_true",
                    help="disable scan cache (source mode)")
    vp.set_defaults(func=cmd_verify_poc)

    vf = sub.add_parser(
        "verify-fix",
        help="compare a before/after tree and classify each prior finding as "
             "fixed / remaining / residual-review / vanished")
    vf.add_argument("before", help="pre-fix file or directory")
    vf.add_argument("after", help="post-fix file or directory")
    vf.add_argument("--format", choices=("text", "json", "markdown"), default="text",
                    help="diff report format (default: text)")
    vf.add_argument("-o", "--output", default=None,
                    help="write diff report to file instead of stdout")
    vf.add_argument("--cwe", action="append", default=None,
                    help=f"filter to specific CWE(s), comma-separated or repeatable "
                         f"(supported: {', '.join(SUPPORTED_CWES)}; default: all)")
    vf.add_argument("--reachable-only", action="store_true",
                    help="only compare findings reachable from MCP tool entry points")
    vf.add_argument("--strict", action="store_true",
                    help="exit non-zero on a remaining finding, a vanished site, or incomplete analysis")
    vf.add_argument("--include-tests", action="store_true",
                    help="include test directories and test files when scanning directories")
    vf.add_argument("--cache-dir", default=None,
                    help="directory for content-addressed scan cache (or set ARGV_GUARD_CACHE_DIR)")
    vf.add_argument("--no-cache", action="store_true",
                    help="disable scan cache even if ARGV_GUARD_CACHE_DIR is set")
    vf.set_defaults(func=cmd_verify_fix)

    vs = sub.add_parser(
        "verify-schema",
        help="compare MCP tool schemas & descriptions between two revisions (source trees or tools/list JSON) "
             "to detect rug-pull attacks and privilege escalations")
    vs.add_argument("before", help="baseline source file/directory or tools/list JSON snapshot")
    vs.add_argument("after", help="updated source file/directory or tools/list JSON snapshot")
    vs.add_argument("--format", choices=("text", "json", "markdown"), default="text",
                    help="diff report format (default: text)")
    vs.add_argument("-o", "--output", default=None,
                    help="write schema diff report to file instead of stdout")
    vs.add_argument("--strict", action="store_true",
                    help="exit non-zero on high-risk rug-pull or privilege-escalation changes")
    vs.add_argument("--include-tests", action="store_true",
                    help="include test directories and test files when scanning source directories")
    vs.set_defaults(func=cmd_verify_schema)

    px = sub.add_parser(
        "proxy",
        help="production runtime MCP firewall proxy (stdio and Streamable HTTP/SSE) with policy-as-code, schema pinning, and Lethal Trifecta guard")
    px.add_argument("--mode", choices=("block", "audit"), default="block",
                    help="block dangerous tool calls before execution (default) or audit-only")
    px.add_argument("--http", action="store_true",
                    help="run as a Streamable HTTP / SSE reverse proxy instead of stdio wrapper")
    px.add_argument("--listen", default="127.0.0.1:8080",
                    help="listen host:port for --http mode (default: 127.0.0.1:8080)")
    px.add_argument("--upstream", default=None,
                    help="upstream MCP HTTP/SSE URL for --http mode (e.g. http://127.0.0.1:3000)")
    px.add_argument("--allow-origin", action="append", default=None,
                    help="additional allowed Origin URL(s) in --http mode (repeatable)")
    px.add_argument("--allow-host", action="append", default=None,
                    help="additional allowed Host header(s) in --http mode (repeatable)")
    px.add_argument("--bearer-token", default=None,
                    help="require constant-time Bearer auth token in --http mode (or set ARGV_GUARD_PROXY_TOKEN)")
    px.add_argument("--policy", default=None,
                    help="path to argv-guard-policy.yaml (per-tool path confinement, anti-SSRF, read_only, denied flags)")
    px.add_argument("--schema-lock", default=None,
                    help="path to mcp-schemas.lock.json for runtime schema pinning against live rug-pull")
    px.add_argument("--trifecta-guard", action="store_true",
                    help="enable session-level Lethal Trifecta guard (blocks unallowlisted egress after secret access)")
    px.add_argument("--audit-log", default=None,
                    help="optional JSONL file path to append runtime guard decisions")
    px.add_argument("--otel-log", default=None,
                    help="optional JSONL file path to export OpenTelemetry-compatible guard spans")
    px.add_argument("--check-prompts", action="store_true",
                    help="also inspect server tools/list responses for live tool poisoning (CWE-74)")
    px.add_argument("--binary", action="append", default=None,
                    help="hint KB binary name(s) wrapped by this server for short-flag inspection (repeatable)")
    px.add_argument("command", nargs=argparse.REMAINDER,
                    help="target MCP server command to wrap in stdio mode (e.g. -- python mcp_server.py)")
    px.set_defaults(func=cmd_proxy)

    rl = sub.add_parser(
        "rules", help="list all canonical SARIF rules with CWE, severity, and documentation links")
    rl.add_argument("--format", choices=("text", "json"), default="text",
                    help="output format (default: text)")
    rl.add_argument("-o", "--output", default=None,
                    help="write rule catalog to file instead of stdout")
    rl.set_defaults(func=cmd_rules)

    au = sub.add_parser(
        "audit-surface",
        help="audit MCP server attack surface for Lethal Trifecta and Blast Radius Score (A-F)")
    au.add_argument("path", help="source file/directory (Python/TS/JS/Go/Rust) or tools/list JSON snapshot")
    au.add_argument("--format", choices=("text", "json", "markdown"), default="text",
                    help="output format (default: text)")
    au.add_argument("-o", "--output", default=None,
                    help="write report to file instead of stdout")
    au.add_argument("--strict", action="store_true",
                    help="exit non-zero when Lethal Trifecta is detected or grade exceeds --max-grade")
    au.add_argument("--max-grade", choices=("A", "B", "C", "D", "F"), default="C",
                    help="worst allowed Blast Radius grade under --strict (default: C)")
    au.add_argument("--include-tests", action="store_true",
                    help="include test files when scanning a source directory")
    au.add_argument("--include-examples", action="store_true",
                    help="include examples/samples/demo directories in transport security checks")
    au.add_argument("--check-prompts", action="store_true",
                    help="also run CWE-74 tool poisoning checks when scoring surface risk")
    au.add_argument("--cache-dir", default=None,
                    help="directory for content-addressed scan cache")
    au.add_argument("--no-cache", action="store_true",
                    help="disable scan cache")
    au.set_defaults(func=cmd_audit_surface)

    ini = sub.add_parser(
        "init", help="create .argv-guard.yml and a .pre-commit-config.yaml snippet for the current repo")
    ini.add_argument("path", nargs="?", default=".",
                     help="repository directory to initialize (default: current directory)")
    ini.add_argument("--force", action="store_true",
                     help="overwrite an existing .argv-guard.yml")
    ini.add_argument("--no-pre-commit", action="store_true",
                     help="do not create or print a .pre-commit-config.yaml snippet")
    ini.set_defaults(func=cmd_init)

    ui = sub.add_parser(
        "ui", help="serve a local web UI (scan, verify-fix, knowledge base) on 127.0.0.1")
    ui.add_argument("--host", default="127.0.0.1",
                    help="bind address (default 127.0.0.1; localhost only)")
    ui.add_argument("--port", type=int, default=8765, help="port (default 8765)")
    ui.add_argument("--no-browser", action="store_true",
                    help="do not open a browser window on start")
    ui.set_defaults(func=cmd_ui)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
