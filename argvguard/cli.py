"""argv-guard command line entry point."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .report import console
from .report import json_report
from .static import detect
from .static import tsjs_backend
from .static.python_backend import scan_files as scan_python_files

_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", "dist", "build"}
_PY_EXT = {".py"}
_TS_EXT = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}


def _iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for p in root.rglob("*"):
        if p.suffix not in (_PY_EXT | _TS_EXT):
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        yield p


def scan_tree(root: Path, warn=lambda m: None):
    """Scan a file or directory. Returns (findings, candidates, analyzed, failed).

    TS/JS is a two-pass project scan: pass 1 discovers project-local exec wrappers
    across every file, pass 2 scans each file knowing those wrappers (so a call
    through a custom wrapper is analyzed, not silently skipped). Python also
    links direct calls across modules for tool reachability.
    """
    py_files = [f for f in _iter_files(root) if f.suffix in _PY_EXT]
    ts_files = [f for f in _iter_files(root) if f.suffix in _TS_EXT]

    registry = tsjs_backend.collect_registry(ts_files) if ts_files else {}

    findings, candidates = [], []
    analyzed = failed = 0
    collect_errs = registry.get("errors", 0) if registry else 0
    if collect_errs:
        failed += collect_errs
        warn(f"argv-guard: wrapper/guard collect pass failed on {collect_errs} file(s) "
             f"(a missed wrapper can hide a sink; results may be incomplete)")
    for f, res in scan_python_files(py_files, root.parent if root.is_file() else root):
        analyzed += 1
        if res.error:
            failed += 1
            warn(f"argv-guard: could not fully analyze {f}: {res.error}")
        candidates.extend(res.candidates)
        for cand in res.candidates:
            findings.extend(detect.detect(cand))
    for f in ts_files:
        res = tsjs_backend.scan_file(f, registry=registry)
        analyzed += 1
        if res.error:
            failed += 1
            warn(f"argv-guard: could not fully analyze {f}: {res.error}")
        candidates.extend(res.candidates)
        for cand in res.candidates:
            findings.extend(detect.detect(cand))
    return findings, candidates, analyzed, failed


def cmd_scan(args) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"argv-guard: path not found: {root}", file=sys.stderr)
        return 2

    findings, cands, analyzed, failed = scan_tree(
        root, warn=lambda m: print(m, file=sys.stderr))

    if args.json:
        # machine-readable: findings + cleared count + exec-site binary histogram.
        # Warnings still go to stderr so stdout stays valid JSON.
        print(json_report.render(cands, analyzed, failed, root=str(root)))
    else:
        print(console.render(findings), end="")
    if failed:
        print(f"argv-guard: {failed}/{analyzed} file(s) not fully analyzed "
              f"(results may be incomplete)", file=sys.stderr)
    # strict fails on findings AND on incomplete analysis, so CI never greenlights
    # a scan that silently skipped files.
    if args.strict and (findings or failed):
        return 1
    return 0


def _verdict_index(candidates):
    """key (tool, param, binary, subcommand, role) -> {"finding":[...], "cleared":[...]}."""
    from collections import defaultdict
    idx = defaultdict(lambda: {"finding": [], "cleared": []})
    for c in candidates:
        for v in detect.analyze(c):
            key = (c.tool.name, v.source_param, v.binary, v.subcommand, v.role.value)
            idx[key][v.status].append(v)
    return idx


def _is_unproven(finding) -> bool:
    # a wrapper whose argv policy argv-guard could not read: unverified, so it must
    # NOT be treated leniently (it may be genuinely bypassable).
    return any(m.kind == "wrapper_unproven" for m in finding.mitigations_seen)


def _is_review_only(finding) -> bool:
    # only the low-confidence subcommand-unresolved residual is lenient
    return any(m.kind == "residual_subcommand_unresolved" for m in finding.mitigations_seen)


def verify_fix(before: Path, after: Path, warn=lambda m: None) -> dict:
    """Scan both trees and classify every pre-fix finding by what the fix did to
    it. Classification is from the AFTER tree's CANDIDATES (not just its findings),
    so a 'cleared' site is distinguished from one that simply vanished from view."""
    bf, bc, _ba, bfail = scan_tree(before, warn=warn)
    af, ac, _aa, afail = scan_tree(after, warn=warn)
    bidx, aidx = _verdict_index(bc), _verdict_index(ac)

    before_keys = {k for k, v in bidx.items() if v["finding"]}
    fixed, remaining, review, unproven, vanished = [], [], [], [], []
    for k in sorted(before_keys):
        a = aidx.get(k)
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
           if v["finding"] and k not in before_keys]
    return {
        "before_findings": len(bf), "after_findings": len(af),
        "before_keys": before_keys,
        "fixed": fixed, "remaining": remaining, "review": review,
        "unproven": unproven, "vanished": vanished, "new": new,
        "bfail": bfail, "afail": afail,
    }


def cmd_verify_fix(args) -> int:
    before, after = Path(args.before), Path(args.after)
    for p in (before, after):
        if not p.exists():
            print(f"argv-guard: path not found: {p}", file=sys.stderr)
            return 2

    r = verify_fix(before, after, warn=lambda m: print(m, file=sys.stderr))
    bf_n, af_n = r["before_findings"], r["after_findings"]
    before_keys = r["before_keys"]
    fixed, remaining, review, unproven, vanished, new = (
        r["fixed"], r["remaining"], r["review"], r["unproven"], r["vanished"], r["new"])
    bfail, afail = r["bfail"], r["afail"]

    def _keyline(k):
        tool, param, binary, sub, role = k
        return f"{tool}  param '{param}'  [{binary}{'/' + sub if sub else ''}, {role}]"

    out = []
    out.append(f"argv-guard verify-fix")
    out.append(f"  before : {before}  ->  {bf_n} finding(s), {len(before_keys)} distinct vuln key(s)")
    out.append(f"  after  : {after}  ->  {af_n} finding(s)")
    out.append("")
    out.append(f"FIXED ({len(fixed)}): cleared — the guard covers the KB-listed flags")
    for k, reason in fixed:
        out.append(f"  ✓ {_keyline(k)}")
        out.append(f"      {reason}")
    out.append("")
    out.append(f"REMAINING ({len(remaining)}): findings still present after the change")
    for k, f in remaining:
        out.append(f"  ✗ {_keyline(k)}  -> still injectable: {', '.join(f.dangerous_options)} ({f.effect.value})")
    out.append("")
    out.append(f"UNPROVEN ({len(unproven)}): routed through a wrapper argv-guard could not read — unverified")
    for k, f in unproven:
        note = next((m.detail for m in f.mitigations_seen if m.kind == "wrapper_unproven"), "")
        out.append(f"  ? {_keyline(k)}  -> {', '.join(f.dangerous_options)}: {note}")
    out.append("")
    out.append(f"RESIDUAL / REVIEW ({len(review)}): low-confidence, needs a human — not a CVE claim")
    for k, f in review:
        note = next((m.detail for m in f.mitigations_seen
                     if m.kind in ("residual_subcommand_unresolved", "wrapper_unproven")), "")
        out.append(f"  ? {_keyline(k)}  -> {', '.join(f.dangerous_options)}: {note}")
    out.append("")
    out.append(f"VANISHED ({len(vanished)}): no candidate seen in 'after' — site moved/removed, NOT verified safe")
    for k in vanished:
        out.append(f"  · {_keyline(k)}")
    if new:
        out.append("")
        out.append(f"NEW ({len(new)}): regressions introduced by the fix")
        for k, f in new:
            out.append(f"  ! {_keyline(k)}  -> {', '.join(f.dangerous_options)} ({f.effect.value})")
    print("\n".join(out))

    if bfail or afail:
        print(f"argv-guard: incomplete analysis (before={bfail}, after={afail} file(s))", file=sys.stderr)
    # strict: fail on an incomplete fix, an unproven wrapper, an unverified vanish,
    # or incomplete analysis. The low-confidence subcommand-unresolved review bucket
    # is intentionally lenient.
    if args.strict and (remaining or unproven or vanished or bfail or afail):
        return 1
    return 0


def cmd_ui(args) -> int:
    # imported lazily so the web package (which imports this module) never forms
    # an import cycle at CLI load time.
    from .web.server import serve
    return serve(host=args.host, port=args.port, open_browser=not args.no_browser)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="argv-guard",
        description="Find argument-injection (CWE-88) in MCP servers that wrap CLI tools.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sc = sub.add_parser("scan", help="scan a file or directory of Python MCP server code")
    sc.add_argument("path", help="file or directory to scan")
    sc.add_argument("--json", action="store_true",
                    help="emit a machine-readable JSON report on stdout "
                         "(findings + cleared count + exec-site binary histogram)")
    sc.add_argument("--strict", action="store_true",
                    help="exit non-zero when findings are present (for CI)")
    sc.set_defaults(func=cmd_scan)

    vf = sub.add_parser(
        "verify-fix",
        help="compare a before/after tree and classify each prior finding as "
             "fixed / remaining / residual-review / vanished")
    vf.add_argument("before", help="pre-fix file or directory")
    vf.add_argument("after", help="post-fix file or directory")
    vf.add_argument("--strict", action="store_true",
                    help="exit non-zero on a remaining finding, a vanished site, or incomplete analysis")
    vf.set_defaults(func=cmd_verify_fix)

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
