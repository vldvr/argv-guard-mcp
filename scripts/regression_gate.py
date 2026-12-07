#!/usr/bin/env python3
"""CI regression gate for argv-guard-mcp (Q3.5.5).

Verifies three release/CI invariants in one deterministic offline run:
1. Corpus manifest integrity (`benchmarks/corpus.jsonl`: >=100 MCP servers,
   unique IDs, valid schema, Go ecosystem coverage ready for Q4).
2. Multi-CWE accuracy (precision & recall across CWE-88, CWE-78, CWE-22,
   CWE-918, CWE-200, CWE-209 on labeled Python & TypeScript fixtures).
3. Scan performance & content-addressed cache speedup on the fixture corpus.

Usage:
    python3 scripts/regression_gate.py [--json] [--out benchmarks/regression-q3.5.md]
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from argvguard import cli  # noqa: E402

CORPUS_PATH = ROOT / "benchmarks" / "corpus.jsonl"
FIXTURES_DIR = ROOT / "tests" / "fixtures"

_VALID_LANGUAGES = {"python", "typescript", "javascript", "go", "rust", "csharp", "java", "kotlin"}

# Labeled multi-CWE benchmark cases:
#   fixture -> {"expected": {tool_name: cwe}, "quiet": set[tool_name]}
LABELED_SUITES: dict[str, dict] = {
    "vuln_kubectl_server.py": {
        "expected": {
            "kubectl_get": "CWE-88",
            "port_forward": "CWE-88",
            "kubectl_bool_flag_positional": "CWE-88",
            "kubectl_logs_follow_positional": "CWE-88",
        },
        "quiet": set(),
    },
    "safe_server.py": {
        "expected": {},
        "quiet": {
            "git_show_eoo",
            "git_clone_both_guarded",
            "kubectl_get_enum",
            "git_commit_message",
            "git_log_count",
            "kubectl_apply_file",
            "git_checkout_allowlist",
            "echo_unknown_binary",
        },
    },
    "vuln_server.ts": {
        "expected": {
            "git_clone": "CWE-88",
            "kubectl_get": "CWE-88",
            "git_diff": "CWE-88",
            "kubectl_bool_positional": "CWE-88",
            "git_global_config_clone": "CWE-88",
            "log_only_dash": "CWE-88",
            "denylist_includes": "CWE-88",
            "ts_guard_after_sink": "CWE-88",
            "ts_guard_in_outer_if": "CWE-88",
            "ts_guard_in_nested_cb": "CWE-88",
            "ts_sink_inside_guard": "CWE-88",
        },
        "quiet": set(),
    },
    "safe_server.ts": {
        "expected": {},
        "quiet": {"git_clone", "kubectl_get", "git_commit", "allowlist_includes", "echo"},
    },
    "regression_q3_py.py": {
        "expected": {
            "vuln_shell_cmd": "CWE-78",
            "vuln_read_file": "CWE-22",
            "vuln_fetch_url": "CWE-918",
            "vuln_dump_env": "CWE-200",
            "vuln_debug_error": "CWE-209",
        },
        "quiet": {
            "safe_shell_argv",
            "safe_read_file",
            "safe_fetch_url",
            "safe_read_public_flag",
            "safe_handled_error",
        },
    },
    "regression_q3_ts.ts": {
        "expected": {
            "ts_vuln_shell": "CWE-78",
            "ts_vuln_read": "CWE-22",
            "ts_vuln_fetch": "CWE-918",
            "ts_vuln_env": "CWE-200",
            "ts_vuln_stack": "CWE-209",
        },
        "quiet": {
            "ts_safe_execfile",
            "ts_safe_read",
            "ts_safe_fetch",
            "ts_safe_env",
            "ts_safe_error",
        },
    },
    "regression_v2_rust.rs": {
        "expected": {
            "rs_vuln_arg_inj": "CWE-88",
            "rs_vuln_shell": "CWE-78",
            "rs_vuln_path": "CWE-22",
            "rs_vuln_ssrf": "CWE-918",
            "rs_vuln_sql": "CWE-89",
        },
        "quiet": {
            "rs_safe_arg_inj",
            "rs_safe_path",
            "rs_safe_ssrf",
            "rs_safe_sql",
        },
    },
    "regression_v3_csharp.cs": {
        "expected": {
            "cs_vuln_arg_inj": "CWE-88",
            "cs_vuln_shell": "CWE-78",
            "cs_vuln_path": "CWE-22",
            "cs_vuln_ssrf": "CWE-918",
            "cs_vuln_sql": "CWE-89",
        },
        "quiet": {
            "cs_safe_arg_inj",
            "cs_safe_path",
            "cs_safe_ssrf",
            "cs_safe_sql",
        },
    },
    "regression_v3_java.java": {
        "expected": {
            "java_vuln_arg_inj": "CWE-88",
            "java_vuln_shell": "CWE-78",
            "java_vuln_path": "CWE-22",
            "java_vuln_ssrf": "CWE-918",
            "java_vuln_sql": "CWE-89",
        },
        "quiet": {
            "java_safe_arg_inj",
            "java_safe_path",
            "java_safe_ssrf",
            "java_safe_sql",
        },
    },
    "regression_v3_kotlin.kt": {
        "expected": {
            "kt_vuln_arg_inj": "CWE-88",
            "kt_vuln_path": "CWE-22",
        },
        "quiet": {
            "kt_safe_arg_inj",
        },
    },
}


def check_corpus(
    corpus_path: Path = CORPUS_PATH,
    *,
    min_entries: int = 150,
    min_go_entries: int = 15,
    min_rust_entries: int = 10,
) -> dict:
    errors: list[str] = []
    if not corpus_path.is_file():
        return {"ok": False, "count": 0, "languages": {}, "errors": [f"missing {corpus_path}"]}

    seen_ids: set[str] = set()
    langs: Counter[str] = Counter()
    categories: Counter[str] = Counter()
    rows = 0

    for lineno, raw in enumerate(corpus_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        rows += 1
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            errors.append(f"line {lineno}: invalid JSON ({e})")
            continue
        for req in ("id", "repo_url", "language", "category", "expected_binaries", "notes"):
            if req not in obj:
                errors.append(f"line {lineno}: missing required key '{req}'")
        rid = str(obj.get("id") or "").strip()
        if not rid:
            errors.append(f"line {lineno}: empty id")
        elif rid in seen_ids:
            errors.append(f"line {lineno}: duplicate id '{rid}'")
        seen_ids.add(rid)

        url = str(obj.get("repo_url") or "")
        if not url.startswith("https://github.com/"):
            errors.append(f"line {lineno}: invalid repo_url '{url}'")

        lang = str(obj.get("language") or "").lower()
        if lang not in _VALID_LANGUAGES:
            errors.append(f"line {lineno}: invalid language '{lang}'")
        else:
            langs[lang] += 1

        if not isinstance(obj.get("expected_binaries"), list):
            errors.append(f"line {lineno}: expected_binaries must be a list")
        categories[str(obj.get("category") or "unknown")] += 1

    if rows < min_entries:
        errors.append(f"corpus has {rows} entries, expected >= {min_entries}")
    if langs.get("go", 0) < min_go_entries:
        errors.append(f"corpus has {langs.get('go', 0)} Go entries, expected >= {min_go_entries}")

    return {
        "ok": not errors,
        "count": rows,
        "languages": dict(sorted(langs.items())),
        "categories": dict(sorted(categories.items())),
        "errors": errors,
    }


def check_accuracy(
    fixtures_dir: Path = FIXTURES_DIR,
    *,
    min_precision: float = 0.95,
    min_recall: float = 0.95,
) -> dict:
    per_cwe: dict[str, dict[str, int]] = {}
    errors: list[str] = []

    def _bucket(cwe: str) -> dict[str, int]:
        return per_cwe.setdefault(cwe, {"tp": 0, "fp": 0, "fn": 0})

    for fname, spec in LABELED_SUITES.items():
        fpath = fixtures_dir / fname
        if not fpath.is_file():
            errors.append(f"missing fixture: {fname}")
            continue
        findings, _cands, analyzed, failed = cli.scan_tree(fpath, no_cache=True)
        if failed > 0 or analyzed != 1:
            errors.append(f"{fname}: incomplete scan (analyzed={analyzed}, failed={failed})")

        # Map tool -> set of CWEs reported on that tool
        reported: dict[str, set[str]] = {}
        for f in findings:
            reported.setdefault(f.tool_name, set()).add(f.cwe)

        expected: dict[str, str] = spec["expected"]
        quiet: set[str] = spec["quiet"]

        for tool, want_cwe in expected.items():
            got = reported.get(tool, set())
            if want_cwe in got:
                _bucket(want_cwe)["tp"] += 1
            else:
                _bucket(want_cwe)["fn"] += 1
                errors.append(f"{fname}: missed {want_cwe} on '{tool}' (got {sorted(got)})")

        for tool in quiet:
            got = reported.get(tool, set())
            for cwe in sorted(got):
                _bucket(cwe)["fp"] += 1
                errors.append(f"{fname}: false positive {cwe} on quiet control '{tool}'")

    total_tp = sum(b["tp"] for b in per_cwe.values())
    total_fp = sum(b["fp"] for b in per_cwe.values())
    total_fn = sum(b["fn"] for b in per_cwe.values())
    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 1.0
    recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 1.0

    if precision < min_precision:
        errors.append(f"precision {precision:.3f} < threshold {min_precision:.3f}")
    if recall < min_recall:
        errors.append(f"recall {recall:.3f} < threshold {min_recall:.3f}")

    cwe_metrics = {}
    for cwe, b in sorted(per_cwe.items()):
        p = b["tp"] / (b["tp"] + b["fp"]) if (b["tp"] + b["fp"]) else 1.0
        r = b["tp"] / (b["tp"] + b["fn"]) if (b["tp"] + b["fn"]) else 1.0
        cwe_metrics[cwe] = {**b, "precision": round(p, 4), "recall": round(r, 4)}

    return {
        "ok": not errors,
        "tp": total_tp,
        "fp": total_fp,
        "fn": total_fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "per_cwe": cwe_metrics,
        "errors": errors,
    }


def check_performance(
    fixtures_dir: Path = FIXTURES_DIR,
    *,
    max_cold_seconds: float = 10.0,
    min_cache_speedup: float = 1.5,
) -> dict:
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="argvguard_reg_cache_") as tmp:
        cache_dir = Path(tmp) / "cache"
        t0 = time.perf_counter()
        cf, _cc, analyzed, failed = cli.scan_tree(fixtures_dir, cache_dir=cache_dir)
        cold_s = time.perf_counter() - t0

        t1 = time.perf_counter()
        wf, _wc, w_analyzed, w_failed = cli.scan_tree(fixtures_dir, cache_dir=cache_dir)
        warm_s = time.perf_counter() - t1

    speedup = cold_s / warm_s if warm_s > 0 else float("inf")
    if len(cf) != len(wf) or analyzed != w_analyzed or failed != w_failed:
        errors.append(
            f"cache parity mismatch: cold=({len(cf)}, {analyzed}, {failed}) "
            f"vs warm=({len(wf)}, {w_analyzed}, {w_failed})"
        )
    if cold_s > max_cold_seconds:
        errors.append(f"cold scan took {cold_s:.2f}s > budget {max_cold_seconds:.2f}s")
    if speedup < min_cache_speedup:
        errors.append(f"cache speedup {speedup:.2f}x < minimum {min_cache_speedup:.2f}x")

    return {
        "ok": not errors,
        "files": analyzed,
        "findings": len(cf),
        "cold_s": round(cold_s, 3),
        "warm_ms": round(warm_s * 1000, 1),
        "speedup": round(speedup, 2),
        "errors": errors,
    }


def format_markdown(result: dict) -> str:
    corpus = result["corpus"]
    acc = result["accuracy"]
    perf = result["performance"]
    langs = ", ".join(f"{k}: {v}" for k, v in corpus["languages"].items())
    lines = [
        "# Q3.5.5 CI Regression Benchmark (Corpus, Multi-CWE Accuracy & Speed)",
        "",
        f"**Status:** {'PASS' if result['ok'] else 'FAIL'}",
        "",
        "## 1. Corpus Manifest (`benchmarks/corpus.jsonl`)",
        f"- **Total MCP servers:** `{corpus['count']}` ({langs})",
        f"- **Manifest valid:** `{corpus['ok']}`",
        "",
        "## 2. Multi-CWE Accuracy Gate (Python + TypeScript)",
        "",
        "| CWE | TP | FP | FN | Precision | Recall |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for cwe, m in acc["per_cwe"].items():
        lines.append(
            f"| `{cwe}` | `{m['tp']}` | `{m['fp']}` | `{m['fn']}` | "
            f"`{m['precision']*100:.1f}%` | `{m['recall']*100:.1f}%` |"
        )
    lines.append(
        f"| **Total** | **`{acc['tp']}`** | **`{acc['fp']}`** | **`{acc['fn']}`** | "
        f"**`{acc['precision']*100:.1f}%`** | **`{acc['recall']*100:.1f}%`** |"
    )
    lines.extend([
        "",
        "## 3. Performance & Cache Gate (`tests/fixtures`)",
        f"- **Files analyzed:** `{perf['files']}` (`{perf['findings']}` findings)",
        f"- **Cold scan:** `{perf['cold_s']:.3f}s`",
        f"- **Warm cache scan:** `{perf['warm_ms']:.1f}ms` (**`{perf['speedup']:.1f}×`** speedup)",
    ])
    all_errs = corpus["errors"] + acc["errors"] + perf["errors"]
    if all_errs:
        lines.extend(["", "## Errors"] + [f"- {e}" for e in all_errs])
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run CI regression gate (corpus, multi-CWE accuracy, speed).")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of Markdown")
    ap.add_argument("--out", default=None, help="optional file path to write the report")
    ap.add_argument("--min-precision", type=float, default=0.95)
    ap.add_argument("--min-recall", type=float, default=0.95)
    ap.add_argument("--max-cold-seconds", type=float, default=10.0)
    ap.add_argument("--min-cache-speedup", type=float, default=1.5)
    args = ap.parse_args(argv)

    corpus = check_corpus()
    acc = check_accuracy(min_precision=args.min_precision, min_recall=args.min_recall)
    perf = check_performance(
        max_cold_seconds=args.max_cold_seconds,
        min_cache_speedup=args.min_cache_speedup,
    )
    res = {
        "ok": bool(corpus["ok"] and acc["ok"] and perf["ok"]),
        "corpus": corpus,
        "accuracy": acc,
        "performance": perf,
    }

    output = json.dumps(res, indent=2) if args.json else format_markdown(res)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(output, encoding="utf-8")
    print(output, end="" if output.endswith("\n") else "\n")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
