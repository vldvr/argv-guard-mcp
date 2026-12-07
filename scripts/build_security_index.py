#!/usr/bin/env python3
"""Build the static Public MCP Security Index site for GitHub Pages.

Reads `benchmarks/corpus.jsonl` (200+ MCP servers across 6 languages) and
`benchmarks/benchmark-v3.1.json` (or `--benchmark`) and writes:
  - `docs/security-index/data.json`
  - `docs/security-index/index.html`

Usage:
    python3 scripts/build_security_index.py
    python3 scripts/build_security_index.py --out-dir docs/security-index
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from argvguard.report.security_index import write_security_index  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the static Public MCP Security Index (GitHub Pages)")
    ap.add_argument("--corpus", default=str(ROOT / "benchmarks" / "corpus.jsonl"))
    ap.add_argument("--benchmark", default=str(ROOT / "benchmarks" / "benchmark-v3.1.json"))
    ap.add_argument("--out-dir", default=str(ROOT / "docs" / "security-index"))
    args = ap.parse_args(argv)

    bench_path = Path(args.benchmark)
    payload = write_security_index(
        corpus_path=Path(args.corpus),
        benchmark_json_path=bench_path if bench_path.is_file() else None,
        out_dir=Path(args.out_dir),
        repo_root=ROOT,
    )
    s = payload["summary"]
    print(
        f"Built MCP Security Index in {args.out_dir}: "
        f"{s['total_cataloged']} cataloged, {s['total_scanned']} scanned "
        f"({s['files_analyzed']} files, {s['reachable_findings']} reachable findings)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
