#!/usr/bin/env python3
"""Reproducible Public MCP Security Benchmark runner for argv-guard v3.0+.

Reads `benchmarks/corpus.jsonl` (205+ public MCP servers across Python,
TypeScript/JavaScript, Go, Rust, C#/.NET, and Java/Kotlin), scans all locally
cached repositories in `.corpus-cache/` with the full 12-CWE pipeline
(`--reachable-only` + `--check-prompts`), and writes:
  - `benchmarks/benchmark-v3.1.json`
  - `benchmarks/mcp-security-benchmark-2026.md`

Usage:
    python3 scripts/run_public_benchmark.py
    python3 scripts/run_public_benchmark.py --cache-dir .corpus-cache --out benchmarks/mcp-security-benchmark-2026.md
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from argvguard import __version__, cli  # noqa: E402

CORPUS_PATH = ROOT / "benchmarks" / "corpus.jsonl"
DEFAULT_CACHE = ROOT / ".corpus-cache"
DEFAULT_MD = ROOT / "benchmarks" / "mcp-security-benchmark-2026.md"
DEFAULT_JSON = ROOT / "benchmarks" / "benchmark-v3.1.json"


def load_corpus(path: Path) -> list[dict]:
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        rows.append(json.loads(s))
    return rows


def _git_remote_url(repo_dir: Path) -> str:
    git_cfg = repo_dir / ".git" / "config"
    if not git_cfg.is_file():
        return ""
    try:
        for line in git_cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s.startswith("url = "):
                return s.split("url = ", 1)[1].strip().removesuffix(".git").rstrip("/").lower()
    except OSError:
        pass
    return ""


def resolve_cached_targets(corpus: list[dict], cache_dir: Path) -> tuple[list[tuple[dict, Path]], list[str]]:
    """Match corpus entries to local checkout paths by exact ID or git remote URL.

    Returns (matched_targets, unscanned_corpus_ids).
    """
    matched: list[tuple[dict, Path]] = []
    unscanned_ids: list[str] = []

    if not cache_dir.is_dir():
        return matched, [r["id"] for r in corpus]

    # Index all local checkout directories by normalized git remote URL
    url_to_dir: dict[str, Path] = {}
    for d in sorted(cache_dir.iterdir()):
        if not d.is_dir() or d.name.startswith("."):
            continue
        remote = _git_remote_url(d)
        if remote and remote not in url_to_dir:
            url_to_dir[remote] = d

    for row in corpus:
        rid = row["id"]
        repo_dir = cache_dir / rid
        if not repo_dir.is_dir():
            remote = str(row.get("repo_url", "")).rstrip("/").lower()
            repo_dir = url_to_dir.get(remote) if remote else None
        if not repo_dir or not repo_dir.is_dir():
            unscanned_ids.append(rid)
            continue
        sub = row.get("subpath")
        target = repo_dir / sub if sub else repo_dir
        if target.exists():
            matched.append((row, target))
        else:
            unscanned_ids.append(rid)

    return matched, unscanned_ids


def _guess_language(repo_dir: Path) -> str:
    counts = Counter()
    for ext, lang in (
        (".py", "python"),
        (".ts", "typescript"),
        (".js", "typescript"),
        (".go", "go"),
        (".rs", "rust"),
        (".cs", "csharp"),
        (".java", "java"),
        (".kt", "kotlin"),
    ):
        for _ in repo_dir.rglob(f"*{ext}"):
            counts[lang] += 1
            if counts[lang] >= 25:
                break
    return counts.most_common(1)[0][0] if counts else "unknown"


def run_benchmark(corpus_path: Path, cache_dir: Path, *, check_prompts: bool = True) -> dict:
    corpus = load_corpus(corpus_path)
    corpus_langs = Counter(r.get("language", "unknown") for r in corpus)
    corpus_cats = Counter(r.get("category", "unknown") for r in corpus)

    targets, unscanned_ids = resolve_cached_targets(corpus, cache_dir)
    repo_results: list[dict] = []
    total_files = 0
    total_failed = 0
    total_reachable = 0
    total_elapsed = 0.0
    cwe_totals: Counter[str] = Counter()
    lang_files: Counter[str] = Counter()
    lang_findings: Counter[str] = Counter()
    lang_repos: Counter[str] = Counter()

    for entry, target_path in targets:
        t0 = time.perf_counter()
        findings, _cands, analyzed, failed = cli.scan_tree(
            target_path,
            warn=lambda _m: None,
            include_tests=False,
            reachable_only=True,
            no_cache=True,
            check_prompts=check_prompts,
        )
        dt = time.perf_counter() - t0

        repo_cwes = Counter(f.cwe for f in findings)
        lang = entry.get("language", "unknown")

        total_files += analyzed
        total_failed += failed
        total_reachable += len(findings)
        total_elapsed += dt
        cwe_totals.update(repo_cwes)
        lang_files[lang] += analyzed
        lang_findings[lang] += len(findings)
        lang_repos[lang] += 1

        repo_results.append({
            "id": entry["id"],
            "language": lang,
            "category": entry.get("category", "unknown"),
            "files_analyzed": analyzed,
            "parse_failures": failed,
            "reachable_findings": len(findings),
            "cwe_counts": dict(sorted(repo_cwes.items())),
            "elapsed_sec": round(dt, 3),
        })

    return {
        "generated_at": date.today().isoformat(),
        "argv_guard_version": __version__,
        "corpus": {
            "total_servers": len(corpus),
            "by_language": dict(sorted(corpus_langs.items())),
            "by_category": dict(sorted(corpus_cats.items())),
        },
        "scanned": {
            "repositories": len(repo_results),
            "unscanned_ids": unscanned_ids,
            "files_analyzed": total_files,
            "parse_failures": total_failed,
            "reachable_findings": total_reachable,
            "elapsed_sec": round(total_elapsed, 2),
            "ms_per_file": round((total_elapsed * 1000.0 / total_files), 2) if total_files else 0.0,
            "check_prompts": check_prompts,
            "by_cwe": dict(sorted(cwe_totals.items(), key=lambda kv: (-kv[1], kv[0]))),
            "by_language": {
                lang: {
                    "repos": lang_repos[lang],
                    "files": lang_files[lang],
                    "reachable_findings": lang_findings[lang],
                }
                for lang in sorted(lang_repos)
            },
        },
        "repositories": sorted(repo_results, key=lambda r: (-r["reachable_findings"], r["id"])),
    }


def render_markdown(data: dict) -> str:
    corp = data["corpus"]
    sc = data["scanned"]
    lines: list[str] = [
        "# Public MCP Security Benchmark (2026)",
        "",
        f"**Date:** {data['generated_at']}  ",
        f"**Analyzer:** `argv-guard` v{data['argv_guard_version']} (Python + TypeScript/JavaScript + Go + Rust + C#/.NET + Java/Kotlin · 12 CWE classes · `--reachable-only --check-prompts`)  ",
        f"**Corpus Manifest:** `{corp['total_servers']}` public MCP servers in [corpus.jsonl](corpus.jsonl)  ",
        f"**Live Scan Snapshot:** `{sc['repositories']}` locally cached repositories (`{sc['files_analyzed']:,}` source files, `{sc['parse_failures']}` parse errors, `{sc['elapsed_sec']}s` cold wall-clock / `{sc['ms_per_file']}ms` per file)",
        "",
        "---",
        "",
        f"## 1. Corpus Composition (`{corp['total_servers']}` Public MCP Servers)",
        "",
        "| Language | Servers in Manifest | Share |",
        "| --- | ---: | ---: |",
    ]
    total_s = max(1, corp["total_servers"])
    for lang, cnt in corp["by_language"].items():
        lines.append(f"| `{lang}` | `{cnt}` | `{cnt * 100.0 / total_s:.1f}%` |")
    lines.append(f"| **Total** | **`{corp['total_servers']}`** | **`100.0%`** |")

    lines += [
        "",
        "---",
        "",
        "## 2. Live Multi-CWE Scan Results (`--reachable-only --check-prompts`)",
        "",
        "### By Language (Cached Snapshot)",
        "",
        "| Language | Repos Scanned | Source Files | Reachable Findings |",
        "| --- | ---: | ---: | ---: |",
    ]
    for lang, stats in sc["by_language"].items():
        lines.append(
            f"| `{lang}` | `{stats['repos']}` | `{stats['files']:,}` | `{stats['reachable_findings']}` |"
        )
    lines.append(
        f"| **Total** | **`{sc['repositories']}`** | **`{sc['files_analyzed']:,}`** | **`{sc['reachable_findings']}`** |"
    )

    lines += [
        "",
        "### By Threat Class (CWE)",
        "",
        "| Threat Class | Reachable Findings | Share |",
        "| --- | ---: | ---: |",
    ]
    total_f = max(1, sc["reachable_findings"])
    for cwe, cnt in sc["by_cwe"].items():
        lines.append(f"| `{cwe}` | `{cnt}` | `{cnt * 100.0 / total_f:.1f}%` |")
    if not sc["by_cwe"]:
        lines.append("| *(none)* | `0` | `0.0%` |")

    lines += [
        "",
        "---",
        "",
        "## 3. Version Dynamics (`v1.0` → `v3.1`)",
        "",
        "| Release | Languages | Threat Classes (CWE) | Corpus Size | Key Precision & Coverage Milestones |",
        "| --- | --- | --- | ---: | --- |",
        "| `v1.0.0` | Python, TS/JS, Go | 6 (`CWE-88/78/22/918/200/209`) | `105` | Initial 72-repo audit (9,340 files, 140 reachable findings), SARIF 2.1.0, `verify-fix`, dynamic canary PoC |",
        "| `v1.1.0` | Python, TS/JS, Go | 6 | `105` | Python normalized allowlist guards (`awslabs/mcp`), Go interprocedural helper taint filtering |",
        "| `v1.2.0` | Python, TS/JS, Go | 11 (+`CWE-306/346/942/89/943`) | `105` | Tier-1 22-repo audit (4,315 files, 0 parse errors), SSRF v2 redirect bypass, 4 FP fixes |",
        "| `v1.5.0` | Python, TS/JS, Go | 12 (+`CWE-74`) | `105` | Tool Poisoning (`--check-prompts`), Rug-Pull schema diff (`verify-schema`), experimental stdio Runtime Guard (`proxy`) |",
        "| `v2.0.0` | Python, TS/JS, Go, **Rust** | 12 | `155` | Zero-dependency Rust backend (`rmcp`/`#[tool]`), official `pre-commit` hooks, Marketplace-ready Action, 155-server benchmark |",
        "| `v3.0.x` | Python, TS/JS, Go, Rust, **C#/.NET**, **Java/Kotlin** | 12 | `205` | 6-language SAST, `.argv-guard.yml` + `init` (>3.2× CWE-346 noise reduction), `audit-surface` (Lethal Trifecta), `proxy` v2, 30-binary CLI KB, Public MCP Security Index |",
        f"| `v3.1.0` | All **6 languages** live-hardened | 12 | `{corp['total_servers']}` | Live field hardening across 150+ repos (all 6 languages), 156× C#/Java/Rust BFS fan-out FP reduction, `os.walk` pruning + parallel TS/JS sharding, 102-case CI regression gate + `audit-surface`/`proxy` v2 gates, client proxy presets |",
        "",
        "---",
        "",
        "## 4. Coordinated Disclosure & Remediation Tracking",
        "",
        "| Case ID | Category | Language | Primary CWE(s) | Severity | Status |",
        "| --- | --- | --- | --- | --- | --- |",
        "| `AG-2026-001` | Git MCP server (`git_pull` / `git_fetch`) | Python | `CWE-88` | Critical | Reported (2026-12-06) |",
        "| `AG-2026-002` | Ripgrep search MCP server (`executeRipgrep`) | TypeScript | `CWE-88` | Critical | Reported (2026-12-06) |",
        "| `AG-2026-003` | Kubernetes & Helm MCP server (`kubectl`/`helm`) | Python | `CWE-88` | High | Reported via email (2026-12-07) |",
        "| `AG-2026-004` | Kubernetes MCP server (`port-forward`/`k8s_cp`) | Python | `CWE-88`, `CWE-22` | High | Reported via GHSA (2026-12-06) |",
        "| `AG-2026-005` | HTTP/cURL wrapper MCP server (`executeCurl`) | TypeScript | `CWE-88` | High | Reported via email (2026-12-07) |",
        "| `AG-2026-006` | Project scaffolding MCP server | Python | `CWE-918`, `CWE-22` | High | Reported via email (2026-12-07) |",
        "| `AG-2026-007` | Multi-SQL database MCP server (`executeRead` / `classifySql`) | TypeScript | `CWE-89` | High | Reported via email (2026-12-07) |",
        "| `AG-2026-008` | JDBC database MCP server (`read_query` missing `setReadOnly`) | Java | `CWE-89` | High | Verified · Ready for disclosure |",
        "",
        "---",
        "",
        "## 5. Top Repositories by Reachable Findings (Snapshot)",
        "",
        "| Repository | Language | Files | Reachable | CWE Breakdown | Time |",
        "| --- | --- | ---: | ---: | --- | ---: |",
    ]
    top_repos = [r for r in data["repositories"] if r["reachable_findings"] > 0][:20]
    for r in top_repos:
        cwe_str = ", ".join(f"`{k}`: {v}" for k, v in r["cwe_counts"].items())
        lines.append(
            f"| `{r['id']}` | `{r['language']}` | `{r['files_analyzed']}` | `{r['reachable_findings']}` | {cwe_str} | `{r['elapsed_sec']}s` |"
        )

    lines += [
        "",
        "---",
        "",
        "## 6. Reproduce This Benchmark",
        "",
        "```sh",
        f"# 1. Run CI regression gate ({corp['total_servers']}-server manifest + 102-case 6-language accuracy + audit-surface/proxy v2 + cache speedup)",
        "python3 scripts/regression_gate.py",
        "",
        "# 2. Re-run the full benchmark on locally cached repositories",
        "python3 scripts/run_public_benchmark.py",
        "```",
        "",
    ]
    return "\n".join(lines)


def redact_undisclosed_repos(data: dict, disclosed_ids: set[str] | None = None) -> dict:
    """Anonymize repository IDs with reachable_findings > 0 unless explicitly disclosed."""
    allowed = {d.lower() for d in (disclosed_ids or set())}
    out = dict(data)
    redacted_repos: list[dict] = []
    idx = 0
    for r in data.get("repositories", []):
        row = dict(r)
        rid = str(row.get("id", ""))
        base = rid.rsplit("-", 1)[0] if "-" in rid else rid
        if int(row.get("reachable_findings", 0)) > 0 and rid.lower() not in allowed and base.lower() not in allowed:
            idx += 1
            row["id"] = f"undisclosed-mcp-{idx:02d}"
            row["redacted"] = True
        redacted_repos.append(row)
    out["repositories"] = redacted_repos
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run reproducible argv-guard v3.0 public MCP security benchmark")
    ap.add_argument("--corpus", type=Path, default=CORPUS_PATH)
    ap.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    ap.add_argument("--out", type=Path, default=DEFAULT_MD)
    ap.add_argument("--json-out", type=Path, default=DEFAULT_JSON)
    ap.add_argument("--no-prompts", action="store_true", help="skip --check-prompts during benchmark")
    ap.add_argument("--no-redact", action="store_true", help="do not anonymize undisclosed repos with findings (private use only)")
    args = ap.parse_args(argv)

    data = run_benchmark(args.corpus, args.cache_dir, check_prompts=not args.no_prompts)
    if not args.no_redact:
        data = redact_undisclosed_repos(data)
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md = render_markdown(data)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(md, encoding="utf-8")

    sc = data["scanned"]
    print(
        f"Benchmark complete: {data['corpus']['total_servers']} corpus servers, "
        f"{sc['repositories']} cached repos scanned ({sc['files_analyzed']} files, "
        f"{sc['reachable_findings']} reachable findings in {sc['elapsed_sec']}s)."
    )
    print(f"Wrote {args.out} and {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
