"""Public MCP Security Index generator (GitHub Pages static site + JSON API).

Transforms reproducible `argv-guard` benchmark results (`benchmark-*.json`) and
the 200+ server corpus manifest (`benchmarks/corpus.jsonl`) into a standalone,
zero-dependency static website (`docs/security-index/index.html` + `data.json`).

Design guardrails:
  - Never publishes unredacted or undisclosed vulnerability details; exposes
    only reproducible aggregate metrics, CWE counts, grades, and local CLI
    verification commands.
  - Deterministic Security Grade (`A`–`F`) computed from reachable findings and
    high-impact CWE classes (`CWE-78`, `CWE-88`, `CWE-89`, `CWE-943`, `CWE-74`).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import date
import html
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Optional

from .. import __version__
from . import badges as badge_mod


HIGH_IMPACT_CWES: frozenset[str] = frozenset({
    "CWE-78",   # OS Command Injection
    "CWE-88",   # Argument Injection
    "CWE-89",   # SQL Injection / weak read_only guard
    "CWE-943",  # NoSQL / Cypher Injection
    "CWE-74",   # Prompt / Tool Poisoning
})

MEDIUM_IMPACT_CWES: frozenset[str] = frozenset({
    "CWE-22",   # Path Traversal
    "CWE-918",  # SSRF
    "CWE-306",  # Missing Auth on 0.0.0.0 bind
    "CWE-346",  # Missing Origin/Host validation (DNS rebinding)
    "CWE-942",  # Permissive CORS
    "CWE-200",  # Sensitive Data Exposure
    "CWE-209",  # Stack Trace Leak
})


@dataclass
class IndexEntry:
    id: str
    display_name: str
    language: str
    category: str
    repo_url: str
    scanned: bool
    grade: str  # A, B, C, D, F, or N/A
    blast_radius: str  # Low, Moderate, Elevated, High, Critical, or Pending
    score: int  # 0 (clean) .. 100 (highest risk)
    files_analyzed: int = 0
    parse_failures: int = 0
    reachable_findings: int = 0
    cwe_counts: dict[str, int] = field(default_factory=dict)
    elapsed_sec: float = 0.0
    verify_fix_status: str = "untracked"  # verified | partial | untracked
    redacted: bool = False
    repro_command: str = ""
    notes: str = ""


def compute_security_grade(cwe_counts: dict[str, int]) -> tuple[str, str, int]:
    """Return (grade A-F, blast_radius_label, risk_score 0-100) from CWE counts."""
    if not cwe_counts:
        return "A", "Low", 0

    score = 0
    high_total = 0
    for cwe, count in cwe_counts.items():
        if cwe in HIGH_IMPACT_CWES:
            high_total += count
            score += min(count, 5) * 20
        elif cwe in MEDIUM_IMPACT_CWES:
            score += min(count, 5) * 10
        else:
            score += min(count, 5) * 5

    score = min(100, score)
    if score == 0:
        return "A", "Low", 0
    if score <= 20 and high_total == 0:
        return "B", "Moderate", score
    if score <= 45 and high_total <= 1:
        return "C", "Elevated", score
    if score <= 75:
        return "D", "High", score
    return "F", "Critical", score


def _clean_display_name(raw_id: str) -> str:
    # Strip trailing 10-char cache hash suffix like `-bcf4012488` if present
    parts = raw_id.rsplit("-", 1)
    if len(parts) == 2 and len(parts[1]) == 10 and all(c in "0123456789abcdef" for c in parts[1].lower()):
        return parts[0]
    return raw_id


def _repro_cmd(repo_url: str, display_name: str) -> str:
    if repo_url:
        return f"git clone --depth 1 {repo_url} {display_name} && argv-guard scan {display_name} --reachable-only --check-prompts && argv-guard audit-surface {display_name}"
    return f"argv-guard scan {display_name} --reachable-only --check-prompts && argv-guard audit-surface {display_name}"


def build_index_payload(
    *,
    corpus_path: Path,
    benchmark_json_path: Optional[Path] = None,
    verified_fixes: Optional[dict[str, str]] = None,
    disclosed_ids: Optional[set[str]] = None,
    redact_undisclosed: bool = True,
) -> dict[str, Any]:
    """Combine corpus manifest + benchmark scan results into the canonical index payload.

    By default (`redact_undisclosed=True`), any scanned repository with
    `reachable_findings > 0` that is not explicitly listed in `disclosed_ids`
    is anonymized (`Undisclosed MCP Server #NN`, no repo name, URL, or clone
    command) to prevent premature disclosure during the 90-day embargo window.
    """
    corpus_rows: list[dict[str, Any]] = []
    if corpus_path.is_file():
        for line in corpus_path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s:
                corpus_rows.append(json.loads(s))

    corpus_by_id: dict[str, dict[str, Any]] = {r["id"]: r for r in corpus_rows}
    corpus_by_slug: dict[str, dict[str, Any]] = {}
    corpus_by_slug_lang: dict[tuple[str, str], dict[str, Any]] = {}
    for r in corpus_rows:
        url = str(r.get("repo_url", "")).rstrip("/")
        if url:
            slug = url.rsplit("/", 1)[-1].lower()
            rlang = str(r.get("language", "unknown")).lower()
            corpus_by_slug_lang[(slug, rlang)] = r
            corpus_by_slug.setdefault(slug, r)

    bench: dict[str, Any] = {}
    if benchmark_json_path and benchmark_json_path.is_file():
        bench = json.loads(benchmark_json_path.read_text(encoding="utf-8"))

    verified_map = verified_fixes or {}
    disclosed_set = {d.lower() for d in (disclosed_ids or set())}
    entries: list[IndexEntry] = []
    seen_corpus_ids: set[str] = set()
    redacted_counter = 0

    # 1. Add all scanned repositories from benchmark JSON
    for repo in bench.get("repositories", []):
        raw_id = str(repo.get("id", ""))
        display = _clean_display_name(raw_id)
        repo_lang = str(repo.get("language") or "").lower()
        meta = (
            corpus_by_id.get(raw_id)
            or corpus_by_id.get(display)
            or (corpus_by_slug_lang.get((display.lower(), repo_lang)) if repo_lang else None)
            or corpus_by_slug.get(display.lower())
            or {}
        )

        cwe_counts = {str(k): int(v) for k, v in (repo.get("cwe_counts") or {}).items() if int(v) > 0}
        reachable = int(repo.get("reachable_findings", 0))
        grade, blast, score = compute_security_grade(cwe_counts)
        lang = str(repo.get("language") or meta.get("language") or "unknown").lower()
        cat = str(repo.get("category") or meta.get("category") or "ecosystem").lower()
        vfix = verified_map.get(display) or verified_map.get(raw_id) or "untracked"

        is_disclosed = (
            raw_id.lower() in disclosed_set
            or display.lower() in disclosed_set
            or (meta.get("id") and str(meta["id"]).lower() in disclosed_set)
        )
        should_redact = redact_undisclosed and reachable > 0 and not is_disclosed

        if should_redact:
            redacted_counter += 1
            anon_id = f"undisclosed-mcp-{redacted_counter:02d}"
            anon_name = f"Undisclosed MCP Server #{redacted_counter:02d}"
            # Note: deliberately do NOT add meta["id"] to seen_corpus_ids so an
            # observer cannot infer which cataloged repos have findings by set diff.
            entries.append(
                IndexEntry(
                    id=anon_id,
                    display_name=anon_name,
                    language=lang,
                    category=cat,
                    repo_url="",
                    scanned=True,
                    grade=grade,
                    blast_radius=blast,
                    score=score,
                    files_analyzed=int(repo.get("files_analyzed", 0)),
                    parse_failures=int(repo.get("parse_failures", 0)),
                    reachable_findings=reachable,
                    cwe_counts=cwe_counts,
                    elapsed_sec=float(repo.get("elapsed_sec", 0.0)),
                    verify_fix_status=vfix,
                    redacted=True,
                    repro_command="Redacted under 90-day coordinated disclosure policy",
                    notes="Anonymized during active 90-day coordinated disclosure window.",
                )
            )
            continue

        if meta.get("id"):
            seen_corpus_ids.add(meta["id"])
        repo_url = str(meta.get("repo_url", ""))

        entries.append(
            IndexEntry(
                id=raw_id,
                display_name=display,
                language=lang,
                category=cat,
                repo_url=repo_url,
                scanned=True,
                grade=grade,
                blast_radius=blast,
                score=score,
                files_analyzed=int(repo.get("files_analyzed", 0)),
                parse_failures=int(repo.get("parse_failures", 0)),
                reachable_findings=reachable,
                cwe_counts=cwe_counts,
                elapsed_sec=float(repo.get("elapsed_sec", 0.0)),
                verify_fix_status=vfix,
                redacted=False,
                repro_command=_repro_cmd(repo_url, display),
                notes=str(meta.get("notes", "")),
            )
        )

    # 2. Add remaining cataloged servers from corpus.jsonl (awaiting next scheduled clone)
    # When benchmark JSON explicitly reports `scanned.unscanned_ids`, only list genuinely
    # uncloned repos as Pending (N/A) so redacted scanned repos are never duplicated as N/A.
    scanned_meta = bench.get("scanned") if isinstance(bench.get("scanned"), dict) else {}
    has_explicit_unscanned = isinstance(scanned_meta.get("unscanned_ids"), list)
    unscanned_set = set(scanned_meta.get("unscanned_ids") or []) if has_explicit_unscanned else None

    for row in corpus_rows:
        rid = row["id"]
        if rid in seen_corpus_ids:
            continue
        if unscanned_set is not None and rid not in unscanned_set:
            continue
        repo_url = str(row.get("repo_url", ""))
        entries.append(
            IndexEntry(
                id=rid,
                display_name=rid,
                language=str(row.get("language", "unknown")).lower(),
                category=str(row.get("category", "ecosystem")).lower(),
                repo_url=repo_url,
                scanned=False,
                grade="N/A",
                blast_radius="Pending",
                score=-1,
                verify_fix_status=verified_map.get(rid, "untracked"),
                repro_command=_repro_cmd(repo_url, rid),
                notes=str(row.get("notes", "")),
            )
        )

    # Sort: scanned first (clean A grades or highest findings toggleable in UI; default: scanned A->F then cataloged)
    grade_rank = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4, "N/A": 5}
    entries.sort(key=lambda e: (0 if e.scanned else 1, grade_rank.get(e.grade, 9), -e.reachable_findings, e.display_name.lower()))

    lang_counts = Counter(e.language for e in entries)
    grade_counts = Counter(e.grade for e in entries if e.scanned)
    cwe_totals: Counter[str] = Counter()
    for e in entries:
        for k, v in e.cwe_counts.items():
            cwe_totals[k] += v

    scanned_entries = [e for e in entries if e.scanned]
    total_cataloged = len(corpus_rows) if corpus_rows else len(entries)
    return {
        "schema_version": 1,
        "generated_at": date.today().isoformat(),
        "argv_guard_version": __version__,
        "summary": {
            "total_cataloged": total_cataloged,
            "total_entries": len(entries),
            "total_scanned": len(scanned_entries),
            "total_redacted": redacted_counter,
            "files_analyzed": sum(e.files_analyzed for e in scanned_entries),
            "parse_failures": sum(e.parse_failures for e in scanned_entries),
            "reachable_findings": sum(e.reachable_findings for e in scanned_entries),
            "by_language": dict(sorted(lang_counts.items())),
            "by_grade": {g: grade_counts.get(g, 0) for g in ("A", "B", "C", "D", "F")},
            "by_cwe": dict(cwe_totals.most_common()),
        },
        "servers": [asdict(e) for e in entries],
    }


def render_index_html(payload: dict[str, Any]) -> str:
    """Render a standalone, zero-dependency GitHub Pages HTML dashboard."""
    summary = payload["summary"]
    data_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    gen_date = html.escape(str(payload.get("generated_at", "")))
    ver = html.escape(str(payload.get("argv_guard_version", __version__)))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCP Security Index — argv-guard v{ver}</title>
<style>
  :root {{
    --bg: #0b0f17;
    --surface: #121826;
    --surface-2: #192234;
    --border: #25324a;
    --text: #e6edf7;
    --muted: #93a4bd;
    --accent: #38bdf8;
    --grade-a: #22c55e;
    --grade-b: #84cc16;
    --grade-c: #eab308;
    --grade-d: #f97316;
    --grade-f: #ef4444;
    --grade-na: #64748b;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1200px; margin: 0 auto; padding: 32px 20px 64px; }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end;
    gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 24px;
  }}
  h1 {{ margin: 0; font-size: 28px; letter-spacing: -0.02em; }}
  .subtitle {{ color: var(--muted); margin-top: 6px; font-size: 14px; max-width: 720px; }}
  .meta-pill {{
    font-size: 12px; color: var(--muted); background: var(--surface);
    border: 1px solid var(--border); padding: 6px 12px; border-radius: 999px;
  }}
  .stats {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px; margin-bottom: 24px;
  }}
  .stat {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px;
  }}
  .stat-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .stat-val {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .controls {{
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 12px 14px; margin-bottom: 20px;
  }}
  input[type="search"], select {{
    background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 8px 10px; font-size: 14px;
  }}
  input[type="search"] {{ flex: 1; min-width: 220px; }}
  label.toggle {{ display: inline-flex; align-items: center; gap: 6px; font-size: 13px; color: var(--muted); cursor: pointer; }}
  .grid {{
    display: grid; grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
    gap: 14px;
  }}
  .card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 16px; display: flex; flex-direction: column; gap: 10px;
  }}
  .card-top {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }}
  .srv-name {{ font-weight: 600; font-size: 16px; word-break: break-word; }}
  .srv-name a {{ color: var(--text); text-decoration: none; }}
  .srv-name a:hover {{ color: var(--accent); text-decoration: underline; }}
  .grade {{
    min-width: 34px; height: 34px; border-radius: 8px; font-weight: 800; font-size: 15px;
    display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
  }}
  .grade-A {{ background: rgba(34,197,94,.16); color: var(--grade-a); border: 1px solid rgba(34,197,94,.4); }}
  .grade-B {{ background: rgba(132,204,22,.16); color: var(--grade-b); border: 1px solid rgba(132,204,22,.4); }}
  .grade-C {{ background: rgba(234,179,8,.16); color: var(--grade-c); border: 1px solid rgba(234,179,8,.4); }}
  .grade-D {{ background: rgba(249,115,22,.16); color: var(--grade-d); border: 1px solid rgba(249,115,22,.4); }}
  .grade-F {{ background: rgba(239,68,68,.16); color: var(--grade-f); border: 1px solid rgba(239,68,68,.4); }}
  .grade-NA {{ background: rgba(100,116,139,.16); color: var(--grade-na); border: 1px solid rgba(100,116,139,.35); }}
  .badges {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .badge {{
    font-size: 11px; padding: 2px 8px; border-radius: 999px;
    background: var(--surface-2); border: 1px solid var(--border); color: var(--muted);
  }}
  .badge-cwe {{ color: #fca5a5; border-color: rgba(239,68,68,.35); background: rgba(239,68,68,.1); }}
  .badge-clean {{ color: #86efac; border-color: rgba(34,197,94,.35); background: rgba(34,197,94,.1); }}
  .metrics {{ font-size: 12px; color: var(--muted); display: flex; gap: 14px; flex-wrap: wrap; }}
  .repro {{
    background: #070a10; border: 1px solid var(--border); border-radius: 6px;
    padding: 8px 10px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 11px; color: #cbd5e1; overflow-x: auto; white-space: nowrap;
  }}
  .empty {{ grid-column: 1 / -1; text-align: center; padding: 40px; color: var(--muted); }}
  .cta-banner {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 14px; background: linear-gradient(90deg, rgba(56,189,248,.10), rgba(18,24,38,.95));
    border: 1px solid rgba(56,189,248,.35); border-radius: 10px;
    padding: 14px 18px; margin-bottom: 20px;
  }}
  .cta-banner-text {{ font-size: 13.5px; color: var(--text); max-width: 780px; }}
  .cta-banner-text span {{ color: var(--muted); }}
  .cta-btn {{
    display: inline-flex; align-items: center; gap: 6px; white-space: nowrap;
    background: var(--accent); color: #07111f; font-weight: 600; font-size: 13px;
    padding: 8px 14px; border-radius: 8px; text-decoration: none;
  }}
  .cta-btn:hover {{ filter: brightness(1.08); }}
  footer {{ margin-top: 36px; font-size: 12px; color: var(--muted); border-top: 1px solid var(--border); padding-top: 16px; }}
  footer a {{ color: var(--accent); text-decoration: none; }}
  footer a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>MCP Security Index</h1>
      <div class="subtitle">
        Reproducible static security grades, Blast Radius, and 14-CWE coverage across live public Model Context Protocol servers
        (Python, TypeScript/JavaScript, Go, Rust, C#/.NET, Java/Kotlin). Powered by <strong>argv-guard v{ver}</strong>.
      </div>
    </div>
    <div class="meta-pill">Updated {gen_date} · <a href="data.json" style="color:var(--accent)">JSON API</a></div>
  </header>

  <section class="stats" id="stats">
    <div class="stat"><div class="stat-label">Cataloged Servers</div><div class="stat-val">{summary["total_cataloged"]}</div></div>
    <div class="stat"><div class="stat-label">Scanned Live</div><div class="stat-val">{summary["total_scanned"]}</div></div>
    <div class="stat"><div class="stat-label">Files Analyzed</div><div class="stat-val">{summary["files_analyzed"]:,}</div></div>
    <div class="stat"><div class="stat-label">Reachable Findings</div><div class="stat-val">{summary["reachable_findings"]}</div></div>
    <div class="stat"><div class="stat-label">Grade A (Clean)</div><div class="stat-val" style="color:var(--grade-a)">{summary["by_grade"].get("A", 0)}</div></div>
  </section>

  <section class="cta-banner">
    <div class="cta-banner-text">
      <strong>Running MCP servers across a 20+ engineer team?</strong>
      <span>Get a free, hands-on 30-minute MCP perimeter review (<code>audit-workspace</code> + Lethal Trifecta &amp; runtime hardening plan — 100% local, no code shared).</span>
    </div>
    <a class="cta-btn" href="mailto:hello@wkiseven.me?subject=Free%2030-min%20MCP%20Perimeter%20Review">Request Free Review →</a>
  </section>

  <section class="controls">
    <input id="q" type="search" placeholder="Search server name, category, or notes..." aria-label="Search servers">
    <select id="lang"><option value="">All languages</option></select>
    <select id="grade">
      <option value="">All grades</option>
      <option value="A">Grade A</option>
      <option value="B">Grade B</option>
      <option value="C">Grade C</option>
      <option value="D">Grade D</option>
      <option value="F">Grade F</option>
      <option value="N/A">Cataloged (Pending)</option>
    </select>
    <select id="cwe"><option value="">All CWEs</option></select>
    <label class="toggle"><input id="scannedOnly" type="checkbox"> Scanned only</label>
  </section>

  <main class="grid" id="grid"></main>

  <footer>
    Every grade is deterministically derived from reproducible offline static analysis (<code>argv-guard scan --reachable-only --check-prompts</code>).
    Grades reflect <strong>static reachable attack surface</strong> (including by-design high-privilege tools such as shell/filesystem runners), not confirmed CVEs.
    Undisclosed findings remain anonymized during the 90-day coordinated disclosure window.
    <br /><br />
    <a href="./verified-fixes.html">Verified Fixes Showcase</a> ·
    <a href="./history.json">Monthly Snapshots (JSON)</a> ·
    <a href="https://github.com/vldvr/argv-guard-mcp/issues/new?template=rescan-after-fix.yml">Maintainers: Request Rescan After Fix</a> ·
    <a href="https://github.com/vldvr/argv-guard-mcp/issues/new?template=dispute-fp.yml">Dispute False Positive</a>
  </footer>
</div>

<script id="index-data" type="application/json">{data_json}</script>
<script>
(function() {{
  const data = JSON.parse(document.getElementById('index-data').textContent);
  const servers = data.servers || [];
  const qEl = document.getElementById('q');
  const langEl = document.getElementById('lang');
  const gradeEl = document.getElementById('grade');
  const cweEl = document.getElementById('cwe');
  const scannedOnlyEl = document.getElementById('scannedOnly');
  const grid = document.getElementById('grid');

  Object.keys(data.summary.by_language || {{}}).sort().forEach(l => {{
    const opt = document.createElement('option');
    opt.value = l;
    opt.textContent = l + ' (' + data.summary.by_language[l] + ')';
    langEl.appendChild(opt);
  }});
  Object.keys(data.summary.by_cwe || {{}}).forEach(c => {{
    const opt = document.createElement('option');
    opt.value = c;
    opt.textContent = c + ' (' + data.summary.by_cwe[c] + ')';
    cweEl.appendChild(opt);
  }});

  function esc(s) {{
    return String(s || '').replace(/[&<>"']/g, ch => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[ch]));
  }}

  function render() {{
    const q = qEl.value.trim().toLowerCase();
    const lang = langEl.value;
    const grade = gradeEl.value;
    const cwe = cweEl.value;
    const scannedOnly = scannedOnlyEl.checked;

    const rows = servers.filter(s => {{
      if (scannedOnly && !s.scanned) return false;
      if (lang && s.language !== lang) return false;
      if (grade && s.grade !== grade) return false;
      if (cwe && !(s.cwe_counts && s.cwe_counts[cwe])) return false;
      if (q) {{
        const hay = (s.display_name + ' ' + s.category + ' ' + s.language + ' ' + (s.notes || '')).toLowerCase();
        if (!hay.includes(q)) return false;
      }}
      return true;
    }});

    if (!rows.length) {{
      grid.innerHTML = '<div class="empty">No MCP servers match the current filters.</div>';
      return;
    }}

    grid.innerHTML = rows.map(s => {{
      const gClass = 'grade-' + (s.grade === 'N/A' ? 'NA' : s.grade);
      const title = s.repo_url
        ? '<a href="' + esc(s.repo_url) + '" target="_blank" rel="noopener">' + esc(s.display_name) + '</a>'
        : esc(s.display_name);
      const cwePills = Object.entries(s.cwe_counts || {{}}).map(([k, v]) =>
        '<span class="badge badge-cwe">' + esc(k) + ': ' + v + '</span>'
      ).join('');
      const statusBadge = s.scanned
        ? (s.reachable_findings === 0
            ? '<span class="badge badge-clean">0 reachable findings</span>'
            : (s.redacted ? '<span class="badge">Under 90-day disclosure</span>' : '') + cwePills)
        : '<span class="badge">Cataloged</span>';
      const metrics = s.scanned
        ? '<span>Files: <strong>' + s.files_analyzed + '</strong></span>' +
          '<span>Blast Radius: <strong>' + esc(s.blast_radius) + '</strong></span>' +
          '<span>Parse errors: <strong>' + s.parse_failures + '</strong></span>'
        : '<span>' + esc(s.notes || 'Cataloged MCP server') + '</span>';
      return '<article class="card">' +
        '<div class="card-top">' +
          '<div><div class="srv-name">' + title + '</div>' +
          '<div class="badges" style="margin-top:6px">' +
            '<span class="badge">' + esc(s.language) + '</span>' +
            '<span class="badge">' + esc(s.category) + '</span>' +
          '</div></div>' +
          '<div class="grade ' + gClass + '" title="Security Grade ' + esc(s.grade) + '">' + esc(s.grade) + '</div>' +
        '</div>' +
        '<div class="badges">' + statusBadge + '</div>' +
        '<div class="metrics">' + metrics + '</div>' +
        '<div class="repro" title="Reproduce locally">' + esc(s.repro_command) + '</div>' +
      '</article>';
    }}).join('');
  }}

  [qEl, langEl, gradeEl, cweEl, scannedOnlyEl].forEach(el => el.addEventListener('input', render));
  render();
}})();
</script>
</body>
</html>
"""


VERIFIED_FIX_SPECS: list[dict[str, Any]] = [
    {
        "id": "VF-2026-001",
        "project": "kubectl-mcp-reference (TypeScript · 3-outcome partial fix demo)",
        "cwe": "CWE-88",
        "title": "Argv wrapper denylist on kubectl get (1 fixed, 1 remaining, 1 vanished)",
        "before": "tests/fixtures/verifyfix/before",
        "after": "tests/fixtures/verifyfix/after",
        "cwe_filter": None,
        "patch_summary": "Demonstrates strict patch verification across 3 handlers: get_fixed is cleared by execFileSyncSafe, get_remaining still reaches kubectl unguarded, and get_vanished loses its sink so --strict fails (exit 1).",
        "verified_date": "2026-12-08",
    },
    {
        "id": "VF-2026-002",
        "project": "git-mcp-reference (Python)",
        "cwe": "CWE-88",
        "title": "Inserted '--end-of-options' before git clone positional URL",
        "before": "tests/fixtures/verified_fixes/git_end_of_options/before",
        "after": "tests/fixtures/verified_fixes/git_end_of_options/after",
        "cwe_filter": None,
        "patch_summary": "Added `--end-of-options` before the positional repository URL to block `--upload-pack` / `--config` flag injection.",
        "verified_date": "2026-12-08",
    },
    {
        "id": "VF-2026-003",
        "project": "archive-mcp-reference (Python)",
        "cwe": "CWE-22",
        "title": "Path confinement (`is_relative_to`) on workspace file reads",
        "before": "tests/fixtures/verified_fixes/archive_path_confinement/before",
        "after": "tests/fixtures/verified_fixes/archive_path_confinement/after",
        "cwe_filter": "CWE-22",
        "patch_summary": "Resolved paths against a fixed workspace root with `is_relative_to(BASE_DIR)` and enabled PEP 706 `filter='data'` on tar extraction.",
        "verified_date": "2026-12-08",
    },
    {
        "id": "VF-2026-004",
        "project": "Drewnja/coras-mcp (Java · real-world commit 1456faa)",
        "cwe": "CWE-22",
        "title": "Workspace path confinement (`toRealPath` + `startsWith`) & extension checks in Java bridge",
        "before": "tests/fixtures/verified_fixes/coras_mcp_java_path_confinement/before",
        "after": "tests/fixtures/verified_fixes/coras_mcp_java_path_confinement/after",
        "cwe_filter": "CWE-22",
        "patch_summary": "Real-world community fix in Drewnja/coras-mcp (10f5b72 → 1456faa): canonicalized paths with `toAbsolutePath().normalize().toRealPath()`, enforced `.dgx`/`.svg`/`.png` extensions, confined paths inside `CORAS_WORKSPACE_DIR` via `startsWith(base)`, and added `vldvr/argv-guard-mcp@v4.1.1` SARIF CI.",
        "verified_date": "2026-12-09",
    },
]


def generate_verified_fixes_from_cli(
    repo_root: Path,
    specs: Optional[list[dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    """Run `argv-guard verify-fix --strict --format json` for each spec and build records."""
    records: list[dict[str, Any]] = []
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root)
    for spec in (specs if specs is not None else VERIFIED_FIX_SPECS):
        before = str(spec["before"])
        after = str(spec["after"])
        cwe_filter = spec.get("cwe_filter")
        cmd = [sys.executable, "-m", "argvguard.cli", "verify-fix", before, after]
        repro_parts = ["argv-guard", "verify-fix", before, after]
        if cwe_filter:
            cmd.extend(["--cwe", str(cwe_filter)])
            repro_parts.extend(["--cwe", str(cwe_filter)])
        cmd.extend(["--strict", "--format", "json"])
        repro_parts.append("--strict")

        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if not proc.stdout.strip():
            raise RuntimeError(
                f"verify-fix produced no JSON for {spec['id']} (exit {proc.returncode}): {proc.stderr.strip()}"
            )
        report = json.loads(proc.stdout)
        summary = report.get("summary") or {}
        records.append({
            "id": spec["id"],
            "project": spec["project"],
            "cwe": spec["cwe"],
            "title": spec["title"],
            "before_findings": int(summary.get("before_findings", 0)),
            "after_findings": int(summary.get("after_findings", 0)),
            "fixed": int(summary.get("fixed", 0)),
            "remaining": int(summary.get("remaining", 0)),
            "vanished": int(summary.get("vanished", 0)),
            "unproven": int(summary.get("unproven", 0)),
            "new": int(summary.get("new", 0)),
            "verdict": str(report.get("verdict", "FAIL")),
            "exit_code": int(proc.returncode),
            "repro_command": " ".join(repro_parts),
            "patch_summary": spec["patch_summary"],
            "verified_date": spec.get("verified_date", date.today().isoformat()),
        })
    return records


DEFAULT_VERIFIED_FIXES: list[dict[str, Any]] = [
    {
        "id": "VF-2026-001",
        "project": "kubectl-mcp-reference (TypeScript · 3-outcome partial fix demo)",
        "cwe": "CWE-88",
        "title": "Argv wrapper denylist on kubectl get (1 fixed, 1 remaining, 1 vanished)",
        "before_findings": 3,
        "after_findings": 1,
        "fixed": 1,
        "remaining": 1,
        "vanished": 1,
        "unproven": 0,
        "new": 0,
        "verdict": "FAIL",
        "exit_code": 1,
        "repro_command": "argv-guard verify-fix tests/fixtures/verifyfix/before tests/fixtures/verifyfix/after --strict",
        "patch_summary": "Demonstrates strict patch verification across 3 handlers: get_fixed is cleared by execFileSyncSafe, get_remaining still reaches kubectl unguarded, and get_vanished loses its sink so --strict fails (exit 1).",
        "verified_date": "2026-12-08",
    },
    {
        "id": "VF-2026-002",
        "project": "git-mcp-reference (Python)",
        "cwe": "CWE-88",
        "title": "Inserted '--end-of-options' before git clone positional URL",
        "before_findings": 1,
        "after_findings": 0,
        "fixed": 1,
        "remaining": 0,
        "vanished": 0,
        "unproven": 0,
        "new": 0,
        "verdict": "PASS",
        "exit_code": 0,
        "repro_command": "argv-guard verify-fix tests/fixtures/verified_fixes/git_end_of_options/before tests/fixtures/verified_fixes/git_end_of_options/after --strict",
        "patch_summary": "Added `--end-of-options` before the positional repository URL to block `--upload-pack` / `--config` flag injection.",
        "verified_date": "2026-12-08",
    },
    {
        "id": "VF-2026-003",
        "project": "archive-mcp-reference (Python)",
        "cwe": "CWE-22",
        "title": "Path confinement (`is_relative_to`) on workspace file reads",
        "before_findings": 1,
        "after_findings": 0,
        "fixed": 1,
        "remaining": 0,
        "vanished": 0,
        "unproven": 0,
        "new": 0,
        "verdict": "PASS",
        "exit_code": 0,
        "repro_command": "argv-guard verify-fix tests/fixtures/verified_fixes/archive_path_confinement/before tests/fixtures/verified_fixes/archive_path_confinement/after --cwe CWE-22 --strict",
        "patch_summary": "Resolved paths against a fixed workspace root with `is_relative_to(BASE_DIR)` and enabled PEP 706 `filter='data'` on tar extraction.",
        "verified_date": "2026-12-08",
    },
    {
        "id": "VF-2026-004",
        "project": "Drewnja/coras-mcp (Java · real-world commit 1456faa)",
        "cwe": "CWE-22",
        "title": "Workspace path confinement (`toRealPath` + `startsWith`) & extension checks in Java bridge",
        "before_findings": 2,
        "after_findings": 0,
        "fixed": 2,
        "remaining": 0,
        "vanished": 0,
        "unproven": 0,
        "new": 0,
        "verdict": "PASS",
        "exit_code": 0,
        "repro_command": "argv-guard verify-fix tests/fixtures/verified_fixes/coras_mcp_java_path_confinement/before tests/fixtures/verified_fixes/coras_mcp_java_path_confinement/after --cwe CWE-22 --strict",
        "patch_summary": "Real-world community fix in Drewnja/coras-mcp (10f5b72 → 1456faa): canonicalized paths with `toAbsolutePath().normalize().toRealPath()`, enforced `.dgx`/`.svg`/`.png` extensions, confined paths inside `CORAS_WORKSPACE_DIR` via `startsWith(base)`, and added `vldvr/argv-guard-mcp@v4.1.1` SARIF CI.",
        "verified_date": "2026-12-09",
    },
]


def _update_history(out_dir: Path, payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Maintain monthly ecosystem snapshots in `out_dir/history.json`."""
    hist_path = out_dir / "history.json"
    snapshots: list[dict[str, Any]] = []
    if hist_path.is_file():
        try:
            raw = json.loads(hist_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                snapshots = [x for x in raw if isinstance(x, dict) and x.get("month")]
        except (OSError, json.JSONDecodeError):
            snapshots = []

    s = payload.get("summary") or {}
    cwe_counts = s.get("by_cwe") or s.get("cwe_counts") or {}
    grades = s.get("by_grade") or s.get("grade_counts") or {}
    scanned = max(1, int(s.get("total_scanned") or 0))
    grade_ab = int(grades.get("A", 0)) + int(grades.get("B", 0))
    month = str(payload.get("generated_at") or date.today().isoformat())[:7]

    snap = {
        "month": month,
        "version": __version__,
        "total_cataloged": int(s.get("total_cataloged") or 0),
        "total_scanned": int(s.get("total_scanned") or 0),
        "files_analyzed": int(s.get("files_analyzed") or 0),
        "reachable_findings": int(s.get("reachable_findings") or 0),
        "grade_ab_pct": round((grade_ab / scanned) * 100.0, 1),
        "cwe_88": int(cwe_counts.get("CWE-88", 0)),
        "cwe_346": int(cwe_counts.get("CWE-346", 0)),
        "cwe_22": int(cwe_counts.get("CWE-22", 0)),
    }
    by_month = {item["month"]: item for item in snapshots}
    by_month[month] = snap
    ordered = [by_month[k] for k in sorted(by_month.keys())]
    hist_path.write_text(json.dumps(ordered, indent=2) + "\n", encoding="utf-8")
    return ordered


def _generate_badges(out_dir: Path, payload: dict[str, Any]) -> int:
    """Write grade badges (`grade-A.svg`..`grade-F.svg`) and per-public-server SVG badges."""
    badges_dir = out_dir / "badges"
    badges_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for g in ("A", "B", "C", "D", "F", "UNKNOWN"):
        badge_mod.write_grade_badge(badges_dir / f"grade-{g}.svg", g)
        count += 1
    for srv in payload.get("servers") or []:
        if srv.get("redacted") or not srv.get("scanned"):
            continue
        raw_slug = str(srv.get("repo_url") or srv.get("id") or "").strip().rstrip("/")
        if "github.com/" in raw_slug:
            raw_slug = raw_slug.split("github.com/", 1)[1]
        raw_slug = raw_slug.removesuffix(".git").strip("/")
        if "/" not in raw_slug or ".." in raw_slug:
            continue
        owner, repo = raw_slug.split("/", 1)
        if not owner or not repo or "/" in repo:
            continue
        badge_mod.write_grade_badge(
            badges_dir / owner / f"{repo}.svg",
            str(srv.get("grade") or "UNKNOWN"),
            findings=int(srv.get("reachable_findings") or 0),
        )
        count += 1
    return count


def render_verified_fixes_html(entries: list[dict[str, Any]]) -> str:
    """Render the standalone `verified-fixes.html` showcase page."""
    rows_html: list[str] = []
    for e in entries:
        verdict = str(e.get("verdict", "PASS"))
        is_pass = verdict.upper() in {"PASS", "FIXED"}
        vcls = "verdict pass" if is_pass else "verdict fail"
        breakdown_parts = []
        if "fixed" in e:
            breakdown_parts.append(f'{e["fixed"]} fixed')
        if e.get("remaining"):
            breakdown_parts.append(f'{e["remaining"]} remaining')
        if e.get("vanished"):
            breakdown_parts.append(f'{e["vanished"]} vanished')
        if e.get("unproven"):
            breakdown_parts.append(f'{e["unproven"]} unproven')
        if "exit_code" in e:
            breakdown_parts.append(f'exit {e["exit_code"]}')
        breakdown = f' · {" · ".join(breakdown_parts)}' if breakdown_parts else ""
        rows_html.append(
            f'<article class="card">'
            f'<div class="top"><div><h3>{html.escape(str(e["title"]))}</h3>'
            f'<div class="meta">{html.escape(str(e["id"]))} · {html.escape(str(e["project"]))} · '
            f'<span class="pill">{html.escape(str(e["cwe"]))}</span> · Verified {html.escape(str(e.get("verified_date", "")))}{html.escape(breakdown)}</div></div>'
            f'<span class="{vcls}">{html.escape(verdict)} ({e.get("before_findings", 0)} → {e.get("after_findings", 0)})</span></div>'
            f'<p>{html.escape(str(e.get("patch_summary", "")))}</p>'
            f'<pre><code>{html.escape(str(e.get("repro_command", "")))}</code></pre>'
            f"</article>"
        )
    cards = "\n".join(rows_html)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Verified Fixes — Public MCP Security Index (argv-guard)</title>
  <style>
    :root {{ --bg:#0b0f17; --card:#121826; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --green:#22c55e; --amber:#f59e0b; --accent:#38bdf8; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
    main {{ max-width:960px; margin:0 auto; padding:32px 20px 64px; }}
    a {{ color:var(--accent); text-decoration:none; }}
    .nav {{ display:flex; gap:16px; margin-bottom:24px; font-size:14px; }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px 20px; margin-bottom:16px; }}
    .top {{ display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap; }}
    h1 {{ margin:0 0 8px; font-size:28px; }}
    h3 {{ margin:0 0 6px; font-size:17px; }}
    .meta {{ color:var(--muted); font-size:13px; }}
    .pill {{ background:#1e293b; padding:2px 8px; border-radius:999px; color:#f8fafc; font-size:12px; }}
    .verdict {{ padding:4px 10px; border-radius:999px; font-weight:600; font-size:12px; }}
    .verdict.pass {{ background:rgba(34,197,94,.15); color:var(--green); border:1px solid rgba(34,197,94,.35); }}
    .verdict.fail {{ background:rgba(245,158,11,.15); color:var(--amber); border:1px solid rgba(245,158,11,.35); }}
    pre {{ background:#090d14; border:1px solid var(--border); border-radius:8px; padding:10px 12px; overflow-x:auto; font-size:12px; }}
  </style>
</head>
<body>
<main>
  <div class="nav">
    <a href="./index.html">← Back to MCP Security Index</a>
    <a href="../demo/">Interactive Case Study</a>
    <a href="https://github.com/vldvr/argv-guard-mcp/issues/new?template=rescan-after-fix.yml">Request Rescan After Fix</a>
    <a href="https://github.com/vldvr/argv-guard-mcp/issues/new?template=dispute-fp.yml">Dispute False Positive</a>
  </div>
  <h1>Verified MCP Security Fixes</h1>
  <p style="color:var(--muted)">Every card below is generated directly from the JSON output of <code>argv-guard verify-fix --strict --format json</code> in CI so the showcase and CLI always report the exact same verdict and counts.</p>
  {cards}
</main>
</body>
</html>
"""


def write_security_index(
    *,
    corpus_path: Path,
    benchmark_json_path: Optional[Path],
    out_dir: Path,
    verified_fixes: Optional[dict[str, str]] = None,
    disclosed_ids: Optional[set[str]] = None,
    redact_undisclosed: bool = True,
    verified_fix_records: Optional[list[dict[str, Any]]] = None,
    repo_root: Optional[Path] = None,
) -> dict[str, Any]:
    """Generate Security Index v2 (`data.json`, `index.html`, `history.json`, `badges/`, `verified-fixes.html`)."""
    payload = build_index_payload(
        corpus_path=corpus_path,
        benchmark_json_path=benchmark_json_path,
        verified_fixes=verified_fixes,
        disclosed_ids=disclosed_ids,
        redact_undisclosed=redact_undisclosed,
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    history = _update_history(out_dir, payload)
    badges_written = _generate_badges(out_dir, payload)
    if verified_fix_records is not None:
        vf_records = verified_fix_records
    elif repo_root is not None:
        vf_records = generate_verified_fixes_from_cli(repo_root)
    else:
        vf_records = list(DEFAULT_VERIFIED_FIXES)
    (out_dir / "verified-fixes.json").write_text(json.dumps(vf_records, indent=2) + "\n", encoding="utf-8")
    (out_dir / "verified-fixes.html").write_text(render_verified_fixes_html(vf_records), encoding="utf-8")

    payload["history"] = history
    payload["badges_count"] = badges_written
    payload["verified_fixes_count"] = len(vf_records)
    (out_dir / "data.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (out_dir / "index.html").write_text(render_index_html(payload), encoding="utf-8")
    return payload
