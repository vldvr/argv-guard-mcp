# Q4.2 Real-World MCP Server Security Audit

**Date:** December 6, 2026  
**Analyzer:** `argv-guard` (commit `54a066b`, Python + TS/JS + Go multi-CWE pipeline)  
**Scope:** 55 locally cached public MCP server repositories from [corpus.jsonl](corpus.jsonl) (`--reachable-only`, all 5 threat classes enabled)

---

## 1. Corpus & Scan Summary

| Metric | Value |
| --- | ---: |
| Repositories scanned | `55` |
| Source files analyzed | `7,356` (`3,680` Python · `3,672` TS/JS · `4` Go*) |
| Wall-clock scan time (cold, `--no-cache`) | `135.7s` (~`18.4ms` / file) |
| Total reachable findings | `117` |
| High-confidence `critical` / `high` findings | `66` (across `16` repositories) |

> *Note:* The 18 Go MCP repositories added to `benchmarks/corpus.jsonl` in Q3.5.5 are queued for cloning into `.corpus-cache/` on the next online pass; the Go AST backend (`goext/`) is already wired into the pipeline and verified on unit/integration fixtures (`tests/test_go_backend.py`).

### Findings Breakdown by Threat Class (`--reachable-only`)

| Threat Class | Reachable Findings | Share | Primary Real-World Pattern |
| --- | ---: | ---: | --- |
| `CWE-88` (Argument Injection) | `57` | `48.7%` | Unguarded positional parameters passed to `git`, `kubectl`, `helm`, `rg`, `curl` without `--` or leading-dash checks |
| `CWE-22` (Path Traversal) | `52` | `44.4%` | Unconfined filesystem read/write/extract paths from MCP tool arguments |
| `CWE-78` (Command Injection) | `5` | `4.3%` | Shell execution (`sh -c` / `shell=True`) in command-runner tools |
| `CWE-918` (SSRF) | `3` | `2.6%` | Unvalidated outbound `urlopen` / `fetch` URLs (including `file://` and cloud metadata endpoints) |
| `CWE-200` / `CWE-209` (Info / Stack Leak) | `0` | `0.0%` | No unredacted secret/stack returns flagged on this subset |
| **Total** | **`117`** | **`100%`** | |

---

## 2. Triage & Verification Methodology

To separate actionable vulnerabilities from intentional capabilities or example code:

1. **Reachability filter (`--reachable-only`)**: only sinks directly inside or transitively reachable from registered MCP tool handlers were considered.
2. **Design-intent exclusion**: intentional general-purpose shell execution servers (`mcp-bash`, `terminal_server`, `command-executor-mcp-server`) and SDK documentation examples (`examples/get_file.py`, `mcp.examples.ts`) were excluded from responsible disclosure queues.
3. **Manual source verification**: each high-confidence candidate was verified line-by-line against the pinned repository commit to confirm absence of upstream guards, exact taint flow, and concrete security impact.

---

## 3. Responsible Disclosure Queue (Verified Findings)

Detailed exploit vectors, exact vulnerable snippets, and ready-to-send maintainer advisories are stored locally in the gitignored dossier `benchmarks/private/disclosure-q4.md` in accordance with coordinated vulnerability disclosure (CVD) practices (90-day disclosure window, private GitHub Security Advisory / maintainer contact first).

| Case ID | Target Category | Language | Primary CWE(s) | Highest Severity | Status |
| --- | --- | --- | --- | --- | --- |
| `AG-2026-001` | Git MCP server (`git_pull` / `git_fetch`) | Python | `CWE-88` | Critical (Code Exec) | Verified · Ready to report |
| `AG-2026-002` | Ripgrep search MCP server (`executeRipgrep`) | TypeScript | `CWE-88` | Critical (Code Exec) | Verified · Ready to report |
| `AG-2026-003` | Kubernetes & Helm MCP server (`kubectl` / `helm`) | Python | `CWE-88` | High (Config/SSRF) | Verified · Ready to report |
| `AG-2026-004` | Kubernetes MCP server (`port-forward` & `k8s_cp`) | Python | `CWE-88`, `CWE-22` | High (Config/File Write) | Verified · Ready to report |
| `AG-2026-005` | HTTP/cURL wrapper MCP server (`executeCurl`) | TypeScript | `CWE-88` | High (File Write/Config) | Verified · Ready to report |
| `AG-2026-006` | Project scaffolding MCP server (`test_web_application`) | Python | `CWE-918`, `CWE-22` | High (SSRF/File Write) | Verified · Ready to report |

---

## 4. Next Steps

1. Clone the 18 Go MCP servers from `benchmarks/corpus.jsonl` into `.corpus-cache/` and extend this audit to Go (`github-mcp-server`, `terraform-mcp-server`, `kubernetes-mcp-server`, `docker/mcp-gateway`, `mcp-grafana`, etc.).
2. Submit private advisories for `AG-2026-001` through `AG-2026-006` via GitHub Security Advisories / maintainer contacts using `benchmarks/private/disclosure-q4.md`, and track patch commits and `verify-fix` results here.
3. Feed anonymized aggregate statistics and patched case studies into the Q4.3 technical article.
