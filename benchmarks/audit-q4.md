# Q4.2 Real-World MCP Server Security Audit

**Date:** December 6, 2026  
**Analyzer:** `argv-guard` (commit `54a066b`, Python + TS/JS + Go multi-CWE pipeline)  
**Scope:** 72 locally cached public MCP server repositories (55 Python/TS + 17 Go) from [corpus.jsonl](corpus.jsonl) (`--reachable-only`, all 5 threat classes enabled)

---

## 1. Corpus & Scan Summary

| Metric | Python + TS/JS (55 repos) | Go (17 repos) | Combined (72 repos) |
| --- | ---: | ---: | ---: |
| Repositories scanned | `55` | `17` | `72` |
| Source files analyzed | `7,356` (`3,680` Py · `3,672` TS · `4` Go) | `1,984` Go (`0` parse errors) | `9,340` |
| Wall-clock scan time (cold, `--no-cache`) | `135.7s` (~`18.4ms`/file) | `3.39s` (~`1.7ms`/file) | `139.1s` |
| Total reachable findings | `117` | `23` | `140` |

> *Note:* 17 of the 18 Go repositories in `corpus.jsonl` cloned cleanly (`k8s-mcp/helm-mcp-server` returned 404). Notably, **0 `CWE-88` / `CWE-78` findings** appeared across all 1,984 Go files — production Go MCP servers (`github-mcp-server`, `terraform-mcp-server`, `kubernetes-mcp-server`, `docker/mcp-gateway`, `mcp-grafana`, `dagger/container-use`, etc.) predominantly use native Go SDKs (`client-go`, `go-github`, Docker Go client) rather than shelling out via `exec.Command`. Real-world Go triage also drove two immediate `goext/` precision improvements: recognizing untainted `c.baseURL + path` prefixes (cutting `mcp-grafana` SSRF noise from 7 → 3) and cross-package `validatePath()` validators (cutting `mcp-filesystem-server` CWE-22 noise from 40 → 11).

### Findings Breakdown by Threat Class (`--reachable-only`, Combined 72 Repos)

| Threat Class | Python + TS/JS | Go | Total | Share |
| --- | ---: | ---: | ---: | ---: |
| `CWE-88` (Argument Injection) | `57` | `0` | `57` | `40.7%` |
| `CWE-22` (Path Traversal) | `52` | `13` | `65` | `46.4%` |
| `CWE-78` (Command Injection) | `5` | `0` | `5` | `3.6%` |
| `CWE-918` (SSRF) | `3` | `9` | `12` | `8.6%` |
| `CWE-200` / `CWE-209` (Info / Stack Leak) | `0` | `1` | `1` | `0.7%` |
| **Total** | **`117`** | **`23`** | **`140`** | **`100%`** |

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
| `AG-2026-001` | Git MCP server (`git_pull` / `git_fetch`) | Python | `CWE-88` | Critical (Code Exec) | Reported via email (2026-12-06) |
| `AG-2026-002` | Ripgrep search MCP server (`executeRipgrep`) | TypeScript | `CWE-88` | Critical (Code Exec) | Reported via email (2026-12-06) |
| `AG-2026-003` | Kubernetes & Helm MCP server (`kubectl` / `helm`) | Python | `CWE-88` | High (Config/SSRF) | Verified · Pending contact |
| `AG-2026-004` | Kubernetes MCP server (`port-forward` & `k8s_cp`) | Python | `CWE-88`, `CWE-22` | High (Config/File Write) | Reported via GHSA (2026-12-06) |
| `AG-2026-005` | HTTP/cURL wrapper MCP server (`executeCurl`) | TypeScript | `CWE-88` | High (File Write/Config) | Reported via email (2026-12-07) |
| `AG-2026-006` | Project scaffolding MCP server (`test_web_application`) | Python | `CWE-918`, `CWE-22` | High (SSRF/File Write) | Reported via email (2026-12-07) |
| `AG-2026-007` | Multi-SQL database MCP server (`executeRead` / `classifySql`) | TypeScript | `CWE-89` | High (Read-Only Bypass) | Reported via email (2026-12-07) |

---

## 4. Next Steps

1. Submit private advisories for `AG-2026-001` through `AG-2026-006` via GitHub Security Advisories / maintainer contacts using `benchmarks/private/disclosure-q4.md`, and track patch commits and `verify-fix` results here.
2. Add interprocedural argument-taint filtering to Go helper calls (mirroring Python/TS) so server-derived helper args (`downloadLogContent`, `executeLokiQuery`) are further separated from user-controlled tool inputs.
