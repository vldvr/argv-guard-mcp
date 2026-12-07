# Public MCP Security Benchmark (2026)

**Date:** 2026-12-07  
**Analyzer:** `argv-guard` v3.0.0 (Python + TypeScript/JavaScript + Go + Rust + C#/.NET + Java/Kotlin · 12 CWE classes · `--reachable-only --check-prompts`)  
**Corpus Manifest:** `205` public MCP servers in [corpus.jsonl](corpus.jsonl)  
**Live Scan Snapshot:** `73` locally cached repositories (`15,781` source files, `0` parse errors, `303.87s` cold wall-clock / `19.26ms` per file)

---

## 1. Corpus Composition (`205` Public MCP Servers)

| Language | Servers in Manifest | Share |
| --- | ---: | ---: |
| `csharp` | `18` | `8.8%` |
| `go` | `32` | `15.6%` |
| `java` | `14` | `6.8%` |
| `kotlin` | `6` | `2.9%` |
| `python` | `55` | `26.8%` |
| `rust` | `14` | `6.8%` |
| `typescript` | `66` | `32.2%` |
| **Total** | **`205`** | **`100.0%`** |

---

## 2. Live Multi-CWE Scan Results (`--reachable-only --check-prompts`)

### By Language (Cached Snapshot)

| Language | Repos Scanned | Source Files | Reachable Findings |
| --- | ---: | ---: | ---: |
| `go` | `16` | `1,864` | `34` |
| `python` | `23` | `3,528` | `123` |
| `typescript` | `34` | `10,389` | `52` |
| **Total** | **`73`** | **`15,781`** | **`209`** |

### By Threat Class (CWE)

| Threat Class | Reachable Findings | Share |
| --- | ---: | ---: |
| `CWE-22` | `66` | `31.6%` |
| `CWE-88` | `57` | `27.3%` |
| `CWE-346` | `41` | `19.6%` |
| `CWE-918` | `17` | `8.1%` |
| `CWE-306` | `11` | `5.3%` |
| `CWE-942` | `8` | `3.8%` |
| `CWE-78` | `5` | `2.4%` |
| `CWE-209` | `1` | `0.5%` |
| `CWE-74` | `1` | `0.5%` |
| `CWE-89` | `1` | `0.5%` |
| `CWE-943` | `1` | `0.5%` |

---

## 3. Version Dynamics (`v1.0` → `v3.0`)

| Release | Languages | Threat Classes (CWE) | Corpus Size | Key Precision & Coverage Milestones |
| --- | --- | --- | ---: | --- |
| `v1.0.0` | Python, TS/JS, Go | 6 (`CWE-88/78/22/918/200/209`) | `105` | Initial 72-repo audit (9,340 files, 140 reachable findings), SARIF 2.1.0, `verify-fix`, dynamic canary PoC |
| `v1.1.0` | Python, TS/JS, Go | 6 | `105` | Python normalized allowlist guards (`awslabs/mcp`), Go interprocedural helper taint filtering |
| `v1.2.0` | Python, TS/JS, Go | 11 (+`CWE-306/346/942/89/943`) | `105` | Tier-1 22-repo audit (4,315 files, 0 parse errors), SSRF v2 redirect bypass, 4 FP fixes |
| `v1.5.0` | Python, TS/JS, Go | 12 (+`CWE-74`) | `105` | Tool Poisoning (`--check-prompts`), Rug-Pull schema diff (`verify-schema`), experimental stdio Runtime Guard (`proxy`) |
| `v2.0.0` | Python, TS/JS, Go, **Rust** | 12 | `155` | Zero-dependency Rust backend (`rmcp`/`#[tool]`), official `pre-commit` hooks, Marketplace-ready Action, 155-server benchmark |
| `v3.0.x` | Python, TS/JS, Go, Rust, **C#/.NET**, **Java/Kotlin** | 12 | `205` | 6-language SAST, `.argv-guard.yml` + `init` (>3.2× CWE-346 noise reduction), `audit-surface` (Lethal Trifecta), `proxy` v2 (HTTP/SSE, Policy-as-Code, Schema Pinning), 30-binary CLI KB, Public MCP Security Index |

---

## 4. Coordinated Disclosure & Remediation Tracking

| Case ID | Category | Language | Primary CWE(s) | Severity | Status |
| --- | --- | --- | --- | --- | --- |
| `AG-2026-001` | Git MCP server (`git_pull` / `git_fetch`) | Python | `CWE-88` | Critical | Reported (2026-12-06) |
| `AG-2026-002` | Ripgrep search MCP server (`executeRipgrep`) | TypeScript | `CWE-88` | Critical | Reported (2026-12-06) |
| `AG-2026-003` | Kubernetes & Helm MCP server (`kubectl`/`helm`) | Python | `CWE-88` | High | Verified · Pending contact |
| `AG-2026-004` | Kubernetes MCP server (`port-forward`/`k8s_cp`) | Python | `CWE-88`, `CWE-22` | High | Reported via GHSA (2026-12-06) |
| `AG-2026-005` | HTTP/cURL wrapper MCP server (`executeCurl`) | TypeScript | `CWE-88` | High | Reported via email (2026-12-07) |
| `AG-2026-006` | Project scaffolding MCP server | Python | `CWE-918`, `CWE-22` | High | Reported via email (2026-12-07) |
| `AG-2026-007` | Multi-SQL database MCP server (`executeRead` / `classifySql`) | TypeScript | `CWE-89` | High | Reported via email (2026-12-07) |

---

## 5. Top Repositories by Reachable Findings (Snapshot)

| Repository | Language | Files | Reachable | CWE Breakdown | Time |
| --- | --- | ---: | ---: | --- | ---: |
| `undisclosed-mcp-01` | `python` | `33` | `29` | `CWE-22`: 25, `CWE-306`: 1, `CWE-346`: 1, `CWE-78`: 1, `CWE-918`: 1 | `0.631s` |
| `undisclosed-mcp-02` | `python` | `172` | `24` | `CWE-22`: 6, `CWE-88`: 18 | `3.099s` |
| `undisclosed-mcp-03` | `python` | `68` | `22` | `CWE-88`: 22 | `3.594s` |
| `undisclosed-mcp-04` | `typescript` | `5136` | `15` | `CWE-22`: 3, `CWE-346`: 5, `CWE-89`: 1, `CWE-918`: 6 | `72.575s` |
| `undisclosed-mcp-05` | `python` | `543` | `11` | `CWE-22`: 4, `CWE-306`: 1, `CWE-346`: 5, `CWE-918`: 1 | `17.2s` |
| `undisclosed-mcp-06` | `go` | `20` | `11` | `CWE-22`: 11 | `0.024s` |
| `undisclosed-mcp-07` | `python` | `602` | `9` | `CWE-22`: 2, `CWE-306`: 6, `CWE-346`: 1 | `36.009s` |
| `undisclosed-mcp-08` | `typescript` | `48` | `9` | `CWE-22`: 2, `CWE-88`: 7 | `0.462s` |
| `undisclosed-mcp-09` | `python` | `15` | `7` | `CWE-22`: 4, `CWE-88`: 3 | `0.648s` |
| `undisclosed-mcp-10` | `python` | `590` | `7` | `CWE-346`: 3, `CWE-942`: 4 | `6.617s` |
| `undisclosed-mcp-11` | `typescript` | `135` | `7` | `CWE-22`: 4, `CWE-346`: 2, `CWE-918`: 1 | `2.142s` |
| `undisclosed-mcp-12` | `typescript` | `443` | `6` | `CWE-346`: 3, `CWE-918`: 1, `CWE-942`: 2 | `2.082s` |
| `undisclosed-mcp-13` | `go` | `4` | `5` | `CWE-346`: 2, `CWE-918`: 3 | `0.018s` |
| `undisclosed-mcp-14` | `python` | `1` | `5` | `CWE-88`: 5 | `0.025s` |
| `undisclosed-mcp-15` | `go` | `147` | `4` | `CWE-346`: 4 | `0.163s` |
| `undisclosed-mcp-16` | `go` | `127` | `3` | `CWE-209`: 1, `CWE-918`: 1, `CWE-942`: 1 | `0.511s` |
| `undisclosed-mcp-17` | `typescript` | `350` | `3` | `CWE-306`: 1, `CWE-346`: 2 | `2.317s` |
| `undisclosed-mcp-18` | `python` | `4` | `3` | `CWE-346`: 1, `CWE-78`: 2 | `0.014s` |
| `undisclosed-mcp-19` | `python` | `6` | `2` | `CWE-22`: 2 | `0.104s` |
| `undisclosed-mcp-20` | `go` | `102` | `2` | `CWE-346`: 1, `CWE-942`: 1 | `0.339s` |

---

## 6. Reproduce This Benchmark

```sh
# 1. Run CI regression gate (205-server manifest + 78-case multi-language accuracy + cache speedup)
python3 scripts/regression_gate.py

# 2. Re-run the full benchmark on locally cached repositories
python3 scripts/run_public_benchmark.py
```
