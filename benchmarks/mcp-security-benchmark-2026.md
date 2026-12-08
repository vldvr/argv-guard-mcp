# Public MCP Security Benchmark (2026)

**Date:** 2026-12-09  
**Analyzer:** `argv-guard` v4.1.0 (Python + TypeScript/JavaScript + Go + Rust + C#/.NET + Java/Kotlin · 12 CWE classes · `--reachable-only --check-prompts`)  
**Corpus Manifest:** `245` public MCP servers in [corpus.jsonl](corpus.jsonl)  
**Live Scan Snapshot:** `245` locally cached repositories (`71,742` source files, `0` parse errors, `1605.53s` cold wall-clock / `22.38ms` per file)

---

## 1. Corpus Composition (`245` Public MCP Servers)

| Language | Servers in Manifest | Share |
| --- | ---: | ---: |
| `csharp` | `8` | `3.3%` |
| `go` | `30` | `12.2%` |
| `java` | `10` | `4.1%` |
| `kotlin` | `4` | `1.6%` |
| `python` | `86` | `35.1%` |
| `rust` | `16` | `6.5%` |
| `typescript` | `91` | `37.1%` |
| **Total** | **`245`** | **`100.0%`** |

---

## 2. Live Multi-CWE Scan Results (`--reachable-only --check-prompts`)

### By Language (Cached Snapshot)

| Language | Repos Scanned | Source Files | Reachable Findings |
| --- | ---: | ---: | ---: |
| `csharp` | `8` | `10,544` | `16` |
| `go` | `30` | `4,396` | `92` |
| `java` | `10` | `5,769` | `16` |
| `kotlin` | `4` | `1,488` | `2` |
| `python` | `86` | `22,766` | `372` |
| `rust` | `16` | `12,439` | `13` |
| `typescript` | `91` | `14,340` | `171` |
| **Total** | **`245`** | **`71,742`** | **`682`** |

### By Threat Class (CWE)

| Threat Class | Reachable Findings | Share |
| --- | ---: | ---: |
| `CWE-22` | `248` | `36.4%` |
| `CWE-918` | `182` | `26.7%` |
| `CWE-346` | `84` | `12.3%` |
| `CWE-88` | `58` | `8.5%` |
| `CWE-287` | `37` | `5.4%` |
| `CWE-306` | `25` | `3.7%` |
| `CWE-942` | `20` | `2.9%` |
| `CWE-74` | `7` | `1.0%` |
| `CWE-78` | `7` | `1.0%` |
| `CWE-89` | `7` | `1.0%` |
| `CWE-200` | `3` | `0.4%` |
| `CWE-209` | `3` | `0.4%` |
| `CWE-943` | `1` | `0.1%` |

---

## 3. Version Dynamics (`v1.0` → `v3.1`)

| Release | Languages | Threat Classes (CWE) | Corpus Size | Key Precision & Coverage Milestones |
| --- | --- | --- | ---: | --- |
| `v1.0.0` | Python, TS/JS, Go | 6 (`CWE-88/78/22/918/200/209`) | `105` | Initial 72-repo audit (9,340 files, 140 reachable findings), SARIF 2.1.0, `verify-fix`, dynamic canary PoC |
| `v1.1.0` | Python, TS/JS, Go | 6 | `105` | Python normalized allowlist guards (`awslabs/mcp`), Go interprocedural helper taint filtering |
| `v1.2.0` | Python, TS/JS, Go | 11 (+`CWE-306/346/942/89/943`) | `105` | Tier-1 22-repo audit (4,315 files, 0 parse errors), SSRF v2 redirect bypass, 4 FP fixes |
| `v1.5.0` | Python, TS/JS, Go | 12 (+`CWE-74`) | `105` | Tool Poisoning (`--check-prompts`), Rug-Pull schema diff (`verify-schema`), experimental stdio Runtime Guard (`proxy`) |
| `v2.0.0` | Python, TS/JS, Go, **Rust** | 12 | `155` | Zero-dependency Rust backend (`rmcp`/`#[tool]`), official `pre-commit` hooks, Marketplace-ready Action, 155-server benchmark |
| `v3.0.x` | Python, TS/JS, Go, Rust, **C#/.NET**, **Java/Kotlin** | 12 | `205` | 6-language SAST, `.argv-guard.yml` + `init` (>3.2× CWE-346 noise reduction), `audit-surface` (Lethal Trifecta), `proxy` v2, 30-binary CLI KB, Public MCP Security Index |
| `v3.1.0` | All **6 languages** live-hardened | 12 | `245` | Live field hardening across 150+ repos (all 6 languages), 156× C#/Java/Rust BFS fan-out FP reduction, `os.walk` pruning + parallel TS/JS sharding, 102-case CI regression gate + `audit-surface`/`proxy` v2 gates, client proxy presets |

---

## 4. Coordinated Disclosure & Remediation Tracking

| Case ID | Category | Language | Primary CWE(s) | Severity | Status |
| --- | --- | --- | --- | --- | --- |
| `AG-2026-001` | Git MCP server (`git_pull` / `git_fetch`) | Python | `CWE-88` | Critical | Reported (2026-12-06) |
| `AG-2026-002` | Ripgrep search MCP server (`executeRipgrep`) | TypeScript | `CWE-88` | Critical | Reported (2026-12-06) |
| `AG-2026-003` | Kubernetes & Helm MCP server (`kubectl`/`helm`) | Python | `CWE-88` | High | Reported via email (2026-12-07) |
| `AG-2026-004` | Kubernetes MCP server (`port-forward`/`k8s_cp`) | Python | `CWE-88`, `CWE-22` | High | Reported via GHSA (2026-12-06) |
| `AG-2026-005` | HTTP/cURL wrapper MCP server (`executeCurl`) | TypeScript | `CWE-88` | High | Reported via email (2026-12-07) |
| `AG-2026-006` | Project scaffolding MCP server | Python | `CWE-918`, `CWE-22` | High | Reported via email (2026-12-07) |
| `AG-2026-007` | Multi-SQL database MCP server (`executeRead` / `classifySql`) | TypeScript | `CWE-89` | High | Reported via email (2026-12-07) |
| `AG-2026-008` | JDBC database MCP server (`read_query` missing `setReadOnly`) | Java | `CWE-89` | High | Verified · Ready for disclosure |

---

## 5. Top Repositories by Reachable Findings (Snapshot)

| Repository | Language | Files | Reachable | CWE Breakdown | Time |
| --- | --- | ---: | ---: | --- | ---: |
| `undisclosed-mcp-01` | `typescript` | `132` | `100` | `CWE-22`: 6, `CWE-918`: 94 | `1.501s` |
| `undisclosed-mcp-02` | `python` | `309` | `94` | `CWE-22`: 89, `CWE-306`: 1, `CWE-346`: 1, `CWE-88`: 1, `CWE-918`: 2 | `22.05s` |
| `undisclosed-mcp-03` | `go` | `48` | `41` | `CWE-918`: 41 | `0.089s` |
| `undisclosed-mcp-04` | `python` | `33` | `29` | `CWE-22`: 25, `CWE-306`: 1, `CWE-346`: 1, `CWE-78`: 1, `CWE-918`: 1 | `0.641s` |
| `undisclosed-mcp-05` | `python` | `172` | `24` | `CWE-22`: 6, `CWE-88`: 18 | `3.099s` |
| `undisclosed-mcp-06` | `python` | `68` | `22` | `CWE-88`: 22 | `3.654s` |
| `undisclosed-mcp-07` | `python` | `642` | `18` | `CWE-200`: 1, `CWE-287`: 14, `CWE-306`: 1, `CWE-346`: 2 | `132.611s` |
| `undisclosed-mcp-08` | `python` | `544` | `16` | `CWE-22`: 6, `CWE-287`: 2, `CWE-306`: 1, `CWE-346`: 5, `CWE-74`: 1, `CWE-918`: 1 | `18.088s` |
| `undisclosed-mcp-09` | `python` | `543` | `16` | `CWE-22`: 6, `CWE-287`: 2, `CWE-306`: 1, `CWE-346`: 5, `CWE-74`: 1, `CWE-918`: 1 | `17.699s` |
| `undisclosed-mcp-10` | `python` | `195` | `13` | `CWE-22`: 9, `CWE-918`: 4 | `10.455s` |
| `undisclosed-mcp-11` | `python` | `130` | `12` | `CWE-22`: 12 | `8.385s` |
| `undisclosed-mcp-12` | `python` | `1236` | `11` | `CWE-22`: 3, `CWE-346`: 2, `CWE-89`: 1, `CWE-918`: 5 | `34.637s` |
| `undisclosed-mcp-13` | `python` | `7246` | `11` | `CWE-287`: 10, `CWE-346`: 1 | `499.916s` |
| `undisclosed-mcp-14` | `go` | `20` | `11` | `CWE-22`: 11 | `0.025s` |
| `undisclosed-mcp-15` | `java` | `256` | `10` | `CWE-22`: 10 | `7.086s` |
| `undisclosed-mcp-16` | `csharp` | `460` | `10` | `CWE-200`: 1, `CWE-346`: 4, `CWE-918`: 5 | `1.686s` |
| `undisclosed-mcp-17` | `typescript` | `48` | `9` | `CWE-22`: 2, `CWE-88`: 7 | `0.451s` |
| `undisclosed-mcp-18` | `python` | `602` | `9` | `CWE-22`: 2, `CWE-306`: 6, `CWE-346`: 1 | `36.215s` |
| `undisclosed-mcp-19` | `typescript` | `24` | `8` | `CWE-22`: 8 | `0.932s` |
| `undisclosed-mcp-20` | `python` | `1444` | `8` | `CWE-200`: 1, `CWE-22`: 6, `CWE-287`: 1 | `59.017s` |

---

## 6. Reproduce This Benchmark

```sh
# 1. Run CI regression gate (245-server manifest + 102-case 6-language accuracy + audit-surface/proxy v2 + cache speedup)
python3 scripts/regression_gate.py

# 2. Re-run the full benchmark on locally cached repositories
python3 scripts/run_public_benchmark.py
```
