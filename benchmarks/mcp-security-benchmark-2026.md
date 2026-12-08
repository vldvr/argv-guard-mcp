# Public MCP Security Benchmark (2026)

**Date:** 2026-12-08  
**Analyzer:** `argv-guard` v4.0.1 (Python + TypeScript/JavaScript + Go + Rust + C#/.NET + Java/Kotlin · 12 CWE classes · `--reachable-only --check-prompts`)  
**Corpus Manifest:** `195` public MCP servers in [corpus.jsonl](corpus.jsonl)  
**Live Scan Snapshot:** `195` locally cached repositories (`69,562` source files, `357` parse errors, `1490.71s` cold wall-clock / `21.43ms` per file)

---

## 1. Corpus Composition (`195` Public MCP Servers)

| Language | Servers in Manifest | Share |
| --- | ---: | ---: |
| `csharp` | `7` | `3.6%` |
| `go` | `27` | `13.8%` |
| `java` | `8` | `4.1%` |
| `kotlin` | `3` | `1.5%` |
| `python` | `63` | `32.3%` |
| `rust` | `16` | `8.2%` |
| `typescript` | `71` | `36.4%` |
| **Total** | **`195`** | **`100.0%`** |

---

## 2. Live Multi-CWE Scan Results (`--reachable-only --check-prompts`)

### By Language (Cached Snapshot)

| Language | Repos Scanned | Source Files | Reachable Findings |
| --- | ---: | ---: | ---: |
| `csharp` | `7` | `10,007` | `14` |
| `go` | `27` | `3,771` | `88` |
| `java` | `8` | `5,162` | `6` |
| `kotlin` | `3` | `1,461` | `2` |
| `python` | `63` | `21,034` | `232` |
| `rust` | `16` | `15,404` | `13` |
| `typescript` | `71` | `12,723` | `156` |
| **Total** | **`195`** | **`69,562`** | **`511`** |

### By Threat Class (CWE)

| Threat Class | Reachable Findings | Share |
| --- | ---: | ---: |
| `CWE-918` | `169` | `33.1%` |
| `CWE-22` | `109` | `21.3%` |
| `CWE-346` | `76` | `14.9%` |
| `CWE-88` | `57` | `11.2%` |
| `CWE-287` | `37` | `7.2%` |
| `CWE-306` | `21` | `4.1%` |
| `CWE-942` | `17` | `3.3%` |
| `CWE-74` | `7` | `1.4%` |
| `CWE-78` | `7` | `1.4%` |
| `CWE-89` | `6` | `1.2%` |
| `CWE-200` | `3` | `0.6%` |
| `CWE-209` | `1` | `0.2%` |
| `CWE-943` | `1` | `0.2%` |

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
| `v3.1.0` | All **6 languages** live-hardened | 12 | `195` | Live field hardening across 150+ repos (all 6 languages), 156× C#/Java/Rust BFS fan-out FP reduction, `os.walk` pruning + parallel TS/JS sharding, 102-case CI regression gate + `audit-surface`/`proxy` v2 gates, client proxy presets |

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
| `undisclosed-mcp-02` | `go` | `48` | `41` | `CWE-918`: 41 | `0.089s` |
| `undisclosed-mcp-03` | `python` | `33` | `29` | `CWE-22`: 25, `CWE-306`: 1, `CWE-346`: 1, `CWE-78`: 1, `CWE-918`: 1 | `0.641s` |
| `undisclosed-mcp-04` | `python` | `172` | `24` | `CWE-22`: 6, `CWE-88`: 18 | `3.099s` |
| `undisclosed-mcp-05` | `python` | `68` | `22` | `CWE-88`: 22 | `3.654s` |
| `undisclosed-mcp-06` | `python` | `642` | `18` | `CWE-200`: 1, `CWE-287`: 14, `CWE-306`: 1, `CWE-346`: 2 | `132.611s` |
| `undisclosed-mcp-07` | `python` | `544` | `16` | `CWE-22`: 6, `CWE-287`: 2, `CWE-306`: 1, `CWE-346`: 5, `CWE-74`: 1, `CWE-918`: 1 | `18.088s` |
| `undisclosed-mcp-08` | `python` | `543` | `16` | `CWE-22`: 6, `CWE-287`: 2, `CWE-306`: 1, `CWE-346`: 5, `CWE-74`: 1, `CWE-918`: 1 | `17.699s` |
| `undisclosed-mcp-09` | `python` | `1236` | `11` | `CWE-22`: 3, `CWE-346`: 2, `CWE-89`: 1, `CWE-918`: 5 | `34.637s` |
| `undisclosed-mcp-10` | `python` | `7246` | `11` | `CWE-287`: 10, `CWE-346`: 1 | `499.916s` |
| `undisclosed-mcp-11` | `go` | `20` | `11` | `CWE-22`: 11 | `0.025s` |
| `undisclosed-mcp-12` | `csharp` | `460` | `10` | `CWE-200`: 1, `CWE-346`: 4, `CWE-918`: 5 | `1.686s` |
| `undisclosed-mcp-13` | `typescript` | `48` | `9` | `CWE-22`: 2, `CWE-88`: 7 | `0.451s` |
| `undisclosed-mcp-14` | `python` | `602` | `9` | `CWE-22`: 2, `CWE-306`: 6, `CWE-346`: 1 | `36.215s` |
| `undisclosed-mcp-15` | `python` | `1444` | `8` | `CWE-200`: 1, `CWE-22`: 6, `CWE-287`: 1 | `59.017s` |
| `undisclosed-mcp-16` | `python` | `590` | `8` | `CWE-22`: 1, `CWE-346`: 3, `CWE-942`: 4 | `6.828s` |
| `undisclosed-mcp-17` | `typescript` | `174` | `8` | `CWE-306`: 1, `CWE-346`: 4, `CWE-942`: 3 | `0.954s` |
| `undisclosed-mcp-18` | `python` | `15` | `7` | `CWE-22`: 4, `CWE-88`: 3 | `0.656s` |
| `undisclosed-mcp-19` | `python` | `44` | `7` | `CWE-22`: 6, `CWE-287`: 1 | `1.608s` |
| `undisclosed-mcp-20` | `typescript` | `443` | `6` | `CWE-346`: 3, `CWE-918`: 1, `CWE-942`: 2 | `1.737s` |

---

## 6. Reproduce This Benchmark

```sh
# 1. Run CI regression gate (195-server manifest + 102-case 6-language accuracy + audit-surface/proxy v2 + cache speedup)
python3 scripts/regression_gate.py

# 2. Re-run the full benchmark on locally cached repositories
python3 scripts/run_public_benchmark.py
```
