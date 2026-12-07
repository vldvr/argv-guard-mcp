# Public MCP Security Benchmark (2026)

**Date:** 2026-12-07  
**Analyzer:** `argv-guard` v2.0.0 (Python + TypeScript/JavaScript + Go + Rust · 12 CWE classes · `--reachable-only --check-prompts`)  
**Corpus Manifest:** `155` public MCP servers in [corpus.jsonl](corpus.jsonl)  
**Live Scan Snapshot:** `73` locally cached repositories (`14,845` source files, `26` parse errors, `319.29s` cold wall-clock / `21.51ms` per file)

---

## 1. Corpus Composition (`155+` Public MCP Servers)

| Language | Servers in Manifest | Share |
| --- | ---: | ---: |
| `go` | `28` | `18.1%` |
| `python` | `51` | `32.9%` |
| `rust` | `14` | `9.0%` |
| `typescript` | `62` | `40.0%` |
| **Total** | **`155`** | **`100.0%`** |

---

## 2. Live Multi-CWE Scan Results (`--reachable-only --check-prompts`)

### By Language (Cached Snapshot)

| Language | Repos Scanned | Source Files | Reachable Findings |
| --- | ---: | ---: | ---: |
| `go` | `16` | `1,869` | `59` |
| `python` | `23` | `3,381` | `190` |
| `typescript` | `34` | `9,595` | `59` |
| **Total** | **`73`** | **`14,845`** | **`308`** |

### By Threat Class (CWE)

| Threat Class | Reachable Findings | Share |
| --- | ---: | ---: |
| `CWE-346` | `132` | `42.9%` |
| `CWE-22` | `66` | `21.4%` |
| `CWE-88` | `57` | `18.5%` |
| `CWE-306` | `22` | `7.1%` |
| `CWE-918` | `12` | `3.9%` |
| `CWE-942` | `8` | `2.6%` |
| `CWE-78` | `5` | `1.6%` |
| `CWE-74` | `4` | `1.3%` |
| `CWE-209` | `1` | `0.3%` |
| `CWE-943` | `1` | `0.3%` |

---

## 3. Version Dynamics (`v1.0` → `v2.0`)

| Release | Languages | Threat Classes (CWE) | Corpus Size | Key Precision & Coverage Milestones |
| --- | --- | --- | ---: | --- |
| `v1.0.0` | Python, TS/JS, Go | 6 (`CWE-88/78/22/918/200/209`) | `105` | Initial 72-repo audit (9,340 files, 140 reachable findings), SARIF 2.1.0, `verify-fix`, dynamic canary PoC |
| `v1.1.0` | Python, TS/JS, Go | 6 | `105` | Python normalized allowlist guards (`awslabs/mcp`), Go interprocedural helper taint filtering |
| `v1.2.0` | Python, TS/JS, Go | 11 (+`CWE-306/346/942/89/943`) | `105` | Tier-1 22-repo audit (4,315 files, 0 parse errors), SSRF v2 redirect bypass, 4 FP fixes |
| `v1.5.0` | Python, TS/JS, Go | 12 (+`CWE-74`) | `105` | Tool Poisoning (`--check-prompts`), Rug-Pull schema diff (`verify-schema`), experimental stdio Runtime Guard (`proxy`) |
| `v2.0` | Python, TS/JS, Go, **Rust** | 12 | `155` | Zero-dependency Rust backend (`rmcp`/`#[tool]`), official `pre-commit` hooks, Marketplace-ready Action, 155-server benchmark |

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
| `fastmcp-bcf4012488` | `python` | `544` | `36` | `CWE-22`: 4, `CWE-306`: 2, `CWE-346`: 29, `CWE-918`: 1 | `16.967s` |
| `project-creator-mcp-c81118b43f` | `python` | `33` | `30` | `CWE-22`: 25, `CWE-306`: 1, `CWE-346`: 1, `CWE-74`: 1, `CWE-78`: 1, `CWE-918`: 1 | `0.674s` |
| `mcp-agent-b3cf014237` | `python` | `479` | `26` | `CWE-306`: 2, `CWE-346`: 24 | `11.566s` |
| `mcp-git-2f659dcf61` | `python` | `172` | `24` | `CWE-22`: 6, `CWE-88`: 18 | `3.4s` |
| `kubectl-mcp-server-d79845234e` | `python` | `70` | `22` | `CWE-88`: 22 | `4.084s` |
| `go-mark3labs-mcp-go` | `go` | `130` | `17` | `CWE-209`: 1, `CWE-306`: 5, `CWE-346`: 10, `CWE-942`: 1 | `0.368s` |
| `ha-mcp-05452849d0` | `python` | `1064` | `17` | `CWE-22`: 2, `CWE-306`: 6, `CWE-346`: 9 | `53.799s` |
| `typescript-sdk-d5feb8ba05` | `typescript` | `444` | `17` | `CWE-306`: 1, `CWE-346`: 13, `CWE-918`: 1, `CWE-942`: 2 | `1.726s` |
| `tier1` | `typescript` | `4315` | `14` | `CWE-22`: 3, `CWE-346`: 5, `CWE-918`: 6 | `73.384s` |
| `python-sdk-9ca8eb6b03` | `python` | `590` | `13` | `CWE-346`: 9, `CWE-942`: 4 | `6.715s` |
| `go-mcp-go-sdk` | `go` | `94` | `12` | `CWE-306`: 2, `CWE-346`: 10 | `0.359s` |
| `go-mark3labs-mcp-filesystem-server` | `go` | `20` | `11` | `CWE-22`: 11 | `0.016s` |
| `mcp-server-kubernetes-18b17d1246` | `typescript` | `48` | `9` | `CWE-22`: 2, `CWE-88`: 7 | `0.51s` |
| `mcp-kubernetes-server-4b517507b5` | `python` | `15` | `7` | `CWE-22`: 4, `CWE-88`: 3 | `0.682s` |
| `servers-0adb9dc1c7` | `typescript` | `135` | `6` | `CWE-22`: 4, `CWE-346`: 2 | `2.105s` |
| `go-grafana-mcp-loki` | `go` | `4` | `5` | `CWE-346`: 2, `CWE-918`: 3 | `0.012s` |
| `mcp-terraform-assistant-1f6dc7c164` | `python` | `1` | `5` | `CWE-88`: 5 | `0.028s` |
| `go-weibaohui-kom` | `go` | `147` | `4` | `CWE-346`: 4 | `0.091s` |
| `docker-mcp-530f61a803` | `python` | `46` | `3` | `CWE-22`: 1, `CWE-74`: 2 | `3.796s` |
| `n8n-mcp-9a83f30df3` | `typescript` | `350` | `3` | `CWE-306`: 1, `CWE-346`: 2 | `2.236s` |

---

## 6. Reproduce This Benchmark

```sh
# 1. Run CI regression gate (155-server manifest + 30-case Python/TS/Rust accuracy + cache speedup)
python3 scripts/regression_gate.py

# 2. Re-run the full benchmark on locally cached repositories
python3 scripts/run_public_benchmark.py
```
