# Changelog

All notable changes to `argv-guard` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [4.1.1] - 2026-12-09

Field hardening & GitHub Action UX release: non-fatal SARIF upload with CI/Job Summary output (`upload-sarif@v4`), `>10×` speedup on large Python MCP repositories, 3 field precision fixes, and Public MCP Security Index expansion to **245 / 245** live-scanned servers (`71,742` files, `0` parse failures).

### Added
- **GitHub Action CI & Job Summary (`action.yml`):**
  - Prints a concise human-readable findings summary directly to CI logs and `$GITHUB_STEP_SUMMARY` in SARIF mode so scan results are immediately visible without opening the SARIF artifact.
  - Upgraded `github/codeql-action/upload-sarif` from `@v3` to `@v4` with `continue-on-error: true` and an actionable `::warning::` when `security-events: write` is missing (fork PRs, private repos without GHAS, or default workflow permissions), ensuring `Enforce exit status` always runs.
  - Skips `npm ci` when bundled `tsjs/extract.bundle.cjs` is present.
- **245-Server Public MCP Security Index (`benchmarks/corpus.jsonl`, `docs/security-index/`):**
  - Expanded live corpus from `195` to **`245`** popular open-source MCP servers (`245/245` live scanned, `0` N/A, `71,742` files, `0` parse failures, `137` Grade A servers, `143` SVG badges).
- **Wave 4 Precision Regression Tests (`tests/test_wave4_precision.py`):**
  - Added 4 regression tests covering env-guarded opt-in DNS rebinding flags, class-method dict-returning workspace path validators, and TS/JS `createOriginCheck`/`originPolicy` middleware.

### Changed & Fixed
- **10×+ Performance Fix on Large Python Modules (`argvguard/static/base.py`, `python_db.py`, `python_reach.py`):**
  - Replaced quadratic `ast.get_source_segment` calls with O(1)-amortized cached `fast_source_segment`, cached module-level DB regex flags in `python_db.py`, and collapsed redundant `scope_nodes` traversals in `python_reach.py` (cutting a 309-file / 12 MB repository scan from `>150s` to `14.7s`).
- **Field False-Positive Fixes (`python_transport.py`, `python_q3.py`, `tsjs/q3_extract.js`):**
  - Ignored `enable_dns_rebinding_protection=False` when explicitly gated behind an env-var opt-in `if ... else ...` branch preserving the safe default (`CWE-346`).
  - Added TS/JS `createOriginCheck` / `originPolicy` recognition to `TS_ORIGIN_GUARD_RE` (`CWE-346`).
  - Added interprocedural support for class-method path-confinement validators returning `{"valid": False}` after `realpath`/`startswith` confinement checks (`CWE-22`).

## [4.1.0] - 2026-12-08

Field hardening release: 100%-scanned Public MCP Security Index (195/195 live repositories, 66,597 source files, 0 parse failures, 0 N/A entries), 164-case 6-language CI regression gate (100%/100% P/R), and major OAuth 2.1 & MCP primitives precision improvements.

### Added
- **164-Case 6-Language CI Regression Gate (`scripts/regression_gate.py`, `tests/fixtures/regression_v41_*`):**
  - Expanded labeled regression coverage from `132` to `164` cases (`85 TP / 0 FP / 0 FN`, `100.0%` precision / `100.0%` recall across 13 CWE classes and 6 languages) plus `9/9` automated platform gates (`audit-surface`, `audit-workspace`, `proxy` v2, `wrap`/`unwrap`, `--suggest-fix`).
- **100% Live-Scanned Public MCP Security Index (`195/195`, `0` N/A):**
  - Cleaned dead/404 and duplicate URLs from `benchmarks/corpus.jsonl`, added 36 newly cloned MCP servers (OAuth 2.1, Streamable HTTP, Resources/Prompts/Sampling), and matched legacy hashed cache directories via `.git/config` remote URLs.
  - Added `scanned.unscanned_ids` tracking in `run_public_benchmark.py` and `security_index.py` so redacted scanned repos are never duplicated as `N/A` while preserving 90-day disclosure anonymity.

### Changed & Fixed
- **OAuth 2.1 Auditor Precision (`argvguard/static/oauth_audit.py`):**
  - Added linear-time `O(N)` comment and Python docstring masking so documentation mentions of `verify_aud=False` or `plain` PKCE never trigger false positives.
  - Added Go `:=` operator and comma-separated header forwarding (`Header.Set("Authorization", ...)`) support.
  - Fixed `jwt.decode(..., **decode_kwargs)` false positives and filtered unverified JWT claim peeks (`verify_signature=False` / `verify=False`), reducing live-corpus `CWE-287` noise by `3.5×` while preserving real `verify_aud=False` detections.
- **MCP Primitives Context Scoping (`argvguard/static/mcp_primitives.py`):**
  - Bounded `sampling/createMessage` and `ctx.elicit` context inspection to the enclosing function definition, eliminating cross-function false positives.
- **Security Index Monthly History (`argvguard/report/security_index.py`):**
  - Fixed `_update_history` to read `by_grade` and `by_cwe` summary keys so `docs/security-index/history.json` records accurate `grade_ab_pct`, `cwe_88`, `cwe_346`, and `cwe_22` metrics.

## [4.0.1] - 2026-12-08

- Bundled TS/JS extractor for zero-npm `pip install` and added VS Code Activity Bar + sidebar UI.

## [4.0.0] - 2026-12-08

Ecosystem release: Public MCP Security Index v2 (monthly history snapshots, dynamic SVG badges, Verified Fixes showcase), maintainer rescan/dispute workflows, MCP directory submission kit, and the thin VS Code extension with inline SARIF diagnostics & Quick-Fix.

### Added
- **SVG Security Badges & `argv-guard badge` CLI (`argvguard/report/badges.py`):**
  - Self-contained flat SVG grade badges (`A`–`F`, optional findings count, `--markdown` copy-paste snippet) for MCP server READMEs.
- **Public MCP Security Index v2 (`argvguard/report/security_index.py`, `docs/security-index/`):**
  - Monthly ecosystem trend snapshots (`docs/security-index/history.json`).
  - Static SVG badges (`docs/security-index/badges/grade-*.svg` and per-public-server `badges/<owner>/<repo>.svg`).
  - Standalone **Verified Fixes** showcase (`docs/security-index/verified-fixes.html` + `verified-fixes.json`) highlighting patches proven via `argv-guard verify-fix --strict`.
- **Maintainer Workflow & MCP Directory Submission Kit:**
  - GitHub Issue Forms: `.github/ISSUE_TEMPLATE/rescan-after-fix.yml` and `.github/ISSUE_TEMPLATE/dispute-fp.yml`.
  - Ready-to-submit registry/directory templates in `docs/ecosystem-submissions.md` (`awesome-mcp-servers`, Glama, Smithery, PulseMCP).
- **Thin VS Code Extension (`editors/vscode/`):**
  - TypeScript VS Code extension running `argv-guard scan --format sarif` on save across all 6 languages, rendering inline Diagnostics, providing 1-click Quick-Fix CodeActions from SARIF 2.1.0 `fixes`, and exposing `Audit Surface` & `Audit Workspace` commands.

## [3.5.0] - 2026-12-08

Agentic & Multi-Server Security: cross-server Lethal Trifecta workspace auditing (`argv-guard audit-workspace`), full MCP primitive coverage (Resources, Prompts, Sampling, Elicitation), and an MCP Authorization / OAuth 2.1 static auditor.

### Added
- **Cross-Server Workspace Trifecta (`argv-guard audit-workspace` — `argvguard/static/audit_workspace.py`):**
  - Parses real MCP client configs (`claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`) and evaluates all connected MCP servers together (offline-first via local source paths, `--schema-lock`, active proxy policies, and server heuristics, plus optional live `--probe`).
  - Detects cross-server Lethal Trifecta exfiltration chains where individually safe servers combine in one AI agent, generates an actionable mitigation plan (profile separation, `argv-guard wrap`, `read_only` policies, `--trifecta-guard`), and renders a Mermaid risk map (`--format text|json|markdown`, `--strict`).
- **Full MCP Primitive Coverage (`argvguard/static/mcp_primitives.py`):**
  - Audits `resources/read` & URI templates (`file:///{path}`, `http://{host}/...`, `env://{var}`) for `CWE-22`, `CWE-918`, and `CWE-200` (`argv-guard/cwe-22/resource-uri`).
  - Audits `prompts/get` handlers for secret leaks and untrusted system-prompt template injection (`CWE-74`, `argv-guard/cwe-74/prompt-template`).
  - Detects unsafe `sampling/createMessage` (dynamic `systemPrompt` overrides) and `elicitation` forwarding of untrusted external data (`CWE-74`, `argv-guard/cwe-74/sampling-abuse`).
- **MCP Authorization / OAuth 2.1 Spec Auditor (`argvguard/static/oauth_audit.py`):**
  - Added canonical `CWE-287` & `CWE-863` support and 4 dedicated SARIF 2.1.0 rules across all 6 languages:
    - `argv-guard/cwe-863/oauth-token-passthrough` (forwarding client Bearer token to third-party upstream APIs)
    - `argv-guard/cwe-287/oauth-missing-audience` (missing/disabled `aud` / RFC 8707 `resource` indicator check)
    - `argv-guard/cwe-287/oauth-weak-pkce` (disabled or `plain` PKCE instead of `S256`)
    - `argv-guard/cwe-306/oauth-missing-www-authenticate` (HTTP 401 without `WWW-Authenticate` / `/.well-known/oauth-protected-resource` metadata)
- **132-Case CI Regression Gate (`scripts/regression_gate.py`):**
  - Expanded to `132` labeled cases (`69 TP / 0 FP / 0 FN`, `100.0% / 100.0%` across 13 CWE classes and 6 languages) plus `8/8` automated platform gates.

## [3.2.0] - 2026-12-07

One-command MCP client protection (`argv-guard wrap` / `unwrap` / `status`), optional `tree-sitter` AST layer (`pip install 'argv-guard[treesitter]'`) for Rust/C#/Java/Kotlin, and deterministic patch suggestions (`--suggest-fix`, `--apply-fix`, and SARIF 2.1.0 `fixes`).

### Added
- **One-Command Client Wrapping (`argv-guard wrap`, `unwrap`, `status` — `argvguard/runtime/wrap.py`):**
  - Auto-discovers MCP client configs across Claude Desktop (`claude_desktop_config.json`), Cursor (`.cursor/mcp.json`), VS Code (`.vscode/mcp.json`, `"servers"` root key), and Claude Code (`.mcp.json`).
  - Safely backs up configs atomically, preserves `env`/`cwd`/`type`, skips remote URL entries, generates smart starter `argv-guard-policy.yaml` presets, wires `--schema-lock`, and supports `--dry-run` plus `--probe` (live `tools/list` schema pinning during `wrap`).
  - Lossless `argv-guard unwrap` restores original `command`/`args` and `argv-guard status` reports protection and schema-lock status across all discovered configs.
- **Optional `tree-sitter` AST Backend (`pip install 'argv-guard[treesitter]'` — `argvguard/static/treesitter_ext.py`):**
  - Pluggable CST function/attribute/class extractor for Rust, C#/.NET, Java, and Kotlin controlled via `--parser auto|regex|treesitter` (or `ARGV_GUARD_PARSER`).
  - Preserves 100% zero-dependency fallback to built-in stdlib parsers when `tree-sitter` is not installed.
- **Deterministic Patch Suggestions & SARIF 2.1.0 `fixes` (`--suggest-fix`, `--apply-fix` — `argvguard/report/fix_suggest.py`):**
  - Generates verified, syntax-safe patches for Python, TypeScript/JavaScript, and Go covering `CWE-88` (KB-aware `--end-of-options` / `--` insertion or leading-dash guard when unsupported, e.g. `psql`), `CWE-22` (`tarfile.extractall(..., filter="data")` and base-directory confinement), `CWE-346` (`TransportSecuritySettings` / `Origin` allowlist), and `CWE-89` (`READ ONLY` transaction).
  - Automatically exports standard SARIF 2.1.0 `fixes` (`artifactChanges` + `replacements`) for GitHub Code Scanning / VS Code and validates fixes cleanly through `argv-guard verify-fix --strict`.

## [3.1.0] - 2026-12-07

Field hardening across all 6 languages on 166 live public MCP servers (`44,469` files, `0` parse errors), cold-scan performance optimization (`10.84 ms/file`), 102-case CI regression gate, and client proxy guides/presets.

### Added
- **Expanded Live Multi-Language Benchmark & Security Index (`benchmarks/benchmark-v3.1.json`, `docs/security-index/`):**
  - Live-scanned **`166`** public MCP repositories (`44,469` source files, `0` parse failures, `10.84 ms/file` cold wall-clock) across all 6 languages (`python: 41`, `typescript: 59`, `go: 41`, `rust: 10`, `java: 7`, `csharp: 5`, `kotlin: 3`).
  - Confirmed Wave-2 Java vulnerability (`AG-2026-008`, `CWE-89` missing `setReadOnly` in a JDBC MCP server `read_query` handler; anonymized under 90-day disclosure policy).
- **102-Case 6-Language CI Regression Gate (`scripts/regression_gate.py`):**
  - Added full Go regression suite (`tests/fixtures/regression_v31_go.go`), prompt-poisoning & SQL Guard v2 suite (`regression_v31_prompts_sql.py`), and HTTP/SSE transport suite (`regression_v31_transport_{vuln,safe}.py`) covering 11 CWE classes at `100.0%` precision / `100.0%` recall (`54` TP / `0` FP / `0` FN + `48` quiet controls).
  - Added automated platform gates (`5/5`) covering `audit-surface` (Lethal Trifecta) and `proxy` v2 (`CWE-88` blocking, Policy-as-Code, HTTP `Origin`/`Host`/Bearer boundary, runtime `--schema-lock` rug-pull detection, and `SessionTaintTracker`).
- **Client Proxy Guides & Policy Presets (`docs/proxy-clients.md`, `docs/policies/`):**
  - Copy-paste `argv-guard proxy` v2 configurations for Claude Desktop, Cursor, Claude Code, and `--http` local HTTP/SSE hardening.
  - Ready-to-use YAML policy presets: `read-only-db.yaml`, `workspace-fs.yaml`, and `restricted-http.yaml`.

### Changed & Fixed
- **Cross-File Reachability Precision (`csharp_backend.py`, `java_backend.py`, `rust_backend.py`):**
  - Bounded receiver-unknown global method-name BFS resolution to specific helpers (`≤ 3` repo-wide definitions), eliminating monorepo-wide reachability fan-out on ubiquitous names (`Run`, `Load`, `Execute`, `save`, `delete`) — cutting noise by `156×` on `dotnet/aspire` (`469 → 3`) and eliminating FPs on `spring-ai` (`17 → 0`) and `langchain4j` (`22 → 0`).
  - Added Java path-validator helper recognition (`validateAndResolvePath`, `validatePath`, `resolveSafePath`, etc.) in `java_backend.py`.
- **Cold-Scan Performance (`argvguard/cli.py`, `argvguard/static/tsjs_backend.py`):**
  - Replaced `Path.rglob("*")` with in-place pruned `os.walk` (skipping `.git`, `node_modules`, `target`, `vendor`, and test/fixture directories before descent) and added 4-worker parallel Node `--batch` sharding for large TS/JS repositories, reducing median cold scan time from `19.26 ms/file` to `10.84 ms/file`.

## [3.0.1] - 2026-12-07

Release consistency, Security Index deduplication, and benchmark documentation alignment.

### Fixed
- **Public MCP Security Index (`argvguard/report/security_index.py`):**
  - Fixed `summary.total_cataloged` reporting `252` instead of `205` (previously double-counted anonymized `undisclosed-*` entries alongside cataloged rows). Added `summary.total_entries` and `summary.total_redacted` while preserving 90-day disclosure anonymity.
  - Fixed repository slug matching to respect language (`(slug, language)` lookup before slug-only fallback) so multi-language repositories sharing a slug (e.g., `CoplayDev/unity-mcp` Python vs. C#) no longer collide.
- **Benchmark & Runner Alignment (`scripts/run_public_benchmark.py`, `benchmarks/mcp-security-benchmark-2026.md`):**
  - Updated benchmark generator defaults and markdown output from legacy `v2.0` / `155+` / 30-case references to `v3.0.x` (6 languages, `205` cataloged servers, `78`-case CI regression gate).

## [3.0.0] - 2026-12-07

Enterprise multi-language coverage (6 languages), Production Runtime Guard proxy v2, Lethal Trifecta attack-surface auditing, and the Public MCP Security Index (GitHub Pages).

### Added
- **5th & 6th Languages — C# / .NET & Java / Kotlin (`argvguard/static/csharp_backend.py`, `argvguard/static/java_backend.py`):**
  - Zero-dependency Python analyzers for `.cs` (`ModelContextProtocol` C# SDK `[McpServerTool]`, `[McpServerToolType]`, `[Description]`, `Process.Start`/`ProcessStartInfo`, `File.*`, `HttpClient`, `SqlCommand`/`FromSqlRaw`, Kestrel/ASP.NET transport) and `.java`/`.kt` (`Spring AI` `@Tool`/`@McpTool`/`@ToolParam`, `ProcessBuilder`/`Runtime.exec`, `Files.*`/Kotlin `File`, `RestTemplate`/`WebClient`/`HttpRequest`, JDBC/`JdbcTemplate`, `@CrossOrigin`).
  - Full pipeline integration across all 12 CWE classes, cross-file reachability, `--check-prompts` (`CWE-74`), `verify-schema`, `verify-fix`, `audit-surface`, SQL Guard Analyzer v2, `argv-guard init`, `.pre-commit-hooks.yaml`, and SARIF 2.1.0.
- **Public MCP Security Index (GitHub Pages):**
  - Expanded `benchmarks/corpus.jsonl` to `205` public MCP servers across all 6 languages (`python`, `typescript`, `go`, `rust`, `csharp`, `java`, `kotlin`).
  - Added static site generator (`argvguard/report/security_index.py`, `scripts/build_security_index.py`) outputting `docs/security-index/index.html` and `docs/security-index/data.json` with deterministic Security Grades (`A`–`F`), Blast Radius, CWE filters, and reproducible local CLI verification commands.
  - Added scheduled monthly GitHub Pages workflow (`.github/workflows/security-index.yml`).
- **IDE & CI Integrations (`docs/ide-integrations.md`):**
  - Ready-to-use SARIF 2.1.0 profiles for VS Code SARIF Viewer, JetBrains Qodana, and GitLab SAST.
- **v2.1–v2.5 Platform Capabilities Included in `v3.0.0`:**
  - **Precision Engineering & Project Config (`.argv-guard.yml`, `argv-guard init`):** SDK/example scope separation (`>3.2×` CWE-346 noise reduction), zero parse failures across 14k+ files, and documented suppressions with mandatory `reason` + optional `expires`.
  - **Lethal Trifecta & Server Blast Radius (`argv-guard audit-surface`):** per-tool 3-axis classification, Blast Radius Grade (`A`–`F`), `readOnlyHint` mismatch checks, and Mermaid attack-chain export.
  - **Inter-file Depth & 30-Binary CLI KB:** Rust crate-level and Go module-level cross-file reachability, unified 6-language SQL Guard Analyzer v2 (`CWE-89`), and expanded 30-binary CLI options KB.
  - **Production Runtime Guard Proxy v2 (`argv-guard proxy`):** Streamable HTTP/SSE reverse proxy (`--http`) with `Origin`/`Host` allowlisting and constant-time Bearer auth, Policy-as-Code (`--policy`), runtime SHA-256 schema pinning (`--schema-lock`), session-level Lethal Trifecta guard (`--trifecta-guard`), and JSONL + OpenTelemetry audit logs.

## [2.0.0] - 2026-12-07

Ecosystem, 4th language (Rust), developer workflow integrations, and public 155-server MCP Security Benchmark.

### Added
- **Rust MCP Backend (`argvguard/static/rust_backend.py`):**
  - Zero-dependency Python parser for `.rs` MCP servers (`rmcp` / `#[tool]` / `#[mcp_tool]`, `Parameters<T>`, `struct`/`enum` constraints, intra-file reachability) feeding the shared `Candidate` pipeline across `CWE-88`, `CWE-78`, `CWE-22`, `CWE-89`, `CWE-918`, `CWE-306`, `CWE-942`, `CWE-200`, `--check-prompts` (`CWE-74`), `verify-schema`, `verify-fix`, and SARIF 2.1.0.
- **Official `pre-commit` Hooks & Marketplace-Ready GitHub Action:**
  - `.pre-commit-hooks.yaml` (`argv-guard`, `argv-guard-prompts`, `argv-guard-repo`), multi-path `argv-guard scan` CLI support, and `docs/pre-commit.md`.
  - Upgraded `action.yml` for GitHub Actions Marketplace (description ≤ 125 chars, Go setup via `go-version`, `--check-prompts`, and `mode: verify-schema` PR rug-pull diff).
- **Public MCP Security Benchmark (`benchmarks/mcp-security-benchmark-2026.md`):**
  - Expanded `benchmarks/corpus.jsonl` to `155` public MCP servers across Python (`51`), TypeScript/JavaScript (`62`), Go (`28`), and Rust (`14`).
  - Added reproducible benchmark runner (`scripts/run_public_benchmark.py`) and published live 12-CWE results across `73` cached repositories (`14,845` source files, `308` reachable findings) plus Rust accuracy fixtures in `scripts/regression_gate.py` (`30` TP / `0` FP / `0` FN).

## [1.5.0] - 2026-12-07

Full MCP security lifecycle release: static code analysis (`scan`), AI-native prompt/description auditing (`scan --check-prompts`), supply-chain schema diffing (`verify-schema`), and experimental runtime protection (`proxy`).

### Added
- **Tool Poisoning & Description Injection (`argv-guard scan --check-prompts`, `CWE-74`):**
  - Inspects MCP tool `docstring`, `description`, and `inputSchema` fields across Python, TS/JS, and Go for hidden system instructions, invisible Unicode (bidi/zero-width), sensitive file exfiltration directives (`~/.ssh`, `.env`), and cross-tool shadowing.
- **Rug-Pull / Schema Diff (`argv-guard verify-schema before after`):**
  - Compares exported MCP tool schemas and descriptions across package revisions (source trees or JSON snapshots) to catch silent description poisoning, permission expansion, and schema rug-pulls.
- **Runtime Guard / Audit Proxy (`argv-guard proxy`):**
  - Experimental stdio JSON-RPC proxy (`argvguard/runtime/proxy.py`) wrapping any MCP server in `block` or `audit` mode, inspecting live tool-call arguments against `argvguard/kb/data/*.json` to stop dangerous flags (`--upload-pack`, `--pre`, `--kubeconfig`, etc.) before process execution, with optional JSONL audit logging and live `tools/list` prompt-poisoning checks (`--check-prompts`).

## [1.2.0] - 2026-12-06

Tier-1 vendor MCP server threat classes and precision hardening across Python, TypeScript/JavaScript, and Go.

### Added
- **HTTP / SSE MCP Transport Security (`CWE-306`, `CWE-346`, `CWE-942`):**
  - Detects unauthenticated `0.0.0.0` binds, local HTTP/SSE MCP servers missing `Origin`/`Host` validation (DNS rebinding), wildcard `Access-Control-Allow-Origin: *` combined with credentials/cookies, and weak Bearer/OAuth token checks.
- **Database Injections & `read_only` Guard Bypasses (`CWE-89`, `CWE-943`):**
  - Detects MCP parameter interpolation in SQL, Cypher, MongoDB, ClickHouse, and DuckDB queries, plus fragile regex-based `read_only` guards and dangerous statements (`COPY TO`, `ATTACH`, `LOAD EXTENSION`).
- **SSRF v2 Redirect-Bypass & Expanded HTTP Clients (`CWE-918`):**
  - Detects `follow_redirects=True` / `allow_redirects=True` after URL validation and expands coverage across `httpx`, `aiohttp`, `axios`, `got`, `undici`, and Go `http.Client.Do` with custom `CheckRedirect`.
- **Tier-1 22-Repo Audit (`benchmarks/audit-v1.2-tier1.md`):**
  - Re-audited 22 flagship vendor MCP servers (4,315 files, 0 parse errors) and closed 4 false-positive patterns in transport/DB rules with regression tests (`tests/test_transport_security.py`, `tests/test_db_injection.py`, `tests/test_ssrf_v2.py`).

## [1.1.0] - 2026-12-06

### Fixed
- **Python normalized allowlist guards:** propagate allowlist/guard facts across normalized derived variables (e.g. `x_norm = x.lower().strip(); if x_norm not in ALLOWED:`).
- **Go interprocedural helper taint:** filter server-owned URLs in package-local helpers to eliminate false `CWE-918` positives, plus `CWE-22`/`CWE-918` precision fixes across 17 Go MCP repositories.

## [1.0.0] - 2026-12-06

First stable release of `argv-guard` — a multi-language, multi-CWE static security analyzer for Model Context Protocol (MCP) servers.

### Added
- **Multi-language AST backends:**
  - **Python** (`argvguard/static/python_backend.py`, `python_q3.py`, `python_reach.py`): zero-dependency `ast` analysis with FastMCP / MCP SDK decorators, Pydantic schemas, and cross-file reachability.
  - **TypeScript / JavaScript** (`tsjs/extract.js`, `tsjs/q3_extract.js`, `argvguard/static/tsjs_backend.py`): Babel AST extractor with Zod schemas, MCP SDK tool registration, and interprocedural wrapper/guard analysis.
  - **Go** (`goext/`, `argvguard/static/go_backend.py`): zero-dependency stdlib `go/parser` + `go/ast` extractor supporting `mcp-go`, official `go-sdk/mcp` typed input structs, `mcp-golang`, package-local exec wrappers, guard helpers, and reachability.
- **Multi-CWE threat detection pipeline (`argvguard/static/detect.py`):**
  - `CWE-88` (Argument Injection) backed by the CLI binary options knowledge base (`git`, `kubectl`, `docker`, `curl`, `ssh`, `helm`, `rg`, `ffmpeg`, `tar`, `scp`, `rsync`, `find`, etc.).
  - `CWE-78` (OS Command Injection), `CWE-22` (Path Traversal), `CWE-918` (SSRF with fixed-origin precision filtering), and `CWE-200` / `CWE-209` (Sensitive Data & Stack Trace Leaks at the MCP boundary).
- **Refactor-aware `verify-fix`:** compares `before` and `after` revisions to distinguish proven mitigations from incomplete fixes and vanished call sites.
- **Dynamic canary PoC harness (`argvguard/dynamic/`, `--verify-dynamic`, `verify-poc`):** isolated sandbox verification populating `Evidence.dynamic`.
- **Reporting & CI integration:**
  - SARIF 2.1.0 output (`--format sarif`) with complete rule catalog (`docs/rules.md`, `argv-guard rules`, `--version`).
  - Ready-to-use GitHub Action (`action.yml`, `docs/github-action.md`) with `cwe` filter and `verify-fix` PR mode.
  - Local Web UI (`argv-guard ui`) with multi-CWE filtering, taint-chain visualization, and diff view.
  - Content-addressed disk scan cache (`--cache-dir` / `--no-cache`, >90× warm speedup).
  - Multi-stage `Dockerfile` shipping Python + Node extractor + prebuilt static Go extractor binary.
- **Benchmarks, audit & research:**
  - 105-server multi-language corpus manifest (`benchmarks/corpus.jsonl`) and automated CI regression gate (`scripts/regression_gate.py`).
  - Real-world audit across 55 cached public MCP servers (`benchmarks/audit-q4.md`) and technical research report (`docs/research-report-2026.md`).
