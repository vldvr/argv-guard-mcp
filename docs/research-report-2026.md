# Static Security Analysis of Model Context Protocol (MCP) Servers: Methodology, Multi-Language Architecture, and Empirical Findings

**Project:** `argv-guard` v1.0.0  
**Date:** December 2026  
**Scope:** Python, TypeScript/JavaScript, and Go MCP servers · `CWE-88`, `CWE-78`, `CWE-22`, `CWE-918`, `CWE-200`, `CWE-209`

---

## 1. Why MCP Servers Are a Distinct SAST Boundary

Model Context Protocol (MCP) servers sit directly between an LLM agent and local developer or production infrastructure: Git repositories, Kubernetes clusters, Docker daemons, Terraform workspaces, filesystems, and internal HTTP APIs.

When an LLM processes untrusted external content — a GitHub issue, a commit message, a web page, or a log line — indirect prompt injection can steer the arguments passed into an MCP tool handler. Unlike traditional web backends where developers expect hostile input on HTTP endpoints, MCP tool handlers frequently wrap trusted CLI tools (`git`, `kubectl`, `helm`, `rg`, `curl`, `docker`) under the assumption that using `subprocess.run([...], shell=False)`, `child_process.spawn(..., { shell: false })`, or Go's `exec.Command(...)` eliminates injection risk.

It does not. Passing an unvalidated positional parameter into `argv` without an option-stopping separator (`--`) or a leading-dash check allows an attacker to inject arbitrary flags into the underlying binary (**CWE-88: Argument Injection**):

- `git pull origin --upload-pack="id > /tmp/pwn"` → **arbitrary code execution**
- `rg --pre=sh pattern .` → **arbitrary code execution**
- `kubectl config use-context --kubeconfig=/tmp/evil` → **cluster credential exfiltration / SSRF**
- `curl ... -o /path/to/overwrite` → **arbitrary file write**

Alongside argument injection, MCP tool handlers routinely expose four adjacent vulnerability classes at the same trust boundary: OS command injection (`CWE-78`), path traversal (`CWE-22`), SSRF (`CWE-918`), and sensitive environment/stack-trace leaks in tool responses (`CWE-200` / `CWE-209`).

---

## 2. Architecture of `argv-guard`

`argv-guard` separates **language-specific extraction** from **security reasoning** through a shared intermediate representation (`Candidate`):

```text
  Python (.py)  ──▶ stdlib ast (python_backend.py + python_q3.py + python_reach.py) ──┐
  TS / JS       ──▶ Babel AST  (tsjs/extract.js + tsjs/q3_extract.js)               ──┼──▶ Candidate JSON/Model
  Go (.go)      ──▶ stdlib go/ast (goext/*.go)                                      ──┘           │
                                                                                                  ▼
                                                                                     detect.py + Binary KB
                                                                                                  │
                                                            ┌─────────────────┬───────────────────┼───────────────────┐
                                                            ▼                 ▼                   ▼                   ▼
                                                      Console / JSON    SARIF 2.1.0          verify-fix        Dynamic Canary
                                                       & Local Web UI   (GitHub Code Scan)   (PR diff check)   PoC Harness
```

Key design properties:

1. **Zero Python runtime dependencies** for the core static engine (`dependencies = []` in `pyproject.toml`). The TypeScript/JavaScript extractor runs via Node/Babel, and the Go extractor uses Go's standard library (`go/parser`, `go/ast`) with zero third-party Go modules.
2. **Unified detection & KB engine (`argvguard/static/detect.py`, `argvguard/kb/data/*.json`):** Subcommand resolution (`git -c ... clone` → `clone`, `docker container run` → `run`), boolean vs. value-taking flag arity, and wrapper-policy diffing all happen in one place so Python, TypeScript, and Go behave identically.
3. **Interprocedural reachability & wrapper policies:** All three backends trace calls from registered MCP tool handlers (`@mcp.tool()`, `server.tool(...)`, `s.AddTool(...)`, `mcp.AddTool(...)`) through helpers and project-local exec wrappers. If a wrapper implements a flag denylist, `detect.py` diffs that denylist against the KB's dangerous options for the target binary — clearing the finding only if every reachable dangerous option is actually covered.
4. **Refactor-aware `verify-fix`:** Comparing `before` and `after` revisions groups verdicts by `(tool, param, binary, subcommand, role)` and distinguishes three outcomes: **proven mitigated** (separator/guard/wrapper covers the KB flags), **still vulnerable** (incomplete fix), and **vanished/unverified** (call site disappeared or moved out of reach).
5. **Isolated dynamic canary PoC harness (`--verify-dynamic` / `verify-poc`):** Enriches static findings with reproducible `Evidence.dynamic` verification in a sandboxed environment (loopback-only SSRF canary, isolated temp-dir traversal probes, harmless option-parsing probes).
6. **Content-addressed disk cache:** Keyed by SHA-256 of analyzer/KB source files plus scanned file contents. On the 19-file multi-CWE regression fixture suite, cold scan takes `0.275s` and warm cache scan takes `3.0ms` (**91.1× speedup**).

---

## 3. Empirical Study: 55 Real-World Public MCP Servers

We ran `argv-guard` (`--reachable-only`, `--no-cache`, all 5 threat classes enabled) across **55 locally cached public MCP server repositories** from `benchmarks/corpus.jsonl` (part of our 105-server multi-language manifest covering Python, TypeScript/JavaScript, and Go).

### 3.1 Aggregate Results

| Metric | Value |
| --- | ---: |
| Repositories audited | `55` |
| Source files analyzed | `7,356` (`3,680` Python · `3,672` TS/JS · `4` Go) |
| Total cold scan time | `135.7s` (~`18.4ms` / file) |
| Total reachable findings | `117` |
| High-confidence `critical` / `high` findings | `66` across `16` repositories |

| Threat Class | Reachable Findings | Share |
| --- | ---: | ---: |
| `CWE-88` (Argument Injection) | `57` | `48.7%` |
| `CWE-22` (Path Traversal) | `52` | `44.4%` |
| `CWE-78` (Command Injection) | `5` | `4.3%` |
| `CWE-918` (SSRF) | `3` | `2.6%` |
| `CWE-200` / `CWE-209` (Secret / Stack Leak) | `0` | `0.0%` |
| **Total** | **`117`** | **`100%`** |

### 3.2 Key Observations

1. **Argument injection (`CWE-88`) and path traversal (`CWE-22`) dominate real-world MCP risk (93.1% combined).** Developers have largely internalized "don't use `shell=True`" (hence only 5 `CWE-78` findings, most of them in intentional shell-runner tools), yet routinely pass raw tool parameters straight into `argv` arrays and filesystem APIs.
2. **Wrapper illusions are common.** Several servers include comments such as *"execute command safely"* around `spawn(bin, args, { shell: false })` while performing zero validation on `args`.
3. **Multi-step triage is essential for responsible disclosure.** Filtering by `--reachable-only` and excluding intentional shell-runner tools and SDK example files narrowed the 117 raw findings down to **6 high-confidence, manually verified real-world vulnerability dossiers** (`AG-2026-001` through `AG-2026-006`) queued for coordinated 90-day disclosure.

### 3.3 Follow-Up: Go Corpus (17 Repos) & Tier-1 Vendor Cohort (22 Flagship Repos)

To test whether the same patterns hold across languages and organizational maturity, we extended the audit to **39 additional repositories** (bringing the total to **94 public MCP servers / 13,655 source files**):

| Cohort | Repos | Files | Cold Scan | `CWE-88` | `CWE-78` | `CWE-22` | `CWE-918` | `CWE-200/209` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Community Python + TS/JS | `55` | `7,356` | `135.7s` | `57` | `5` | `52` | `3` | `0` |
| Go MCP Servers (`goext/`) | `17` | `1,984` | `3.39s` | `0` | `0` | `13` | `9` | `1` |
| Tier-1 Vendor Flagships (AWS, Cloudflare, Microsoft, Supabase, Sentry, Stripe, MongoDB, HashiCorp, Neo4j, ClickHouse, etc.) | `22` | `4,315` | `44.9s` | `0` | `0` | `4`* | `6`* | `0` |
| **Combined Total** | **`94`** | **`13,655`** | **`184.0s`** | **`57`** | **`5`** | **`69`** | **`18`** | **`1`** |

> *Manual triage of all 10 initial hits in the Tier-1 vendor cohort (`awslabs/mcp`, `cloudflare/mcp-server-cloudflare`) confirmed existing upstream mitigations (`validate_urls()`, `VALID_PLATFORMS` allowlist, `_safe_extract_members(tar)`, and hardened `call_aws`), yielding **0 exploitable CLI/FS/SSRF findings** across the 22 flagship vendor repos.

This sharp empirical split — **high density of classic `CWE-88` / `CWE-22` vulnerabilities in community CLI-wrapper servers vs. 0 across 22 Tier-1 vendor flagships and 17 Go servers** — highlights two practical takeaways:
- **Where static CLI/FS SAST delivers maximum immediate ROI:** community-maintained Python/TS MCP servers that wrap local binaries (`git`, `kubectl`, `helm`, `rg`, `curl`, `docker`) and filesystem tools.
- **Where Go and Tier-1 vendor servers differ:** they overwhelmingly use native SDKs (`client-go`, `go-github`, SQL lexers, DB-enforced `READ` transactions, and explicit URL/tar validators) rather than shelling out.

---

## 4. Anonymized Real-World Case Studies

To respect coordinated disclosure timelines, repository identifiers are withheld here until maintainers publish patches. Each pattern below was manually verified line-by-line in production open-source MCP servers:

### Case A — Git Remote Operations (`CWE-88`, Critical · Code Exec)
- **Pattern:** `repo.git.pull(*flags, remote, branch)` and `repo.git.fetch(...)` where `remote` and `branch` come directly from MCP tool parameters.
- **Why it matters:** Without `--` or a leading-dash check, supplying `--upload-pack=<cmd>` turns a routine repository sync into host-level code execution.
- **Fix:** Reject any `remote` / `branch` starting with `"-"` (or enforce strict ref validation) and insert `"--"` before positional operands.

### Case B — Ripgrep Search Wrapper (`CWE-88`, Critical · Code Exec)
- **Pattern:** A TypeScript ripgrep MCP server explicitly mapped a tool parameter to `['--pre', args.pre]` and appended `args.pattern` as a bare positional without `--`.
- **Why it matters:** `rg --pre <cmd>` executes `<cmd>` as a preprocessor on every matched file. Even if `args.pre` is removed from the schema, an unguarded `args.pattern` starting with `--pre=` re-opens the exact same RCE vector.
- **Fix:** Remove `--pre` / `--pre-glob` from the schema and pass `['-e', pattern, '--', normalizedPath]`.

### Case C — Kubernetes & Helm Orchestrators (`CWE-88` & `CWE-22`, High)
- **Pattern:** Multiple Kubernetes MCP servers pass `context_name`, `ports`, `chart`, and `keyword` directly to `kubectl` and `helm` subcommands without `--` or dash validation. In one server, the pod-copy tool also calls `tar.extractall(path=local_path)` without `filter="data"` or base-directory confinement (Zip Slip + path traversal).
- **Fix:** Enforce strict allowlist/regex validation on Kubernetes/Helm identifiers, insert `"--"`, confine local destination paths with `resolved.is_relative_to(base)`, and use `tar.extractall(..., filter="data")`.

### Case D — Unvalidated `curl` & `urlopen` Wrappers (`CWE-88` & `CWE-918`, High)
- **Pattern:** An HTTP wrapper spawned `curl` with unvalidated `args` (allowing `-o` file overwrite and `-K` config read), while a Python scaffolding server passed raw tool URLs directly to `urllib.request.urlopen()` (allowing `file://` reads and cloud metadata SSRF to `169.254.169.254`).
- **Fix:** Allowlist safe read-only flags and place `"--"` before the URL for `curl`; for HTTP clients, validate `http`/`https` schemes and block loopback/private/link-local IPs after DNS resolution.

---

## 5. Reproducibility

Every metric and regression check in this report can be reproduced locally from this repository:

```sh
# 1. Install TS/JS extractor deps (Go extractor compiles automatically via stdlib)
npm ci --prefix tsjs

# 2. Run the full test suite (Python, TS/JS, Go, SARIF, verify-fix, dynamic harness)
PYTHONPATH=. pytest -q

# 3. Run the labeled fixture evaluation & multi-CWE CI regression gate
python3 scripts/release/evaluate.py
python3 scripts/regression_gate.py

# 4. Scan any Python / TypeScript / Go MCP server
python3 -m argvguard.cli scan /path/to/mcp-server --reachable-only --format sarif
```

See [docs/rules.md](rules.md) for the complete SARIF rule catalog and [benchmarks/mcp-security-benchmark-2026.md](../benchmarks/mcp-security-benchmark-2026.md) for the live benchmark and disclosure tracker.
