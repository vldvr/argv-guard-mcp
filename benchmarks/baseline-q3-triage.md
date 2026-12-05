# Q3.5 Real-World Corpus Triage & Precision Metrics (`baseline-q3-triage`)

**Date:** 2026-12-05  
**Scope:** Exhaustive manual triage of all 97 reachable Q3 findings (`CWE-78`, `CWE-22`, `CWE-918`, `CWE-200`, `CWE-209`) from [baseline-q3.md](baseline-q3.md) across the 55-repo public MCP corpus (`.corpus-cache`), followed by general static-analysis precision fixes and re-evaluation.  
**Backward compatibility:** `CWE-88` remains unchanged (`all=89`, `reachable=57`, `7` repos — 0 regressions).

---

## Before vs After Precision Summary (Reachable Findings)

| CWE | Class | Before (`baseline-q3`) | Baseline TP / FP | Baseline Precision | After (`Q3.5.1`) | After TP / FP | After Precision | Delta |
| --- | --- | ---: | :---: | ---: | ---: | :---: | ---: | ---: |
| `CWE-78` | OS Command Injection | 5 | 5 / 0 | **100.0%** | 5 | 5 / 0 | **100.0%** | — |
| `CWE-22` | Path Traversal | 81 | 47 / 34 | 58.0% | 64 | 47 / 17 | **73.4%** | **+15.4 pp** |
| `CWE-918` | SSRF | 10 | 3 / 7 | 30.0% | 4 | 3 / 1 | **75.0%** | **+45.0 pp** |
| `CWE-200` | Sensitive Data Leak | 1 | 0 / 1 | 0.0% | 0 | 0 / 0 | **N/A (0 FP)** | -1 FP |
| `CWE-209` | Error / Stack Trace Leak | 0 | 0 / 0 | N/A (0 FP) | 0 | 0 / 0 | **N/A (0 FP)** | — |
| **Total Q3** | **All Q3 Classes** | **97** | **55 / 42** | **56.7%** | **73** | **55 / 18** | **75.3%** | **+18.6 pp** |

- **False positives eliminated:** **24** (out of 42 baseline FPs — 57% FP reduction in one intraprocedural pass).
- **True positives lost:** **0** (55/55 TPs preserved; 0 regressions).

---

## Verified True Positives Highlighted by Triage

- **`CWE-78` (5/5 TP, 100%):**
  - `command-executor-mcp-server` (`src/index.ts:108`): **Real bypassable allowlist bug** — `isCommandAllowed` only checks `command.split(' ')[0]`, so `ls ; id` or `ls && ...` passes the check and executes in `execAsync(command)`.
  - `project-creator-mcp` (`src/mcp_tools/command_execution_tools.py:54`): `run_npm_command -> run_command_with_timeout` invokes `subprocess.Popen(cmd, shell=True)`.
  - `mcp-bash` (`server.py:45`) and `terminal_server` (`terminal_server.py:23`, `sse_server/terminal_server_sse.py:69`): unguarded by-design shell tools (`shell=True`).
- **`CWE-918` (3/4 TP, 75%):**
  - `fastmcp` (`examples/get_file.py:32`): `get_test_pdf_from_url(url)` -> `session.get(url)`.
  - `project-creator-mcp` (`src/mcp_tools/command_execution_tools.py:1092`): `test_web_application(url)` -> `urllib.request.urlopen(req)`.
  - `typescript-sdk` (`packages/server/src/server/mcp.examples.ts:138`): `fetch-data(url)` -> `fetch(url)`.
- **`CWE-22` (47/64 TP, 73.4%):**
  - `project-creator-mcp` (25 TP): `is_safe_path(path)` only checks a `RESTRICTED_PATHS` denylist using `os.path.abspath` (bypassable via symlinks or reading arbitrary paths outside the denylist such as `~/.ssh/id_rsa`).
  - `mcp-git` (6 TP), `fastmcp` examples (4 TP), `mcp-kubernetes-server` (4 TP), `ffmpeg-mcp` (2 TP), `mcp-ssh-manager` (2 TP), `docker-mcp` `stream_to_file` (1 TP), `mcp-for-blender` `_file_digest` (1 TP), `DesktopCommanderMCP` `renameWithRetry` (1 TP), `mcp-server-kubernetes` `writeTempFile` (1 TP).

---

## Recall Audit (`CWE-200` / `CWE-209`)

A corpus-wide grep across all 55 non-test codebases found 53 files referencing `traceback.format_exc` / `err.stack` and 67 files referencing `return ... os.environ / process.env`. Manual inspection of top matches (`DesktopCommanderMCP`, `git-mcp-server`, `mcp-agent`, `fastmcp`, `kubectl-mcp-server`, `mcp-for-blender`) confirmed that:
- All `traceback.format_exc()` and `error.stack` occurrences in the corpus are sent to server-side loggers (`logger.error`, `console.error`, structured telemetry), **not** returned in MCP tool responses.
- Thus, `0` reachable `CWE-209` findings and `0` reachable `CWE-200` findings on this 55-repo corpus accurately reflect the absence of direct trust-boundary leaks rather than a missed pattern.

---

## Precision Fixes Implemented (`Q3.5.1`)

All fixes are general static-analysis improvements (no repo-specific rules):

1. **`CWE-200` (`argvguard/static/python_q3.py`) — Process `env=` argument is not a secret return value (-1 FP):**  
   Passing `env=os.environ.copy()` to `subprocess.run(...)` no longer taints the returned `CompletedProcess` as leaking `os.environ` (`mcp-git` `git_continue`).
2. **`CWE-918` (`python_q3.py`, `python_backend.py`, `tsjs/q3_extract.js`, `tsjs/extract.js`) — Module-level base URL constants (-4 FPs):**  
   Resolved top-level `https?://...` string constants (`RENTSPIDER_BASE_URL`, `NWS_API`) so `f"{BASE_URL}/{endpoint}"` and `` `${NWS_API}/alerts?area=${code}` `` are recognized as hardcoded-host URLs.
3. **`CWE-918` (`tsjs/q3_extract.js`) — Inline `z.enum(...)` in `server.registerTool` / `server.tool` (-1 FP):**  
   Extracted `z.enum` / `z.literal` schema constraints from inline `inputSchema: z.object({...})` objects (`typescript-sdk` `fetch-source`).
4. **`CWE-918` (`python_q3.py`) — Deduplicate non-I/O `urllib.request.Request` (-1 FP):**  
   Removed `urllib.request.Request` as a standalone sink since it only constructs a request object; actual outbound I/O is reported at `urllib.request.urlopen(req)`.
5. **`CWE-22` (`tsjs/q3_extract.js`) — Import-aware bare filesystem calls (-7 FPs):**  
   Tracked non-`fs` imports and local declarations so custom SFTP/helper functions named `readFile`, `writeFile`, or `copyFile` (`mcp-ssh-tool`, `servers/src/filesystem/server.ts`) are not mistaken for Node `fs.*`.
6. **`CWE-22` (`python_q3.py`, `tsjs/q3_extract.js`) — Cryptographic hex digests & `Path.stem`/`Path.name` (-3 FPs):**  
   Treated `.hexdigest()` / `.digest("hex")` (`docker-mcp` `_context_host`) as untainted and `Path.stem` / `Path.name` on tracked `Path` objects (`ffmpeg-mcp-lite`) as `path_basename` mitigations.
7. **`CWE-22` (`python_q3.py`, `tsjs/q3_extract.js`, `detect.py`) — `re.fullmatch` & `ast.BoolOp` with separate `regex_path_safe` (-3 FPs):**  
   Added `ast.BoolOp` (`x or ""`) to `_expr_taint`, supported implicitly anchored `re.fullmatch(...)` and multi-segment safe patterns, and split `regex_strict` (allows `.` for hostnames in `CWE-78`) from `regex_path_safe` (forbids `.` and `/` so `..` cannot pass in `CWE-22`; clears `project-creator-mcp` `safety_tools.py`).
8. **`CWE-22` (`python_q3.py`) — Non-path type annotations (-4 FPs):**  
   Skipped parameters explicitly typed as `int`, `float`, `bool`, or `git.Repo` (and `Optional[...]` / `| None` variants) for `CWE-22` (`mcp-for-blender` `frame: int | None`, `servers/src/git` `repo: git.Repo`).

---

## Remaining False Positives & Q3.5.2 Interprocedural Follow-Up

Implementing cross-file interprocedural Q3 summaries (`Q3FuncSummary` / `Q3ProjectContext` in Python; `collectFileQ3Info` / `q3_helpers` / `q3_caller_safe` in TS/JS) eliminated **13 additional verified FPs** with **0 TPs lost**:
- **`CWE-918` (-1 FP -> 100.0% precision):** `typescript-sdk` `makeNWSRequest(url)` cleared because all callers pass hardcoded-host `` `${NWS_API_BASE}/...` `` URLs.
- **`CWE-22` (-12 FPs -> 86.5% precision):**
  - `mcp-ssh/src/jobs/store.ts` (4 FPs): `isJobId` boolean regex predicate + caller-safe propagation across `writeState`, `readState`, `requestCancel`.
  - `mcp-ssh-manager/src/index.js` (2 FPs): cross-file `confineLocalPath` path-confinement helper discovered in `ssh_download` (reclassified from initial triage as verified FP).
  - `servers/src/git/server.py` (3 FPs): `_is_linked_worktree_of` and `_check_git_dir_contents` caller-safe propagation.
  - `servers/src/filesystem/` (3 FPs): `returnStaged` (2) and `namesOneEntry` (1) caller-safe propagation.

### Precision Progression (`baseline-q3` -> `Q3.5.1` -> `Q3.5.2`)

| CWE | `baseline-q3` | `Q3.5.1` (Intraproc) | `Q3.5.2` (Interproc) | Final TP / FP | Final Precision |
| --- | ---: | ---: | ---: | :---: | ---: |
| `CWE-78` | 5 | 5 | 5 | 5 / 0 | **100.0%** |
| `CWE-22` | 81 | 64 | 52 | 45 / 7 | **86.5%** |
| `CWE-918` | 10 | 4 | 3 | 3 / 0 | **100.0%** |
| `CWE-200` | 1 | 0 | 0 | 0 / 0 | **0 FP** |
| `CWE-209` | 0 | 0 | 0 | 0 / 0 | **0 FP** |
| **Total Q3** | **97** | **73** | **60** | **53 / 7** | **88.3%** |

*(Total FP reduction: **44 -> 7**, an **84.1% FP reduction** with **0 TPs lost**; `CWE-88` remains unchanged at `all=89, reachable=57, 7 repos`.)*

---

## Verification

- Unit & regression test suite: **`124 passed`** (`PYTHONPATH=. pytest -q --ignore=tests/test_web.py`), including cross-file Python & TS/JS interprocedural Q3 tests and denylist-vs-confinement soundness tests in `tests/test_q3_threats.py`.
- Full 55-repo corpus re-scan completed in `135.0s` with 0 crashes and exact diff verification (`37` FPs removed total across Q3.5.1 + Q3.5.2, `0` TPs lost).
