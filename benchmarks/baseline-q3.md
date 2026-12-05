# Q3 Multi-CWE Corpus Baseline (`baseline-q3`)

**Date:** 2026-12-05  
**Scope:** Full Q3 threat-class expansion across Python and TypeScript/JavaScript on the unified `argv-guard` pipeline (`CWE-88`, `CWE-78`, `CWE-22`, `CWE-918`, `CWE-200`, `CWE-209`).  
**Corpus:** 55 cached public MCP server repositories (`.corpus-cache`, 7,352 source files).  
**Total cold scan time:** 92.3s (2 repos with partial parse warnings; 0 crashes).

---

## Summary by Threat Class

| CWE | Class | All Findings | Reachable-Only Findings | Repos w/ Reachable Findings |
| --- | --- | ---: | ---: | ---: |
| `CWE-88` | Argument Injection (CLI options) | 89 | 57 | 7 |
| `CWE-78` | OS Command Injection (shell) | 37 | 5 | 4 |
| `CWE-22` | Path Traversal (filesystem) | 1,957 | 81 | 15 |
| `CWE-918` | SSRF (outbound HTTP) | 297 | 10 | 4 |
| `CWE-200` | Sensitive Data Leak (trust boundary) | 1 | 1 | 1 |
| `CWE-209` | Error / Stack Trace Leak (trust boundary) | 0 | 0 | 0 |

`--cwe CWE-88` remains 100% backward-compatible with the Q1/Q2 baseline.

---

## Precision Tuning from First Corpus Pass

Running Q3 on 55 real-world MCP repositories surfaced three concrete false-positive patterns that were fixed before freezing this baseline:

1. **`CWE-22` (`Path.replace` / `Path.rename` on non-Path objects):**  
   `str.replace(a, b)` and SDK methods like `container.rename(name)` initially matched `Path.replace` / `Path.rename`. Requiring the receiver to be a tracked `pathlib.Path` expression/variable reduced reachable `CWE-22` findings from **115 -> 81** (and total from 2,486 -> 1,957).
2. **`CWE-918` (SDK / dict `.get()` calls):**  
   `client.containers.get(id)`, `client.plugins.get(name)`, and `_clients.get(host)` matched generic `client.get(...)` heuristics. Restricting generic client `.get()` to 2-part chains on exact HTTP client names with URL-like arguments reduced reachable `CWE-918` findings from **24 -> 10** (and total from 401 -> 297).
3. **`CWE-200` (internal token/client helper functions):**  
   Internal helpers returning `os.getenv("GITHUB_TOKEN")` or an initialized `httpx.Client` to a parent tool do not cross the MCP trust boundary. Scoping `CWE-200`/`CWE-209` to MCP tool entry points (`is_mcp_tool=True`) reduced reachable `CWE-200` findings from **28 -> 1**.

---

## Sample Reachable Findings

- **`CWE-78`:** `command-executor-mcp-server` (`execAsync`), `mcp-bash` (`subprocess.Popen(shell=True)`), `project-creator-mcp` (`subprocess.Popen(shell=True)`), `terminal_server` (`subprocess.run(shell=True)`).
- **`CWE-22`:** `DesktopCommanderMCP` (`fs.rename`), `docker-mcp` (`os.replace`, `Path.read_text`), `fastmcp` (`os.listdir`, `open`), `ffmpeg-mcp` (`os.makedirs`).
- **`CWE-918`:** `fastmcp` (`session.get(url)`), `mcp-agent` (`session.get(endpoint)`), `project-creator-mcp` (`urllib.request.Request`/`urlopen(url)`), `typescript-sdk` examples (`fetch`).
- **`CWE-200`:** `mcp-git` (`git_continue` returning `os.environ` context).

---

## Verification

- Unit & integration suite: `120 passed` (`tests/test_q3_threats.py` + all Q1/Q2 tests, excluding local-socket `test_web.py` inside sandbox).
- SARIF 2.1.0 taxonomy expanded to 8 canonical rules (`CWE-88` x3 + `CWE-78`, `CWE-22`, `CWE-918`, `CWE-200`, `CWE-209`).
- CLI `--cwe` filter verified across `scan` (text/json/sarif), `verify-fix`, and content-addressed cache (`schema v2`).
