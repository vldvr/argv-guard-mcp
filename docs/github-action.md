# GitHub Action Integration

`argv-guard` ships a composite GitHub Action ([action.yml](../action.yml)) that runs multi-CWE static security checks (`CWE-88`, `CWE-78`, `CWE-22`, `CWE-918`, `CWE-200`, `CWE-209`) on Python and TypeScript/JavaScript MCP servers, uploads **SARIF 2.1.0** alerts to GitHub Code Scanning, and supports PR diff verification via `verify-fix`.

---

## 1. Quick Start: Scan + SARIF Upload on Push & PR

Add `.github/workflows/argv-guard.yml` to your MCP server repository:

```yaml
name: argv-guard

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: vldvr/argv-guard-mcp@main
        with:
          mode: scan
          path: .
          format: sarif
          output-file: argv-guard.sarif
          upload-sarif: "true"
          reachable-only: "true"
          cwe: "" # empty = all CWEs; e.g. "CWE-88,CWE-78,CWE-22,CWE-918"
          strict: "true"
```

> [!TIP]
> `reachable-only: "true"` focuses CI checks on exec sites reachable from MCP tool entry points, filtering out local dev scripts and standalone CLI helpers.

---

## 2. PR Fix Verification (`verify-fix`)

To verify that a Pull Request actually closes prior findings across all (or selected) CWE classes (distinguishing proven `FIXED` sites from `REMAINING` or `VANISHED` ones):

```yaml
name: argv-guard-verify-fix

on:
  pull_request:

permissions:
  contents: read

jobs:
  verify-fix:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: vldvr/argv-guard-mcp@main
        with:
          mode: verify-fix
          path: .
          reachable-only: "true"
          strict: "true"
```

Note `fetch-depth: 0` so the action can check out the PR base commit into a temporary `git worktree` and compare `base` vs `head`.

---

## 3. Inputs & Outputs

| Input | Default | Description |
| --- | --- | --- |
| `mode` | `scan` | `scan` (full scan) or `verify-fix` (compare `base-ref` vs `HEAD`). |
| `path` | `.` | File or directory to scan. |
| `base-ref` | `""` | Base git ref/SHA for `verify-fix` (defaults to PR base SHA or `HEAD~1`). |
| `format` | `sarif` | Output format for `scan`: `sarif`, `json`, or `text`. |
| `output-file` | `argv-guard.sarif` | Output file path for `sarif` / `json` reports. |
| `upload-sarif` | `"true"` | Upload SARIF report via `github/codeql-action/upload-sarif@v3`. |
| `reachable-only` | `"true"` | Only report findings reachable from MCP tool entry points. |
| `cwe` | `""` | Comma-separated CWE filter (e.g. `CWE-88,CWE-78,CWE-22`). Empty scans all 6 supported classes. |
| `strict` | `"true"` | Exit non-zero on findings or incomplete analysis. |
| `include-tests` | `"false"` | Include test directories and test files. |
| `python-version` | `"3.12"` | Python runtime version. |
| `node-version` | `"20"` | Node.js runtime version (for TS/JS analysis). |

| Output | Description |
| --- | --- |
| `sarif-file` | Path to the generated SARIF 2.1.0 report (if generated). |
| `exit-code` | Exit code returned by `argv-guard`. |

---

## 4. Running SARIF Locally

```bash
argv-guard scan . --format sarif --output argv-guard.sarif --reachable-only
# Or restrict to specific threat classes:
argv-guard scan . --format sarif --output argv-guard.sarif --reachable-only --cwe CWE-88,CWE-78,CWE-22
```
