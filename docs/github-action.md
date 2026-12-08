# GitHub Action Integration

`argv-guard` ships a Marketplace-ready composite GitHub Action ([action.yml](../action.yml)) that runs multi-CWE static security checks (`CWE-88`, `CWE-78`, `CWE-22`, `CWE-89`/`CWE-943`, `CWE-918`, `CWE-306`/`CWE-346`/`CWE-942`, `CWE-200`/`CWE-209`, and `CWE-74`) on Python, TypeScript/JavaScript, and Go MCP servers, uploads **SARIF 2.1.0** alerts to GitHub Code Scanning, and supports PR verification via `verify-fix` and `verify-schema`.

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
      - uses: vldvr/argv-guard-mcp@v1.5.0
        with:
          mode: scan
          path: .
          format: sarif
          output-file: argv-guard.sarif
          upload-sarif: "true"
          reachable-only: "true"
          check-prompts: "true"
          cwe: "" # empty = all CWEs; e.g. "CWE-88,CWE-78,CWE-89,CWE-918,CWE-74"
          strict: "true"
```

> [!TIP]
> `reachable-only: "true"` focuses CI checks on sinks reachable from MCP tool entry points, filtering out local dev scripts and standalone CLI helpers. Set `node-version: "skip"` or `go-version: "skip"` if your repository does not contain TS/JS or Go code to speed up setup.

---

## 2. PR Fix Verification (`verify-fix`)

Verify that a Pull Request actually closes prior findings across all (or selected) CWE classes, distinguishing proven `FIXED` sites from `REMAINING` or `VANISHED` ones:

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
      - uses: vldvr/argv-guard-mcp@v1.5.0
        with:
          mode: verify-fix
          path: .
          format: markdown
          reachable-only: "true"
          strict: "true"
```

---

## 3. PR Rug-Pull & Schema Diff Guard (`verify-schema`)

Compare exported MCP tool schemas and descriptions between the PR base commit and `HEAD` to catch silent description poisoning, hidden prompt injection, or unexpected privilege escalation:

```yaml
name: argv-guard-verify-schema

on:
  pull_request:

permissions:
  contents: read

jobs:
  verify-schema:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: vldvr/argv-guard-mcp@v1.5.0
        with:
          mode: verify-schema
          path: .
          format: markdown
          strict: "true"
```

Note `fetch-depth: 0` for both `verify-fix` and `verify-schema` so the action can check out the PR base commit into a temporary `git worktree` and compare `base` vs `head`.

---

## 4. Inputs & Outputs

| Input | Default | Description |
| --- | --- | --- |
| `mode` | `scan` | `scan` (full scan), `verify-fix` (PR fix verification), or `verify-schema` (PR rug-pull / schema diff). |
| `path` | `.` | File or directory to scan. |
| `base-ref` | `""` | Base git ref/SHA for `verify-fix` / `verify-schema` (defaults to PR base SHA or `HEAD~1`). |
| `format` | `sarif` | Output format: `sarif`, `json`, or `text` for `scan`; `text`, `json`, or `markdown` for `verify-fix`/`verify-schema`. |
| `output-file` | `argv-guard.sarif` | Output file path for reports. |
| `upload-sarif` | `"true"` | Upload SARIF report via `github/codeql-action/upload-sarif@v4` (non-fatal warning if `security-events: write` is missing). |
| `reachable-only` | `"true"` | Only report findings reachable from MCP tool entry points. |
| `check-prompts` | `"false"` | Inspect MCP tool docstrings, descriptions, and `inputSchema` for tool poisoning (`CWE-74`). |
| `cwe` | `""` | Comma-separated CWE filter (e.g. `CWE-88,CWE-78,CWE-89,CWE-918`). Empty scans all supported classes. |
| `strict` | `"true"` | Exit non-zero on findings, high-risk schema changes, or incomplete analysis. |
| `include-tests` | `"false"` | Include test directories and test files. |
| `python-version` | `"3.12"` | Python runtime version. |
| `node-version` | `"20"` | Node.js runtime version for TS/JS analysis (`"skip"` to disable). |
| `go-version` | `"1.22"` | Go runtime version for Go analysis (`"skip"` to disable). |

| Output | Description |
| --- | --- |
| `sarif-file` | Path to the generated SARIF 2.1.0 report (if generated). |
| `report-file` | Path to the generated report file (SARIF, JSON, or Markdown), if written. |
| `exit-code` | Exit code returned by `argv-guard`. |

---

## 5. Running Locally

```bash
argv-guard scan . --format sarif --output argv-guard.sarif --reachable-only --check-prompts
# Compare MCP schemas across two revisions:
argv-guard verify-schema before/ after/ --format markdown --strict
```
