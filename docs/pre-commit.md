# pre-commit Integration

`argv-guard` provides official [`pre-commit`](https://pre-commit.com/) hooks in [.pre-commit-hooks.yaml](../.pre-commit-hooks.yaml) so MCP server security checks run locally before every commit.

---

## 1. Quick Start

Add the following to `.pre-commit-config.yaml` in your MCP server repository:

```yaml
repos:
  - repo: https://github.com/vldvr/argv-guard-mcp
    rev: v1.5.0
    hooks:
      - id: argv-guard
      - id: argv-guard-prompts
```

Install the git hook once:

```sh
pre-commit install
```

Run on all files manually:

```sh
pre-commit run --all-files
```

---

## 2. Available Hooks

| Hook ID | Scope | Default command | Best for |
| --- | --- | --- | --- |
| `argv-guard` | Staged files (`pass_filenames: true`) | `argv-guard scan --strict` | Fast per-commit checks for CWE-88, CWE-78, CWE-22, CWE-89/943, CWE-918, CWE-306/346/942, CWE-200/209 |
| `argv-guard-prompts` | Staged files (`pass_filenames: true`) | `argv-guard scan --check-prompts --cwe CWE-74 --strict` | Blocking hidden prompt injection, invisible Unicode, and tool poisoning in MCP tool descriptions |
| `argv-guard-repo` | Whole repository (`pass_filenames: false`) | `argv-guard scan . --reachable-only --strict` | Cross-file MCP reachability checks (recommended for `stages: [pre-push]` or CI) |

---

## 3. Customization Examples

### Restrict to specific CWEs or include tests

```yaml
repos:
  - repo: https://github.com/vldvr/argv-guard-mcp
    rev: v1.5.0
    hooks:
      - id: argv-guard
        args: ["--cwe", "CWE-88,CWE-78,CWE-89,CWE-918", "--strict"]
      - id: argv-guard-repo
        stages: [pre-push]
```

### Language prerequisites

- **Python & Rust:** zero external dependencies (runs directly in the `pre-commit` Python virtualenv).
- **TypeScript / JavaScript:** requires `node` on `PATH` and Babel deps installed in `tsjs/` (or run via Docker / GitHub Action in CI).
- **Go:** requires `go` 1.21+ on `PATH`; `goext/` compiles automatically on first scan.
