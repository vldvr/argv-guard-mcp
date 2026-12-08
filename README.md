# argv-guard

<p>
  <a href="https://pypi.org/project/argv-guard/"><img src="https://img.shields.io/pypi/v/argv-guard" alt="PyPI" height="20" /></a>
  <a href="https://marketplace.visualstudio.com/items?itemName=vldvr.argv-guard-mcp"><img src="https://img.shields.io/badge/VS%20Code-Marketplace-007ACC" alt="VS Code Marketplace" height="20" /></a>
  <a href="https://github.com/marketplace/actions/argv-guard-mcp-security-scanner"><img src="https://img.shields.io/badge/GitHub%20Marketplace-Action-blue" alt="GitHub Marketplace" height="20" /></a>
  <a href="https://vldvr.github.io/argv-guard-mcp/security-index/"><img src="https://vldvr.github.io/argv-guard-mcp/security-index/badges/grade-A.svg" alt="MCP Security Index" height="20" /></a>
</p>

**Offline SAST, Cross-Server Lethal Trifecta auditor, MCP OAuth 2.1 checker, deterministic patch verifier, and one-command runtime firewall for Model Context Protocol (MCP) servers.**

Supports **Python, TypeScript/JavaScript, Go, Rust, C#/.NET, and Java/Kotlin** across **21 canonical SARIF 2.1.0 rules** (`CWE-88`, `CWE-78`, `CWE-22`, `CWE-89`/`943`, `CWE-918`, `CWE-200`/`209`, `CWE-306`/`346`/`942`, `CWE-74` Tool Poisoning / Prompts / Sampling / Elicitation, and MCP OAuth 2.1 `CWE-287`/`CWE-863`).

**[Public MCP Security Index](https://vldvr.github.io/argv-guard-mcp/security-index/)** · **[Verified Fixes](https://vldvr.github.io/argv-guard-mcp/security-index/verified-fixes.html)** · **[Interactive case study](https://vldvr.github.io/argv-guard-mcp/demo/)** · **[VS Code Extension](editors/vscode/README.md)**

## Quick Start (1 problem → 1 command)

```sh
pip install argv-guard                           # zero-dependency core (optional: pip install 'argv-guard[treesitter]')

# 1. Audit all connected MCP servers together for cross-server Lethal Trifecta exfiltration chains
argv-guard audit-workspace --format markdown

# 2. Prove a security patch actually eliminates the flagged attack path in CI
argv-guard verify-fix tests/fixtures/verifyfix/before tests/fixtures/verifyfix/after --strict

# 3. Preview runtime firewall wrapping without modifying configs or launching servers
argv-guard wrap --dry-run
#    Apply wrapping in place and pin live tools/list schemas (launches matching stdio servers):
argv-guard wrap --probe

# 4. Scan an MCP server repo with deterministic auto-fix previews (or SARIF 2.1.0 fixes for GitHub/VS Code)
argv-guard scan path/to/project --reachable-only --check-prompts --suggest-fix

# 5. Generate an SVG security grade badge for your MCP server README
argv-guard badge path/to/project -o badge.svg --markdown
```

> **Note on `wrap` and TOML configs (Codex):** `argv-guard wrap --dry-run` is read-only and never launches servers or edits files, whereas `wrap --probe` spawns matching stdio servers to pin `tools/list` schemas and rewrites JSON client configs (`Cursor`, `Claude Desktop`, `Claude Code`, `VS Code`). For Codex `~/.codex/config.toml`, `argv-guard status` and `argv-guard audit-workspace` discover and inspect all `[mcp_servers.*]` entries, while `argv-guard wrap` intentionally skips `.toml` files with a warning and exits `0` rather than rewriting TOML in place.

Open [docs/demo/index.html](docs/demo/index.html) (or the [live interactive walkthrough](https://vldvr.github.io/argv-guard-mcp/demo/)) to inspect **two short runs** generated directly from CLI JSON reports:
1. **`audit-workspace` (Cross-Server Lethal Trifecta):** how connecting three individually normal MCP servers (`filesystem`, `fetch`, `github`) creates a private-data + untrusted-input + outbound-exfiltration chain.
2. **`verify-fix` (Deterministic Patch Verification):** tracing a TypeScript parameter into `kubectl get` and separating three post-patch outcomes (`Fixed`, `Remaining`, `Vanished`) under `--strict`.

Rebuild the walkthrough with `npm ci --prefix tsjs` and `python3 scripts/build_demo.py`.

![Interactive walkthrough showing cross-server Lethal Trifecta detection (audit-workspace) and strict patch verification (verify-fix)](docs/demo-preview.png)

The analyzer reads source code. Its conclusions depend on recognized calls, guards and options in the knowledge base. A finding identifies code to review. Runtime exploitability requires separate evidence.

## How to judge the results

A reviewer has to answer two questions after a patch: did the dangerous argument stop reaching the command, and can the analyzer explain why? In the [three-handler TypeScript case](docs/demo/comparison.json), warnings fall from three to one. Only one handler has a verified mitigation. A second still raises a warning. The third lost its command call, so its safety remains unverified.

To check detection on the project's own regression corpus, run:

```sh
npm ci --prefix tsjs
python3 scripts/release/evaluate.py
```

| Language | Functions expected to raise a warning | In-scope controls expected to stay quiet |
| --- | ---: | ---: |
| Python | 4 of 4 flagged | 7 of 7 quiet |
| TypeScript | 11 of 11 flagged | 4 of 4 quiet |

Each function counts once, even when it has multiple findings. The controls exercise option values, separators, allowlists and guards. Two functions use a binary outside the knowledge base and are excluded. These are developer-authored regression fixtures. Accuracy on independent repositories remains unmeasured. The [evaluation script](scripts/release/evaluate.py) lists every label and fails on missing fixtures, unexpected results or incomplete analysis.

## Run locally

Python 3.10+ is required (Python, Rust, C#/.NET, and Java/Kotlin backends are zero-dependency; install optional `tree-sitter` grammars with `pip install 'argv-guard[treesitter]'` for full CST parsing via `--parser auto|treesitter|regex`). For JavaScript and TypeScript, install Node.js and run `npm ci --prefix tsjs` from this checkout. For Go, install the Go toolchain (1.21+); the zero-dependency `go/ast` extractor in `goext/` compiles automatically on first scan.

```sh
python3 -m argvguard.cli init
python3 -m argvguard.cli ui
python3 -m argvguard.cli scan path/to/project --format json --suggest-fix
python3 -m argvguard.cli scan path/to/project --format sarif --output argv-guard.sarif --reachable-only --check-prompts
python3 -m argvguard.cli audit-surface path/to/project --format markdown
python3 -m argvguard.cli audit-workspace --format markdown --strict
python3 -m argvguard.cli badge path/to/project -o badge.svg --markdown
python3 -m argvguard.cli verify-fix tests/fixtures/verifyfix/before tests/fixtures/verifyfix/after
python3 -m argvguard.cli verify-schema path/to/before path/to/after
python3 -m argvguard.cli wrap --client cursor --probe
python3 -m argvguard.cli status
python3 -m argvguard.cli unwrap --client cursor
python3 -m argvguard.cli proxy --mode block --check-prompts --trifecta-guard -- python3 path/to/mcp_server.py
python3 -m argvguard.cli proxy --http --listen 127.0.0.1:8080 --upstream http://127.0.0.1:3000 --policy argv-guard-policy.yaml
python3 -m argvguard.cli rules
```

See [docs/rules.md](docs/rules.md) for the complete SARIF rule catalog, [docs/ide-integrations.md](docs/ide-integrations.md) for VS Code / JetBrains / GitLab SAST profiles, [docs/security-index/index.html](docs/security-index/index.html) for the 200+ server Public MCP Security Index, [benchmarks/mcp-security-benchmark-2026.md](benchmarks/mcp-security-benchmark-2026.md) for the public MCP security benchmark, and [CHANGELOG.md](CHANGELOG.md) for release notes.

The web console runs on localhost. Use **Scan** for a local source tree and **Verify fix** to compare two revisions. The CLI and console share the analysis pipeline.

## GitHub Actions (SARIF 2.1.0) & pre-commit

Run `argv-guard` in CI with the composite action in [action.yml](action.yml). It scans Python, TypeScript/JavaScript, and Go MCP repositories, uploads SARIF 2.1.0 alerts to GitHub Code Scanning, checks tool descriptions (`check-prompts`), and supports `mode: verify-fix` and `mode: verify-schema` on Pull Requests.

```yaml
permissions:
  contents: read
  security-events: write # required only when upload-sarif: "true"

steps:
  - uses: actions/checkout@v4
  - uses: vldvr/argv-guard-mcp@v4.1.1
    with:
      mode: scan
      path: .
      format: sarif
      upload-sarif: "true"
      reachable-only: "true"
      check-prompts: "true"
      strict: "true"
```

See [docs/github-action.md](docs/github-action.md) for full workflow examples (`scan`, `verify-fix`, and `verify-schema`) and input options.

**Live CI example:** [`Drewnja/coras-mcp`](https://github.com/Drewnja/coras-mcp) runs `vldvr/argv-guard-mcp@v4.1.1` with GitHub Code Scanning SARIF upload and displays a Grade A badge in its README.

For local pre-commit checks, add [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml) to `.pre-commit-config.yaml` (see [docs/pre-commit.md](docs/pre-commit.md)):

```yaml
repos:
  - repo: https://github.com/vldvr/argv-guard-mcp
    rev: v4.1.1
    hooks:
      - id: argv-guard
      - id: argv-guard-prompts
```

## Docker

From this checkout, mount a project read-only and open the token URL from the container logs.

```sh
ARGVGUARD_PROJECT="/absolute/path/to/project" docker compose up -d --build
docker compose logs ui
```

Select **Scan** with the default path `/scan`. Stop the service with `docker compose down`.

## How it works

1. Python's AST and a Babel-based extractor locate tool parameters and calls to external commands.
2. The analyzer classifies argument positions and checks modeled guards against rules for the relevant command.
3. The comparison groups results by tool, parameter, command, subcommand and argument role. It records whether it found a mitigation, a remaining finding, or a call site it could no longer trace.

Review results alongside the source. Runtime values, unfamiliar wrappers and commands outside the rule set can limit coverage. Multiple call sites can map to one comparison key.

## Development

```sh
npm ci --prefix tsjs
python3 tests/run.py
python3 scripts/release/evaluate.py
python3 scripts/regression_gate.py
python3 scripts/build_demo.py
```

The test workflow checks Python 3.10 and 3.12. A separate packaging job installs the wheel into a clean environment and exercises both language backends.

## Free 30-Minute MCP Perimeter Review (Engineering Teams 20+)

Running Cursor, Claude Code, VS Code, or internal MCP servers across a 20+ engineer team? I offer a **free, hands-on 30-minute MCP perimeter review** (`audit-workspace` walkthrough + Lethal Trifecta & runtime hardening plan — 100% local on your side, no source code or secrets shared).

**[Book via email → hello@wkiseven.me](mailto:hello@wkiseven.me?subject=Free%2030-min%20MCP%20Perimeter%20Review)**

## License

[MIT](LICENSE)
