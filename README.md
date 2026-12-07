# argv-guard

argv-guard traces arguments from **Python, TypeScript/JavaScript, Go, Rust, C#/.NET, and Java/Kotlin** MCP tools into command-line, filesystem, database, HTTP, and output sinks. It detects argument injection (`CWE-88`), command injection (`CWE-78`), path traversal (`CWE-22`), SQL/Cypher/NoSQL injection & `read_only` bypasses (`CWE-89`/`CWE-943`), SSRF & redirect bypasses (`CWE-918`), HTTP/SSE transport flaws (`CWE-306`/`CWE-346`/`CWE-942`), sensitive data/error leaks (`CWE-200`/`CWE-209`), and AI-native tool poisoning (`CWE-74`). It also audits server-wide Lethal Trifecta & Blast Radius (`audit-surface`), diffs MCP schemas across revisions (`verify-schema`), checks whether patches cover flagged options (`verify-fix`), and wraps stdio or HTTP/SSE MCP servers with a policy-enforced runtime firewall (`proxy`).

**[Public MCP Security Index](https://vldvr.github.io/argv-guard-mcp/security-index/)** · **[Interactive case study](https://vldvr.github.io/argv-guard-mcp/demo/)** · [Run your own check](#docker)

Open `docs/demo/index.html` in a browser from a local checkout. The case follows a TypeScript parameter into `kubectl get` and explains three outcomes after an edit. Expand the fix to read the wrapper and inspect the generated reports. Rebuild the walkthrough with `npm ci --prefix tsjs` and `python3 scripts/build_demo.py`.

![Interactive walkthrough showing a handler, its argument path and the result of checking the fix](docs/demo-preview.png)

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
- uses: vldvr/argv-guard-mcp@v3.0.0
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

For local pre-commit checks, add [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml) to `.pre-commit-config.yaml` (see [docs/pre-commit.md](docs/pre-commit.md)):

```yaml
repos:
  - repo: https://github.com/vldvr/argv-guard-mcp
    rev: v3.0.0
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

## License

[MIT](LICENSE)
