# argv-guard MCP Security — VS Code Extension

Thin VS Code integration for [`argv-guard`](https://github.com/vldvr/argv-guard-mcp):

- **On-save SARIF 2.1.0 diagnostics** across Python, TypeScript/JavaScript, Go, Rust, C#/.NET, and Java/Kotlin.
- **One-click Quick-Fix CodeActions** powered directly by `argv-guard` SARIF 2.1.0 `fixes` (`--suggest-fix`).
- **One-click Attack Surface & Workspace Audits** (`argv-guard audit-surface` and `argv-guard audit-workspace` rendered as Markdown + Mermaid).

## Prerequisites

```sh
pip install argv-guard
```

## Build locally

```sh
cd editors/vscode
npm install
npm run compile
```

To package a `.vsix` for local installation:

```sh
npx @vscode/vsce package
code --install-extension argv-guard-mcp-4.0.0.vsix
```
