# MCP Ecosystem & Directory Submission Kit

Ready-to-submit listing snippets and links for key Model Context Protocol (MCP) registries and curated directories.

## Project Metadata

- **Name:** `argv-guard` (`argv-guard-mcp`)
- **Repository:** `https://github.com/vldvr/argv-guard-mcp`
- **PyPI:** `https://pypi.org/project/argv-guard/` (`pip install argv-guard`)
- **Public MCP Security Index:** `https://vldvr.github.io/argv-guard-mcp/security-index/`
- **Verified Fixes Showcase:** `https://vldvr.github.io/argv-guard-mcp/security-index/verified-fixes.html`
- **Interactive Demo:** `https://vldvr.github.io/argv-guard-mcp/demo/`
- **License:** MIT

---

## 1. `awesome-mcp-servers` / Curated Awesome Lists (Markdown PR entry)

```markdown
- [argv-guard](https://github.com/vldvr/argv-guard-mcp) - Multi-language offline SAST, Lethal Trifecta workspace auditor (`audit-workspace`), MCP OAuth 2.1 auditor, deterministic patch verifier (`verify-fix`), and one-command runtime firewall proxy (`wrap` / `proxy`) for MCP servers (Python, TypeScript/JS, Go, Rust, C#/.NET, Java/Kotlin). Includes the [Public MCP Security Index](https://vldvr.github.io/argv-guard-mcp/security-index/).
```

---

## 2. Glama / Smithery / PulseMCP Tooling Directory Submission

- **Category:** Security / Developer Tools / Runtime Proxy
- **Short tagline (≤120 chars):**
  > Offline SAST, cross-server Lethal Trifecta auditor, OAuth 2.1 checker, and one-command runtime firewall for MCP servers.
- **Key capabilities:**
  1. **6-Language SAST (`argv-guard scan`):** 21 canonical SARIF 2.1.0 rules covering CWE-88, CWE-78, CWE-22, CWE-89/943, CWE-918, CWE-200/209, CWE-306/346/942, CWE-74 (Tool Poisoning, Prompts, Sampling, Elicitation), and MCP OAuth 2.1 (`CWE-287`, `CWE-863`).
  2. **One-Command Protection (`argv-guard wrap`):** Automatically wraps Claude Desktop, Cursor, VS Code, and Claude Code configs in `argv-guard proxy` with Policy-as-Code, `--schema-lock` rug-pull pinning, and `--trifecta-guard`.
  3. **Workspace Graph Audit (`argv-guard audit-workspace`):** Detects cross-server Lethal Trifecta exfiltration chains across all servers in `mcp.json` and emits a Mermaid risk map + mitigation plan.
  4. **Deterministic Auto-Fixes & Proof (`--suggest-fix` + `verify-fix`):** Exports SARIF 2.1.0 `fixes` and proves patches eliminate flagged attack paths.

---

## 3. Author README Badge Snippet

MCP server authors can embed their live grade badge from the Public MCP Security Index or generate one locally via `argv-guard badge`:

```markdown
[![argv-guard: Grade A](https://vldvr.github.io/argv-guard-mcp/security-index/badges/grade-A.svg)](https://vldvr.github.io/argv-guard-mcp/security-index/)
```
