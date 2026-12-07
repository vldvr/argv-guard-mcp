# Using `argv-guard proxy` v2 with MCP Clients

`argv-guard proxy` wraps any existing MCP server — without modifying its source code — to enforce runtime security controls:

- **CLI Argument Injection blocking (`CWE-88`):** inspects live `tools/call` arguments against the 30-binary CLI KB (`--upload-pack`, `--pre`, `--kubeconfig`, `-o`, etc.).
- **Policy-as-Code (`--policy`):** enforces `read_only`, `allowed_paths`, `allowed_hosts`, `block_private_ips`, and tool/flag denylists.
- **Runtime Schema Pinning (`--schema-lock`):** pins SHA-256 hashes of `tools/list` schemas on first run and blocks silent rug-pull mutations.
- **Session Lethal Trifecta Guard (`--trifecta-guard`):** blocks exfiltration calls after a session touches both private data and untrusted external content.
- **Streamable HTTP / SSE Reverse Proxy (`--http`):** adds `Origin`/`Host` allowlisting (`CWE-346`) and constant-time Bearer token auth (`CWE-306`) in front of local HTTP/SSE MCP servers.

---

## Prerequisites

```sh
pip install argv-guard
argv-guard --version
```

Ready-to-use policy presets live in [`docs/policies/`](policies/):

| Preset | Purpose |
| --- | --- |
| [`docs/policies/read-only-db.yaml`](policies/read-only-db.yaml) | Read-only SQL/DB MCP servers (Postgres, SQLite, MySQL, ClickHouse) |
| [`docs/policies/workspace-fs.yaml`](policies/workspace-fs.yaml) | Filesystem & Git MCP servers confined to a workspace directory |
| [`docs/policies/restricted-http.yaml`](policies/restricted-http.yaml) | Fetch / HTTP MCP servers with SSRF protection & host allowlist |

---

## 1. Claude Desktop (`claude_desktop_config.json`)

**Config path:**
- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "argv-guard",
      "args": [
        "proxy",
        "--mode", "block",
        "--check-prompts",
        "--trifecta-guard",
        "--policy", "/path/to/docs/policies/workspace-fs.yaml",
        "--schema-lock", "/path/to/locks/fs.lock.json",
        "--audit-log", "/path/to/logs/fs-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/workspace"
      ]
    },
    "git-guarded": {
      "command": "argv-guard",
      "args": [
        "proxy",
        "--mode", "block",
        "--check-prompts",
        "--trifecta-guard",
        "--schema-lock", "/path/to/locks/git.lock.json",
        "--",
        "uvx", "mcp-server-git", "--repository", "/path/to/repo"
      ]
    },
    "postgres-readonly": {
      "command": "argv-guard",
      "args": [
        "proxy",
        "--mode", "block",
        "--policy", "/path/to/docs/policies/read-only-db.yaml",
        "--schema-lock", "/path/to/locks/pg.lock.json",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres", "postgresql://localhost/mydb"
      ]
    }
  }
}
```

---

## 2. Cursor (`.cursor/mcp.json`)

Drop into `.cursor/mcp.json` at your repository root (or `~/.cursor/mcp.json` globally):

```json
{
  "mcpServers": {
    "fetch-guarded": {
      "command": "argv-guard",
      "args": [
        "proxy",
        "--mode", "block",
        "--check-prompts",
        "--trifecta-guard",
        "--policy", "./docs/policies/restricted-http.yaml",
        "--schema-lock", ".argv-guard/fetch.lock.json",
        "--",
        "uvx", "mcp-server-fetch"
      ]
    },
    "sqlite-readonly": {
      "command": "argv-guard",
      "args": [
        "proxy",
        "--mode", "block",
        "--policy", "./docs/policies/read-only-db.yaml",
        "--schema-lock", ".argv-guard/sqlite.lock.json",
        "--",
        "uvx", "mcp-server-sqlite", "--db-path", "./app.db"
      ]
    }
  }
}
```

---

## 3. Claude Code (`.mcp.json`)

Add to `.mcp.json` in your project root:

```json
{
  "mcpServers": {
    "git": {
      "command": "argv-guard",
      "args": [
        "proxy",
        "--mode", "block",
        "--check-prompts",
        "--trifecta-guard",
        "--schema-lock", ".argv-guard/git.lock.json",
        "--audit-log", ".argv-guard/proxy-audit.jsonl",
        "--",
        "uvx", "mcp-server-git", "--repository", "."
      ]
    }
  }
}
```

---

## 4. Hardening Local HTTP / SSE MCP Servers (`--http`)

If an MCP server exposes Streamable HTTP or SSE on `http://127.0.0.1:8000` without `Origin`/`Host` validation (`CWE-346`) or authentication (`CWE-306`), place `argv-guard proxy --http` in front of it:

```sh
export MCP_PROXY_TOKEN="$(openssl rand -hex 24)"

argv-guard proxy \
  --http http://127.0.0.1:8000 \
  --listen 127.0.0.1:8080 \
  --allowed-origin http://localhost:3000 \
  --bearer-token "$MCP_PROXY_TOKEN" \
  --mode block \
  --check-prompts \
  --trifecta-guard \
  --policy docs/policies/restricted-http.yaml \
  --audit-log proxy-http.jsonl
```

Point your MCP client to `http://127.0.0.1:8080` with header `Authorization: Bearer $MCP_PROXY_TOKEN`. Any DNS rebinding attempt (`Host: evil.example`), cross-origin browser request, unauthenticated call, or dangerous tool argument is blocked before reaching the upstream server.

---

## 5. Audit Mode First (Safe Rollout)

Start with `--mode audit` and `--audit-log proxy.jsonl` to observe live traffic without blocking any calls, then switch to `--mode block` once your policy and `--schema-lock` file are verified:

```sh
argv-guard proxy --mode audit --check-prompts --audit-log proxy.jsonl -- <server-command>
```
