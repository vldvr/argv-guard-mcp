# v1.2 Tier-1 Flagship MCP Server Security Audit

**Date:** December 7, 2026  
**Analyzer:** `argv-guard` v1.2 (Python + TS/JS + Go — 11 CWE classes: `CWE-88`, `CWE-78`, `CWE-22`, `CWE-918`, `CWE-200`, `CWE-209`, `CWE-306`, `CWE-346`, `CWE-942`, `CWE-89`, `CWE-943`)  
**Scope:** 22 Tier-1 vendor / flagship MCP server repositories (`4,315` source files, `0` parse failures, `--no-cache`)

---

## 1. Corpus & Scan Summary

| Metric | Value |
| --- | ---: |
| Tier-1 repositories scanned | `22` |
| Source files analyzed | `4,315` |
| Parse failures | `0` |
| Wall-clock scan time (cold, `--no-cache`) | `67.6s` (~`15.7ms`/file) |
| Total findings (all functions) | `547` |
| Total findings (`--reachable-only`) | `14` |
| Reachable v1.2-class findings (`CWE-306/346/942/89/943/918`) | `11` |

### Findings Breakdown by Threat Class (22 Tier-1 Repos, Post-Triage)

| Threat Class | All Functions | Reachable (`--reachable-only`) | Notes |
| --- | ---: | ---: | --- |
| `CWE-346` (Origin / DNS Rebinding) | `5` | `5` | **v1.2** — 5/5 verified TP (4 missing Origin/DNS-rebinding guard + 1 explicit opt-out) |
| `CWE-918` (SSRF & Redirect Bypass) | `81` | `6` | **v1.2** — expanded HTTP clients (`httpx`, `aiohttp`, `axios`, `got`, `undici`, Go `CheckRedirect`) |
| `CWE-22` (Path Traversal) | `442` | `3` | `awslabs-mcp` (`dynamodb-mcp-server`) |
| `CWE-89` (SQL Injection / `read_only` Bypass) | `2` | `0` | **v1.2** — 2 non-reachable CLI schema helpers in `sentry-mcp` |
| `CWE-943` (NoSQL / Cypher Injection) | `5` | `0` | **v1.2** — 5 non-reachable DocumentDB helpers in `awslabs-mcp` |
| `CWE-88` (Argument Injection) | `6` | `0` | Confirms Tier-1 vendor MCPs avoid shelling out from tool handlers |
| `CWE-78` (Command Injection) | `6` | `0` | 0 reachable |
| `CWE-306` (Unauth `0.0.0.0` / Weak Bearer) | `0` | `0` | **v1.2** — 0 instances across audited Tier-1 set |
| `CWE-942` (CORS `*` + Credentials) | `0` | `0` | **v1.2** — 0 instances across audited Tier-1 set |
| **Total** | **`547`** | **`14`** | |

---

## 2. Per-Repository Breakdown

| Repository | Files | Time | All | Reachable | v1.2 Reachable |
| --- | ---: | ---: | ---: | ---: | ---: |
| `atlassian-mcp` | `126` | `8.7s` | `5` | `0` | `0` |
| `awslabs-mcp` | `1,236` | `31.2s` | `122` | `10` | `7` (`2` CWE-346, `5` CWE-918) |
| `azure-mcp` | `7` | `0.3s` | `0` | `0` | `0` |
| `browserbase-mcp` | `24` | `0.3s` | `5` | `1` | `1` (`CWE-346`) |
| `clickhouse-mcp` | `18` | `0.5s` | `0` | `0` | `0` |
| `cloudflare-mcp-server` | `218` | `2.3s` | `3` | `1` | `1` (`CWE-918`) |
| `datadog-mcp` | `36` | `0.3s` | `0` | `0` | `0` |
| `dbt-mcp` | `162` | `1.9s` | `8` | `0` | `0` |
| `duckdb-mcp` | `11` | `0.1s` | `1` | `1` | `1` (`CWE-346`) |
| `figma-context-mcp` | `61` | `0.4s` | `6` | `0` | `0` |
| `firecrawl-mcp-server` | `41` | `0.6s` | `9` | `0` | `0` |
| `hashicorp-vault-mcp` | `25` | `0.0s` | `1` | `0` | `0` |
| `microsoft-playwright-mcp` | `7` | `0.2s` | `0` | `0` | `0` |
| `mongodb-mcp-server` | `385` | `1.1s` | `12` | `1` | `1` (`CWE-346`) |
| `neo4j-mcp` | `18` | `0.6s` | `7` | `0` | `0` |
| `notion-mcp-server` | `15` | `0.3s` | `1` | `0` | `0` |
| `oraios-serena` | `216` | `11.6s` | `144` | `0` | `0` |
| `paypal-agent-toolkit` | `80` | `0.7s` | `12` | `0` | `0` |
| `redis-mcp` | `25` | `0.2s` | `0` | `0` | `0` |
| `sentry-mcp` | `1,460` | `5.2s` | `209` | `0` | `0` |
| `stripe-agent-toolkit` | `12` | `0.3s` | `0` | `0` | `0` |
| `supabase-mcp` | `132` | `0.8s` | `2` | `0` | `0` |

---

## 3. Triage of Reachable `CWE-346` (HTTP/SSE Transport) Findings

All 5 reachable `CWE-346` findings were manually verified against source code:

1. **`browserbase-mcp`** (`src/transport.ts:52`, TS) — **TP**: Raw `http.createServer` + `new StreamableHTTPServerTransport({ sessionIdGenerator })` with no `Origin`/`Host` validation or `enableDnsRebindingProtection`.
2. **`mongodb-mcp-server`** (`packages/http-runners/src/legacyMcpHttpHandler.ts:327`, TS) — **TP**: `new NodeStreamableHTTPServerTransport(...)` without `enableDnsRebindingProtection` or `hostHeaderValidation` middleware in `packages/http-runners/src/`.
3. **`duckdb-mcp`** (`src/mcp_server_motherduck/__init__.py:272`, Python) — **TP (hardening)**: `mcp.run(transport="http", host=host, port=port, stateless_http=stateless_http)` with CLI-configurable `host` and no explicit `TransportSecuritySettings`.
4. **`awslabs-mcp`** (`well-architected-security-mcp-server/.../server.py:1162`, Python) — **TP (hardening)**: `mcp.run(transport="sse", port=args.port)` without explicit `TransportSecuritySettings`.
5. **`awslabs-mcp`** (`aws-healthomics-mcp-server/.../entrypoint.py:136`, Python) — **TP (documented opt-out)**: Explicitly passes `TransportSecuritySettings(enable_dns_rebinding_protection=False)` with an inline comment explaining deployment behind AWS AgentCore authenticated ingress.

---

## 4. Precision Improvements Driven by Tier-1 Triage

Initial v1.2 scanning across the 22 Tier-1 repos surfaced 4 false-positive patterns that were immediately fixed and locked into regression tests:

1. **TS/JS `CWE-346` — `createMcpExpressApp` (`figma-context-mcp`):** `@modelcontextprotocol/sdk`'s `createMcpExpressApp({ host })` automatically installs `hostHeaderValidation` middleware. Added `createMcpExpressApp` to `TS_ORIGIN_GUARD_RE` in `tsjs/q3_extract.js` (`figma-context-mcp` reachable `1 → 0`).
2. **TS/JS `CWE-346` — Spread DNS-rebinding options (`notion-mcp-server`):** `...(dnsRebindingProtectionOptions ?? {})` was missed due to a trailing word boundary in `TS_ORIGIN_GUARD_RE`. Relaxed to `dnsRebindingProtection\w*` while preserving precedence of explicit `enableDnsRebindingProtection: false` (`notion-mcp-server` reachable `1 → 0`).
3. **Python `CWE-943` — Memcached `delete_many(keys: List[str])` (`awslabs-mcp/memcached-mcp-server`):** Scalar key-list annotations (`list[str]`, `list[int]`, etc.) and `pymemcache`/`memcached` modules are no longer classified as MongoDB NoSQL operator sinks in `argvguard/static/python_db.py` (`awslabs-mcp` CWE-943 reachable `1 → 0`).
4. **TS/JS `CWE-89` — Parameterized SQL placeholder builders (`sentry-mcp`):** `orgSlugs.map(() => "?").join(", ")` interpolated into `IN (${placeholders})` is now recognized as a safe constant placeholder builder in `tsjs/q3_extract.js` (`sentry-mcp` CWE-89 `3 → 2`).

---

## 5. v1.2 Regression Test Coverage

All v1.2 threat classes and Tier-1 triage regressions are covered by dedicated automated test suites:

- `tests/test_transport_security.py` — Python, TS/JS, Go HTTP/SSE transport (`CWE-306`, `CWE-346`, `CWE-942`) + `createMcpExpressApp` & spread DNS-rebinding regressions.
- `tests/test_db_injection.py` — Python, TS/JS, Go SQL/Cypher/NoSQL injection & `read_only` bypass (`CWE-89`, `CWE-943`) + Memcached `delete_many` & SQL placeholder-builder regressions.
- `tests/test_ssrf_v2.py` — Python, TS/JS, Go SSRF redirect-bypass (`follow_redirects=True`, `allow_redirects=True`, `redirect: "follow"`, Go `CheckRedirect`) and expanded HTTP clients (`CWE-918`).
