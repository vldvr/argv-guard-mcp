"""Tests for v1.2 HTTP / SSE MCP transport security (CWE-306, CWE-346, CWE-942)."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from argvguard import cli
from argvguard.report import json_report, sarif_report

NODE_OK = shutil.which("node") is not None
GO_OK = shutil.which("go") is not None
TRANSPORT_CWES = {"CWE-306", "CWE-346", "CWE-942"}


def test_python_transport_vulnerable_and_mitigated(tmp_path: Path):
    vuln = tmp_path / "vuln_http_mcp.py"
    vuln.write_text(
        """
from mcp.server.fastmcp import FastMCP
from starlette.middleware.cors import CORSMiddleware

mcp = FastMCP("demo")

def check_bearer(auth: str) -> bool:
    if auth.startswith("Bearer "):
        return True
    return False

def start(app):
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
    )
    mcp.run(transport="sse", host="0.0.0.0", port=8000)
""",
        encoding="utf-8",
    )
    findings, cands, _, failed = cli.scan_tree(
        vuln, reachable_only=True, no_cache=True, cwes=TRANSPORT_CWES
    )
    assert failed == 0
    found_pairs = sorted((f.cwe, f.subcommand) for f in findings)
    assert ("CWE-306", "wildcard_host_bind") in found_pairs
    assert ("CWE-306", "weak_bearer_check") in found_pairs
    assert ("CWE-346", "missing_origin_check") in found_pairs
    assert ("CWE-942", "cors_wildcard_credentials") in found_pairs

    # SARIF & JSON render cleanly with new transport rules
    j = json.loads(json_report.render(cands, 1, 0, root=str(vuln), cwes=TRANSPORT_CWES))
    assert j["finding_count"] == len(findings)
    s = json.loads(sarif_report.render(cands, 1, 0, root=str(vuln), cwes=TRANSPORT_CWES))
    rule_ids = {r["id"] for r in s["runs"][0]["tool"]["driver"]["rules"]}
    assert "argv-guard/cwe-306/transport-auth" in rule_ids
    assert "argv-guard/cwe-346/dns-rebinding-origin" in rule_ids
    assert "argv-guard/cwe-942/permissive-cors" in rule_ids

    # Safe server: loopback bind, TrustedHostMiddleware, explicit CORS allowlist, constant-time token check
    safe = tmp_path / "safe_http_mcp.py"
    safe.write_text(
        """
import hmac
from mcp.server.fastmcp import FastMCP
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

EXPECTED = "s3cr3t"
mcp = FastMCP("demo")

def verify_bearer(auth: str) -> bool:
    if not auth.startswith("Bearer "):
        return False
    return hmac.compare_digest(auth[7:], EXPECTED)

def start(app):
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["https://app.example.com"],
        allow_credentials=True,
    )
    mcp.run(transport="sse", host="127.0.0.1", port=8000)
""",
        encoding="utf-8",
    )
    safe_findings, _, _, failed2 = cli.scan_tree(
        safe, reachable_only=True, no_cache=True, cwes=TRANSPORT_CWES
    )
    assert failed2 == 0
    assert safe_findings == []


def test_python_dns_rebinding_explicit_disable(tmp_path: Path):
    f = tmp_path / "disabled_dns.py"
    f.write_text(
        """
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

mcp = FastMCP(
    "demo",
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)
""",
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(f, reachable_only=True, no_cache=True, cwes=TRANSPORT_CWES)
    assert failed == 0
    assert any(x.cwe == "CWE-346" and x.subcommand == "dns_rebinding_disabled" for x in findings)


@pytest.mark.skipif(not NODE_OK, reason="Node.js not available")
def test_tsjs_transport_vulnerable_and_mitigated(tmp_path: Path):
    vuln = tmp_path / "vuln_server.ts"
    vuln.write_text(
        """
import express from "express";
import cors from "cors";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const app = express();
app.use(cors({ origin: "*", credentials: true }));

function weakAuth(req: any) {
  const hdr = req.headers.authorization || "";
  if (hdr.startsWith("Bearer ")) {
    return true;
  }
  return false;
}

const transport = new StreamableHTTPServerTransport({
  sessionIdGenerator: undefined,
  enableDnsRebindingProtection: false,
});

app.listen(3000, "0.0.0.0");
""",
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(
        vuln, reachable_only=True, no_cache=True, cwes=TRANSPORT_CWES
    )
    assert failed == 0
    pairs = sorted((f.cwe, f.subcommand) for f in findings)
    assert ("CWE-306", "wildcard_host_bind") in pairs
    assert ("CWE-306", "weak_bearer_check") in pairs
    assert ("CWE-346", "dns_rebinding_disabled") in pairs
    assert ("CWE-942", "cors_wildcard_credentials") in pairs

    safe = tmp_path / "safe_server.ts"
    safe.write_text(
        """
import express from "express";
import cors from "cors";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const app = express();
app.use(cors({ origin: ["https://trusted.example.com"], credentials: true }));

const transport = new StreamableHTTPServerTransport({
  sessionIdGenerator: undefined,
  enableDnsRebindingProtection: true,
  allowedHosts: ["127.0.0.1:3000"],
});

app.listen(3000, "127.0.0.1");
""",
        encoding="utf-8",
    )
    safe_findings, _, _, failed2 = cli.scan_tree(
        safe, reachable_only=True, no_cache=True, cwes=TRANSPORT_CWES
    )
    assert failed2 == 0
    assert safe_findings == []


@pytest.mark.skipif(not GO_OK, reason="Go toolchain not available")
def test_go_transport_vulnerable_and_mitigated(tmp_path: Path):
    vuln = tmp_path / "vuln_mcp.go"
    vuln.write_text(
        '''package main

import (
	"net/http"
	"strings"
	"github.com/mark3labs/mcp-go/server"
)

func weakAuth(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	return strings.HasPrefix(auth, "Bearer ")
}

func start(mcpSrv *server.MCPServer) {
	sse := server.NewSSEServer(mcpSrv)
	http.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		sse.ServeHTTP(w, r)
	})
	_ = http.ListenAndServe(":8080", nil)
}
''',
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(
        vuln, reachable_only=True, no_cache=True, cwes=TRANSPORT_CWES
    )
    assert failed == 0
    pairs = sorted((f.cwe, f.subcommand) for f in findings)
    assert ("CWE-306", "wildcard_host_bind") in pairs
    assert ("CWE-306", "weak_bearer_check") in pairs
    assert ("CWE-346", "missing_origin_check") in pairs
    assert ("CWE-942", "cors_wildcard_credentials") in pairs

    safe = tmp_path / "safe_mcp.go"
    safe.write_text(
        '''package main

import (
	"crypto/subtle"
	"net/http"
	"github.com/mark3labs/mcp-go/server"
)

var AllowedOrigins = []string{"https://app.example.com"}

func checkAuth(r *http.Request, expected string) bool {
	tok := r.Header.Get("Authorization")
	return subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1
}

func start(mcpSrv *server.MCPServer) {
	sse := server.NewSSEServer(mcpSrv)
	http.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
		sse.ServeHTTP(w, r)
	})
	_ = http.ListenAndServe("127.0.0.1:8080", nil)
}
''',
        encoding="utf-8",
    )
    safe_findings, _, _, failed2 = cli.scan_tree(
        safe, reachable_only=True, no_cache=True, cwes=TRANSPORT_CWES
    )
    assert failed2 == 0
    assert safe_findings == []


@pytest.mark.skipif(not NODE_OK, reason="Node/TS extractor not available")
def test_ts_transport_sdk_helpers_and_spread_dns_rebinding_safe(tmp_path: Path):
    """Tier-1 regression: createMcpExpressApp and spread dnsRebindingProtectionOptions are safe."""
    figma_style = tmp_path / "figma_style.ts"
    figma_style.write_text(
        '''
import { createMcpExpressApp } from "@modelcontextprotocol/sdk/server/express.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

export function start(host: string) {
  const app = createMcpExpressApp({ host });
  app.post("/mcp", async (req: any, res: any) => {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await transport.handleRequest(req, res, req.body);
  });
}
''',
        encoding="utf-8",
    )
    notion_style = tmp_path / "notion_style.ts"
    notion_style.write_text(
        '''
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

export function start(options: any) {
  const dnsRebindingProtectionOptions = getDnsRebindingProtectionOptions(options);
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: () => "id",
    ...(dnsRebindingProtectionOptions ?? {}),
  });
  return transport;
}
''',
        encoding="utf-8",
    )
    f1, _, _, fail1 = cli.scan_tree(figma_style, reachable_only=True, no_cache=True, cwes=TRANSPORT_CWES)
    f2, _, _, fail2 = cli.scan_tree(notion_style, reachable_only=True, no_cache=True, cwes=TRANSPORT_CWES)
    assert fail1 == 0 and f1 == []
    assert fail2 == 0 and f2 == []
