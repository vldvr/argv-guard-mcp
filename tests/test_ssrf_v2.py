"""Tests for v1.2 SSRF v2: redirect-bypass after URL validation & expanded HTTP clients."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from argvguard import cli

NODE_OK = shutil.which("node") is not None
GO_OK = shutil.which("go") is not None


def test_python_ssrf_v2_redirects_and_clients(tmp_path: Path):
    srv = tmp_path / "ssrf_v2.py"
    srv.write_text(
        """
from urllib.parse import urlparse
import aiohttp
import httpx
import requests

ALLOWED_HOSTS = {"api.example.com"}

@mcp.tool()
def vuln_requests_redirect_bypass(url: str):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    # 302 redirect bypasses initial host allowlist!
    return requests.get(url, allow_redirects=True).text

@mcp.tool()
def safe_requests_no_redirects(url: str):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    return requests.get(url, allow_redirects=False).text

@mcp.tool()
async def vuln_httpx_client_redirects(target: str):
    parsed = urlparse(target)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    async with httpx.AsyncClient(follow_redirects=True) as c:
        return (await c.get(target)).text

@mcp.tool()
async def vuln_aiohttp_client(target: str):
    async with aiohttp.ClientSession() as s:
        async with s.get(target) as resp:
            return await resp.text()
""",
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(
        srv, reachable_only=True, no_cache=True, cwes={"CWE-918"}
    )
    assert failed == 0
    flagged = sorted((f.tool_name, f.subcommand) for f in findings)
    assert ("vuln_requests_redirect_bypass", "redirect_bypass") in flagged
    assert ("vuln_httpx_client_redirects", "redirect_bypass") in flagged
    assert ("vuln_aiohttp_client", None) in flagged
    assert all(f.tool_name != "safe_requests_no_redirects" for f in findings)


@pytest.mark.skipif(not NODE_OK, reason="Node.js not available")
def test_tsjs_ssrf_v2_redirects_and_clients(tmp_path: Path):
    srv = tmp_path / "ssrf_v2.ts"
    srv.write_text(
        """
import axios from "axios";
import got from "got";
import undici from "undici";

const ALLOWED_HOSTS = new Set(["api.example.com"]);

server.tool("vuln_fetch_redirect", {}, async ({ url }: { url: string }) => {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) throw new Error("blocked");
  return fetch(url, { redirect: "follow" });
});

server.tool("safe_fetch_manual", {}, async ({ url }: { url: string }) => {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) throw new Error("blocked");
  return fetch(url, { redirect: "manual" });
});

server.tool("vuln_axios_obj", {}, async ({ url }: { url: string }) => {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) throw new Error("blocked");
  return axios({ url, maxRedirects: 5 });
});

server.tool("vuln_got_redirect", {}, async ({ url }: { url: string }) => {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) throw new Error("blocked");
  return got(url, { followRedirect: true });
});

server.tool("vuln_undici_request", {}, async ({ url }: { url: string }) => {
  return undici.request(url, { maxRedirections: 3 });
});
""",
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(
        srv, reachable_only=True, no_cache=True, cwes={"CWE-918"}
    )
    assert failed == 0
    flagged = sorted((f.tool_name, f.subcommand) for f in findings)
    assert ("vuln_fetch_redirect", "redirect_bypass") in flagged
    assert ("vuln_axios_obj", "redirect_bypass") in flagged
    assert ("vuln_got_redirect", "redirect_bypass") in flagged
    assert ("vuln_undici_request", "redirect_bypass") in flagged
    assert all(f.tool_name != "safe_fetch_manual" for f in findings)


@pytest.mark.skipif(not GO_OK, reason="Go toolchain not available")
def test_go_ssrf_v2_check_redirect(tmp_path: Path):
    srv = tmp_path / "ssrf_v2.go"
    srv.write_text(
        '''package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func wire(s *server.MCPServer) {
	s.AddTool(mcp.NewTool("vuln_redirect"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		rawURL, _ := req.RequireString("url")
		u, err := url.Parse(rawURL)
		if err != nil || u.Host != "api.example.com" {
			return nil, errors.New("blocked")
		}
		httpReq, _ := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
		client := &http.Client{
			CheckRedirect: func(r *http.Request, via []*http.Request) error {
				return nil
			},
		}
		_, _ = client.Do(httpReq)
		return mcp.NewToolResultText("ok"), nil
	})
	s.AddTool(mcp.NewTool("safe_redirect"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		rawURL, _ := req.RequireString("url")
		u, err := url.Parse(rawURL)
		if err != nil || u.Host != "api.example.com" {
			return nil, errors.New("blocked")
		}
		httpReq, _ := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
		client := &http.Client{
			CheckRedirect: func(r *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		_, _ = client.Do(httpReq)
		return mcp.NewToolResultText("ok"), nil
	})
}
''',
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(
        srv, reachable_only=True, no_cache=True, cwes={"CWE-918"}
    )
    assert failed == 0
    flagged = [(f.tool_name, f.subcommand) for f in findings]
    assert ("vuln_redirect", "redirect_bypass") in flagged
    assert all(f.tool_name != "safe_redirect" for f in findings)
