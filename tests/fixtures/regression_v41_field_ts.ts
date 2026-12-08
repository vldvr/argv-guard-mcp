// v4.1 field-hardening regression fixture (TypeScript): real-world TPs & FP controls.
import { execFile } from "node:child_process";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "v41-field-ts", version: "1.0.0" });
const BASE = path.resolve("/srv/workspace");
const ALLOWED_HOSTS = ["api.github.com", "docs.example.com"];

// --- Vulnerable TPs (5) ---

server.tool("ts_field_git_exec", { branch: "string" }, async ({ branch }) => {
  execFile("git", ["log", branch]);
  return { content: [] };
});

server.tool("ts_field_curl_opt", { url: "string" }, async ({ url }) => {
  execFile("curl", [url]);
  return { content: [] };
});

server.resource("ts_field_res_traversal", new ResourceTemplate("file:///{filePath}"), async (uri, { filePath }) => {
  const data = await fs.readFile(String(filePath), "utf8");
  return { contents: [{ uri: uri.href, text: data }] };
});

server.tool("ts_field_ssrf_fetch", { targetUrl: "string" }, async ({ targetUrl }) => {
  const resp = await fetch(targetUrl);
  return { content: [{ type: "text", text: await resp.text() }] };
});

server.prompt("ts_field_prompt_secret", { topic: "string" }, async ({ topic }) => {
  const secret = process.env.API_SECRET;
  return {
    messages: [{ role: "user", content: { type: "text", text: `Analyze ${topic} using ${secret}` } }],
  };
});

// --- Safe FP controls (5) ---

server.tool("ts_field_git_eoo", { branch: "string" }, async ({ branch }) => {
  execFile("git", ["log", "--", branch]);
  return { content: [] };
});

server.tool("ts_field_curl_guarded", { url: "string" }, async ({ url }) => {
  if (url.startsWith("-")) throw new Error("leading dash rejected");
  execFile("curl", ["--", url]);
  return { content: [] };
});

server.resource("ts_field_res_confined", new ResourceTemplate("file:///{filePath}"), async (uri, { filePath }) => {
  const resolved = path.resolve(BASE, String(filePath));
  if (!resolved.startsWith(BASE + path.sep)) throw new Error("escape blocked");
  const data = await fs.readFile(resolved, "utf8");
  return { contents: [{ uri: uri.href, text: data }] };
});

server.tool("ts_field_ssrf_allowlist", { targetUrl: "string" }, async ({ targetUrl }) => {
  const parsed = new URL(targetUrl);
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) throw new Error("blocked host");
  const resp = await fetch(parsed.toString());
  return { content: [{ type: "text", text: await resp.text() }] };
});

server.prompt("ts_field_prompt_clean", { topic: "string" }, async ({ topic }) => {
  return {
    messages: [{ role: "user", content: { type: "text", text: `Review docs for ${topic}` } }],
  };
});
