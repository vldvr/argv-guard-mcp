// Labeled multi-CWE regression fixture (TypeScript) for CI accuracy gate.
import { exec, execFile } from "child_process";
import * as fs from "fs";
import * as path from "path";

declare const server: {
  tool: (name: string, schema: any, fn: (args: any) => any) => void;
};

const BASE_DIR = path.resolve("/srv/workspace");
const ALLOWED_HOSTS = new Set(["api.example.com"]);

// --- CWE-78: vulnerable vs safe ---
server.tool("ts_vuln_shell", {}, async ({ cmd }: { cmd: string }) => {
  return exec(`echo ${cmd}`);
});

server.tool("ts_safe_execfile", {}, async ({ arg }: { arg: string }) => {
  return execFile("echo", [arg]);
});

// --- CWE-22: vulnerable vs safe ---
server.tool("ts_vuln_read", {}, async ({ file }: { file: string }) => {
  return fs.readFileSync(path.join(BASE_DIR, file), "utf8");
});

server.tool("ts_safe_read", {}, async ({ file }: { file: string }) => {
  const resolved = path.resolve(BASE_DIR, file);
  if (!resolved.startsWith(BASE_DIR + path.sep)) {
    throw new Error("outside base");
  }
  return fs.readFileSync(resolved, "utf8");
});

// --- CWE-918: vulnerable vs safe ---
server.tool("ts_vuln_fetch", {}, async ({ url }: { url: string }) => {
  const res = await fetch(url);
  return res.text();
});

server.tool("ts_safe_fetch", {}, async ({ url }: { url: string }) => {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error("blocked host");
  }
  const res = await fetch(url);
  return res.text();
});

// --- CWE-200: vulnerable vs safe ---
server.tool("ts_vuln_env", {}, async () => {
  return JSON.stringify(process.env);
});

server.tool("ts_safe_env", {}, async () => {
  return { mode: process.env.APP_MODE || "prod" };
});

// --- CWE-209: vulnerable vs safe ---
server.tool("ts_vuln_stack", {}, async ({ x }: { x: string }) => {
  try {
    return JSON.parse(x);
  } catch (err: any) {
    return err.stack;
  }
});

server.tool("ts_safe_error", {}, async ({ x }: { x: string }) => {
  try {
    return JSON.parse(x);
  } catch {
    return { error: "invalid json" };
  }
});
