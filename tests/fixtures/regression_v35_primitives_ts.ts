// v3.5 regression fixture: TypeScript MCP Primitives (Resources, Prompts, Sampling)
import * as fs from "fs";
import * as path from "path";

const BASE = path.resolve("/srv/data");
const ALLOWED_HOSTS = new Set(["api.example.com"]);

server.resource("files", new ResourceTemplate("file:///{filePath}", {}), async function ts_res_vuln_file(uri: any, { filePath }: any) {
  return fs.readFileSync(filePath, "utf8");
});

server.resource("remote", new ResourceTemplate("https://{host}/api", {}), async function ts_res_vuln_ssrf(uri: any, { host }: any) {
  return await fetch(`https://${host}/api`);
});

server.prompt("ts_prompt_vuln_secret", async () => {
  return `Token: ${process.env.API_SECRET}`;
});

async function ts_sampling_vuln_sys(url: string, dynSys: string, server: any) {
  const body = await fetch(url);
  return await server.createMessage({ messages: [body], systemPrompt: dynSys });
}

// ---- Safe controls ----

server.resource("safe_files", new ResourceTemplate("file:///{filePath}", {}), async function ts_res_safe_file(uri: any, { filePath }: any) {
  const resolved = path.resolve(BASE, filePath);
  if (!resolved.startsWith(BASE)) throw new Error("forbidden");
  return fs.readFileSync(resolved, "utf8");
});

server.resource("safe_remote", new ResourceTemplate("https://{host}/api", {}), async function ts_res_safe_ssrf(uri: any, { host }: any) {
  if (!ALLOWED_HOSTS.has(host)) throw new Error("blocked");
  return await fetch(`https://${host}/api`);
});

server.prompt("ts_prompt_safe_clean", async () => {
  return "Summarize the attached document.";
});

async function ts_sampling_safe_clean(text: string, server: any) {
  const clean = sanitize(text);
  return await server.createMessage({ messages: [clean], systemPrompt: "Be concise." });
}
