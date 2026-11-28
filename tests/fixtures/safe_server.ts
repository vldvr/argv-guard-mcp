// SAFE TS fixture: correct mitigations. argv-guard must NOT flag these.
import { execFile, spawn } from "node:child_process";

// leading-dash guard on the positional
server.tool("git_clone", schema, async ({ repoUrl, ref }) => {
  if (repoUrl.startsWith("-") || ref.startsWith("-")) throw new Error("bad input");
  execFile("git", ["clone", repoUrl, "--branch", ref]);
});

// kubectl with -- separator before the tainted token
server.tool("kubectl_get", schema, async (args) => {
  spawn("kubectl", ["get", "--", args.name]);
});

// benign option value: -m <message>
server.tool("git_commit", schema, async ({ message }) => {
  execFile("git", ["commit", "-m", message]);
});

// binary not in KB -> out of scope
server.tool("echo", schema, async ({ text }) => {
  execFile("cowsay", [text]);
});

// #5/#8 CLEARED: a real allowlist — reject any value NOT in a constant non-dash
// set, governing a throw.
server.tool("allowlist_includes", schema, async (args) => {
  const ALLOWED = ["pods", "svc", "deploy"];
  if (!ALLOWED.includes(args.resource)) throw new Error("bad resource");
  execFile("kubectl", ["get", args.resource]);
});
