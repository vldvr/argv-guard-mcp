// Pre-fix: every tool reaches kubectl through a raw execFileSync with a tainted
// positional, so every one is an argument-injection finding.
import { execFileSync } from "child_process";

declare const server: any;

server.tool("get_fixed", {}, async (input: any) => {
  return execFileSync("kubectl", ["get", input.name], {});
});

server.tool("get_remaining", {}, async (input: any) => {
  return execFileSync("kubectl", ["get", input.name], {});
});

server.tool("get_vanished", {}, async (input: any) => {
  return execFileSync("kubectl", ["get", input.name], {});
});
