// Post-fix: get_fixed now routes through the validating wrapper (FIXED),
// get_remaining still uses a raw execFileSync (REMAINING), and get_vanished no
// longer execs at all, so argv-guard sees no candidate for it (VANISHED —
// unverified, since the site simply disappeared from view).
import { execFileSync } from "child_process";
import { execFileSyncSafe } from "./guard.js";

declare const server: any;

server.tool("get_fixed", {}, async (input: any) => {
  return execFileSyncSafe("kubectl", ["get", input.name], {});
});

server.tool("get_remaining", {}, async (input: any) => {
  return execFileSync("kubectl", ["get", input.name], {});
});

server.tool("get_vanished", {}, async (input: any) => {
  return `nothing runs here anymore: ${input.name}`;
});
