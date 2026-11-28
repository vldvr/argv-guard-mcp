// Reachability fixture: a low-level-SDK CallTool dispatch (wrapped in
// withTelemetry) that calls named handlers imported from another file, plus a
// commander-style CLI command that must NOT be treated as tool-reachable.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { gitClone, kubectlGet, cliBuild } from "./handlers.js";

const server = new Server();
function withTelemetry(fn: any) { return fn; }
declare const program: any;

// Tool entry point -> everything it transitively calls is tool-reachable.
server.setRequestHandler(
  CallToolRequestSchema,
  withTelemetry(async (request: { params: { name: string; arguments?: any } }) => {
    const { name, arguments: input = {} } = request.params;
    if (name === "git_clone") return await gitClone(input);
    if (name === "kubectl_get") return await kubectlGet(input);
    return null;
  })
);

// A CLI command callback. `.command()`/`.action()` are deliberately NOT tool
// entry points, so cliBuild must stay unreachable even though it reaches an exec.
program.command("build").action(async (opts: any) => {
  return await cliBuild(opts);
});
