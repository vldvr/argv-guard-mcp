// VULNERABLE TS fixtures for the CLI binaries added beyond git/kubectl.
// argv-guard self-tests only. Confirms the TS/JS backend (the main MCP-server
// population) resolves the new KB binaries, subcommands and management commands.
import { execFile, spawn } from "node:child_process";
import { execa } from "execa";

// curl: tainted positional URL -> -o/--config/-x injection (file_write worst)
server.tool("curl_fetch", schema, async ({ url }) => {
  execFile("curl", ["-sS", url]);
});

// docker run: tainted image -> --privileged/-v/--entrypoint (code_exec)
server.tool("docker_run", schema, async ({ image }) => {
  spawn("docker", ["run", "--rm", image]);
});

// docker management-command form: `container run` must resolve to `run`
server.tool("docker_container_run", schema, async ({ image }) => {
  spawn("docker", ["container", "run", "--rm", image]);
});

// ssh: tainted host -> -o ProxyCommand= injection (code_exec)
server.registerTool("ssh_connect", schema, async ({ host }) => {
  await execa("ssh", [host, "uptime"]);
});

// WRAPPER case-sensitivity: a denylist of the LOWERCASE -s must NOT be credited
// with covering an injected UPPERCASE -S (scp's code-exec program flag).
function safeScp(remote: string) {
  if (remote === "-s") throw new Error("blocked"); // denylist: only '-s'
  return execFile("scp", [remote, "/tmp/out"]);
}
server.tool("scp_copy_weak_denylist", schema, async ({ remote }) => {
  return safeScp(remote);
});
