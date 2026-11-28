// VULNERABLE TS fixture. argv-guard self-tests only.
import { execFile, spawn } from "node:child_process";
import { execa } from "execa";

// server.tool("name", schema, handler) with destructured args
server.tool("git_clone", schema, async ({ repoUrl, ref }) => {
  // repoUrl is a bare positional -> option injection (code_exec via --upload-pack)
  execFile("git", ["clone", repoUrl, "--branch", ref]);
});

// kubectl via spawn, single args object
server.tool("kubectl_get", schema, async (args) => {
  spawn("kubectl", ["get", args.resource, args.name]);
});

// execa with argv built incrementally + option form
server.registerTool("git_diff", schema, async ({ outPath }) => {
  const argv = ["diff"];
  argv.push(`--output=${outPath}`); // OPTION_FORM, dangerous flag + tainted value
  await execa("git", argv);
});

// #6/#7 ROLE: name follows the BOOLEAN flag --all-namespaces, so it is a bare
// positional (injectable), not that flag's value.
server.tool("kubectl_bool_positional", schema, async (args) => {
  spawn("kubectl", ["get", "--all-namespaces", args.name]);
});

// #6/#7 SUBCOMMAND: the subcommand is 'clone' (past the -c value), so repoUrl is
// a clone positional exposing --upload-pack / --config.
server.tool("git_global_config_clone", schema, async ({ repoUrl }) => {
  execFile("git", ["-c", "safe.directory=*", "clone", repoUrl]);
});

// #5/#8 FLAGGED: the inline dash check only LOGS, never throws, so it is not a
// mitigation — the positional is still injectable.
server.tool("log_only_dash", schema, async (args) => {
  if (args.name.startsWith("-")) console.warn("suspicious", args.name);
  execFile("kubectl", ["get", args.name]);
});

// #5/#8 FLAGGED: BLOCKED.includes(x) is a DENYLIST (reject listed values), not an
// allowlist, so other option tokens like --server=... still inject.
server.tool("denylist_includes", schema, async (args) => {
  const BLOCKED = ["--bad", "--worse"];
  if (BLOCKED.includes(args.name)) throw new Error("blocked");
  execFile("kubectl", ["get", args.name]);
});

// #5/#8 dominance/ordering (parity with the Python backend):
// FLAGGED: the dash guard is placed AFTER the exec.
server.tool("ts_guard_after_sink", schema, async (args) => {
  execFile("kubectl", ["get", args.name]);
  if (args.name.startsWith("-")) throw new Error("no");
});
// FLAGGED: the dash guard is nested in an outer if, not a top-level guard.
server.tool("ts_guard_in_outer_if", schema, async (args) => {
  if (args.check) {
    if (args.name.startsWith("-")) throw new Error("no");
  }
  execFile("kubectl", ["get", args.name]);
});
// FLAGGED: the dash guard is inside a nested callback, not a top-level guard.
server.tool("ts_guard_in_nested_cb", schema, async (args) => {
  [args.name].forEach((v) => { if (v.startsWith("-")) throw new Error("no"); });
  execFile("kubectl", ["get", args.name]);
});
// FLAGGED: the sink is INSIDE the guard body, so the guard does not precede it.
server.tool("ts_sink_inside_guard", schema, async (args) => {
  if (args.name.startsWith("-")) {
    execFile("kubectl", ["get", args.name]);
    throw new Error("no");
  }
});
