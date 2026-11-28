// Tool handlers that reach kubectl only through the wrappers in guard.ts.
import {
  execFileSyncSafe,
  assertNotFlagLike,
  passthruExec,
  inlineSafeExec,
  logOnlyExec,
  debugFirstExec,
  allowlistExec,
  exactMatchExec,
  conjunctionExec,
  continueDenylistExec,
  fakeGuardExec,
  assertSecondArgNotFlag,
  firstOnlyExec,
  transformedDashExec,
} from "./guard.js";

declare const server: any;

// CLEARED: denylist covers every kubectl _default dangerous flag.
server.tool("get_clean", {}, async (input: any) => {
  const args = ["get", input.resourceType];
  return execFileSyncSafe("kubectl", args, {});
});

// REMAINING (real): subcommand is the literal "port-forward", whose KB flag
// --address is NOT in the denylist -> a genuine residual, HIGH confidence.
server.tool("portforward_residual", {}, async (input: any) => {
  const args = ["port-forward", input.name];
  return execFileSyncSafe("kubectl", args, {});
});

// FLAGGED: wrapper does no validation (passthrough) -> findings come back.
server.tool("raw_passthru", {}, async (input: any) => {
  const args = ["get", input.name];
  return passthruExec("kubectl", args, {});
});

// CLEARED: inline deny_dash rejects any leading-dash positional.
server.tool("inline_ok", {}, async (input: any) => {
  const args = ["get", input.name];
  return inlineSafeExec("kubectl", args, {});
});

// FLAGGED: the "check" only logs, so it is not validation -> findings come back.
server.tool("logonly_bad", {}, async (input: any) => {
  const args = ["get", input.name];
  return logOnlyExec("kubectl", args, {});
});

// CLEARED by a handler-level guard: assertNotFlagLike(name) is a deny_dash guard
// on the param, even though the exec itself is a raw passthrough wrapper.
server.tool("handler_guarded", {}, async (input: any) => {
  assertNotFlagLike(input.name, "name");
  const args = ["get", input.name];
  return passthruExec("kubectl", args, {});
});

// CLEARED: allowlist blocks any flag name not in {get,list,describe}.
server.tool("allowlist_ok", {}, async (input: any) => {
  const args = ["get", input.name];
  return allowlistExec("kubectl", args, {});
});

// FLAGGED (wrapper policy not proven): the denylist matches raw tokens only.
server.tool("exactmatch_bad", {}, async (input: any) => {
  const args = ["get", input.name];
  return exactMatchExec("kubectl", args, {});
});

// FLAGGED (passthrough): proves the logger forward did not hide the real sink.
server.tool("debugfirst_passthru", {}, async (input: any) => {
  const args = ["get", input.name];
  return debugFirstExec("kubectl", args, {});
});

// FLAGGED: a `dash && looksBad` conjunction is not a leading-dash reject.
server.tool("conjunction_bad", {}, async (input: any) => {
  const args = ["get", input.name];
  return conjunctionExec("kubectl", args, {});
});

// CLEARED: a `continue`-guard denylist is still a denylist (not an allowlist).
server.tool("continue_denylist_ok", {}, async (input: any) => {
  const args = ["get", input.name];
  return continueDenylistExec("kubectl", args, {});
});

// #1/#2 FLAGGED: the wrapper's dash check inspects a local constant, never the
// forwarded argv, so it is a passthrough and the positional is still injectable.
server.tool("fakeguard_bad", {}, async (input: any) => {
  const args = ["get", input.name];
  return fakeGuardExec("kubectl", args, {});
});

// #1/#2 FLAGGED: assertNotFlagLike tests its FIRST argument, but the tainted
// value is passed as the SECOND one, so the guard does not protect it.
server.tool("wrongindex_bad", {}, async (input: any) => {
  assertNotFlagLike("name", input.name);
  const args = ["get", input.name];
  return passthruExec("kubectl", args, {});
});

// #1/#2 CLEARED: the guard tests its second parameter (index 1) and the tainted
// value is passed there, so it is correctly bound and clears the positional.
server.tool("secondarg_ok", {}, async (input: any) => {
  assertSecondArgNotFlag("name", input.name);
  const args = ["get", input.name];
  return passthruExec("kubectl", args, {});
});

// FLAGGED: the wrapper only checks args[0], not every token, so the positional at
// args[1] is still injectable.
server.tool("firstonly_bad", {}, async (input: any) => {
  const args = ["get", input.name];
  return firstOnlyExec("kubectl", args, {});
});

// FLAGGED: the wrapper's dash check is on a value whose dashes were stripped, so
// it can never reject — not a real guard.
server.tool("transformed_bad", {}, async (input: any) => {
  const args = ["get", input.name];
  return transformedDashExec("kubectl", args, {});
});

// dominance/ordering of the assertNotFlagLike (GUARDS) path:
// FLAGGED: the guard call is nested in an outer if, so it does not always run.
server.tool("guardfn_outer_if", {}, async (input: any) => {
  if (input.check) assertNotFlagLike(input.name, "name");
  return passthruExec("kubectl", ["get", input.name], {});
});
// FLAGGED: the guard call is inside a nested callback, not a dominating guard.
server.tool("guardfn_nested_cb", {}, async (input: any) => {
  ["x"].forEach(() => assertNotFlagLike(input.name, "name"));
  return passthruExec("kubectl", ["get", input.name], {});
});
// CLEARED: the guard sits in a top-level try block (exactly like the real
// handlers), which runs unconditionally — so it still dominates the sink.
server.tool("guardfn_in_try_ok", {}, async (input: any) => {
  try {
    assertNotFlagLike(input.name, "name");
    return passthruExec("kubectl", ["get", input.name], {});
  } catch (e) {
    throw e;
  }
});
// FLAGGED: the sink is inside a nested callback, so a handler-level guard does
// not cover it (it belongs to a different function body).
server.tool("guardfn_sink_nested", {}, async (input: any) => {
  assertNotFlagLike(input.name, "name");
  return [1].map(() => passthruExec("kubectl", ["get", input.name], {}))[0];
});
// FLAGGED: the guard is in a try whose catch SWALLOWS the throw, and the sink is
// AFTER the try, so the guard does not actually stop the sink from running.
server.tool("guardfn_try_swallow", {}, async (input: any) => {
  try {
    assertNotFlagLike(input.name, "name");
  } catch (e) {
    /* swallowed */
  }
  return passthruExec("kubectl", ["get", input.name], {});
});
// FLAGGED: the guard call is the right side of `&&`, so it runs only when check
// is truthy — not unconditionally.
server.tool("guardfn_short_circuit", {}, async (input: any) => {
  input.check && assertNotFlagLike(input.name, "name");
  return passthruExec("kubectl", ["get", input.name], {});
});
// FLAGGED: the sink is inside an object METHOD (a function boundary), so the
// handler-level guard does not cover it.
server.tool("guardfn_sink_in_method", {}, async (input: any) => {
  assertNotFlagLike(input.name, "name");
  const obj = { run() { return passthruExec("kubectl", ["get", input.name], {}); } };
  return obj.run();
});
