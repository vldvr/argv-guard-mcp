// A project-local "security" module, in a DIFFERENT file from the tool handlers
// that call it — exactly the shape of mcp-server-kubernetes's src/security.
import { execFileSync } from "child_process";

// A flag-name denylist that covers the kubectl _default dangerous flags the KB
// lists (server/-s, token, kubeconfig, as, insecure-skip-tls-verify) but NOT
// port-forward's --address — so a port-forward site stays a real residual.
const DENY = new Set<string>([
  "server", "token", "kubeconfig", "as", "insecure-skip-tls-verify",
]);
const SHORT = new Set<string>(["s"]);

function norm(tok: string): string {
  return tok.replace(/^-+/, "").split("=")[0].toLowerCase();
}

// wrapper with a readable denylist policy
export function execFileSyncSafe(file: string, args: string[], opts: any): string {
  for (const a of args) {
    const n = norm(a);
    if (DENY.has(n) || SHORT.has(n)) throw new Error(`refusing flag ${a}`);
  }
  return execFileSync(file, args, opts) as string;
}

// a per-value leading-dash guard (deny_dash) called from handlers on positionals
export function assertNotFlagLike(value: string, field: string): void {
  if (typeof value !== "string" || !value.startsWith("-")) return;
  throw new Error(`refusing flag-like ${field}`);
}

// a wrapper that does NO validation at all (passthrough)
export function passthruExec(file: string, args: string[], opts: any): string {
  return execFileSync(file, args, opts) as string;
}

// a wrapper that validates INLINE: rejects any leading-dash token (deny_dash)
export function inlineSafeExec(file: string, args: string[], opts: any): string {
  for (const a of args) {
    if (a.startsWith("-")) throw new Error("no flags");
  }
  return execFileSync(file, args, opts) as string;
}

// a wrapper whose "check" only logs and never throws — NOT real validation
export function logOnlyExec(file: string, args: string[], opts: any): string {
  for (const a of args) {
    if (a.startsWith("-")) console.warn(`suspicious arg ${a}`);
  }
  return execFileSync(file, args, opts) as string;
}

function debugLog(file: string, args: string[]): void {
  /* no-op logger that also takes (file, args) */
}

// the first (binary, argv) forward is a LOGGER, not the sink; argv-guard must
// still find the real execFileSync forward (not silently drop this wrapper).
export function debugFirstExec(file: string, args: string[], opts: any): string {
  debugLog(file, args);
  return execFileSync(file, args, opts) as string;
}

// an ALLOWLIST: only whitelisted flag names may appear (negated membership).
export function allowlistExec(file: string, args: string[], opts: any): string {
  const ALLOWED = new Set<string>(["get", "list", "describe"]);
  for (const a of args) {
    if (a.startsWith("-")) {
      const n = norm(a);
      if (!ALLOWED.has(n)) throw new Error(`flag not allowed: ${a}`);
    }
  }
  return execFileSync(file, args, opts) as string;
}

// an "exact match" denylist on the RAW token: "--server=x" and "-s" slip past,
// so argv-guard must NOT trust it to cover the KB flags (reported, not cleared).
export function exactMatchExec(file: string, args: string[], opts: any): string {
  const DENY_EXACT = new Set<string>(["--server", "--token"]);
  for (const a of args) {
    if (DENY_EXACT.has(a)) throw new Error(`flag: ${a}`);
  }
  return execFileSync(file, args, opts) as string;
}

function looksBad(a: string): boolean {
  return a.length > 100;
}

// CONJUNCTION: rejects only a dash token that ALSO looksBad, so it does NOT reject
// every leading-dash token — argv-guard must not read this as deny_dash.
export function conjunctionExec(file: string, args: string[], opts: any): string {
  for (const a of args) {
    if (a.startsWith("-") && looksBad(a)) throw new Error("bad flag");
  }
  return execFileSync(file, args, opts) as string;
}

// a denylist expressed as a `continue` guard clause then a throw: skip tokens not
// in DENY, reject the ones that are. This is a denylist, NOT an allowlist.
export function continueDenylistExec(file: string, args: string[], opts: any): string {
  const DENY = new Set<string>(["server", "token", "kubeconfig", "as", "insecure-skip-tls-verify"]);
  for (const a of args) {
    const n = norm(a);
    if (!DENY.has(n)) continue;
    throw new Error(`denied ${a}`);
  }
  return execFileSync(file, args, opts) as string;
}

// #1/#2 BOGUS: the dash reject is on a LOCAL constant, not on the forwarded argv.
// It rejects nothing a caller controls, so it must NOT be read as deny_dash — the
// wrapper is a passthrough and the site stays a finding.
export function fakeGuardExec(file: string, args: string[], opts: any): string {
  const marker = "--sentinel";
  if (marker.startsWith("-")) {
    // a dash check that inspects a hardcoded value, never an argv token
  }
  return execFileSync(file, args, opts) as string;
}

// #1/#2 CANONICAL: a deny_dash guard whose leading-dash test is on its SECOND
// parameter (index 1). argv-guard must record testsParam=1 and credit only the
// argument passed at that index.
export function assertSecondArgNotFlag(field: string, value: string): void {
  if (!value.startsWith("-")) return;
  throw new Error(`refusing flag-like ${field}`);
}

// BOGUS: checks only the FIRST element (a fixed index), not every token, so it
// does not cover the whole argv — must NOT be read as deny_dash.
export function firstOnlyExec(file: string, args: string[], opts: any): string {
  if (args[0].startsWith("-")) throw new Error("no leading flag");
  return execFileSync(file, args, opts) as string;
}

// BOGUS: the leading-dash test is on a value with its dashes already STRIPPED, so
// it can never fire — crediting it as deny_dash would be a false clear.
export function transformedDashExec(file: string, args: string[], opts: any): string {
  for (const a of args) {
    const stripped = a.replace(/^-+/, "");
    if (stripped.startsWith("-")) throw new Error("impossible");
  }
  return execFileSync(file, args, opts) as string;
}
