import { execFileSync } from "child_process";

const DENY = new Set<string>(["server", "token", "kubeconfig", "as", "insecure-skip-tls-verify"]);
const SHORT = new Set<string>(["s"]);

function norm(tok: string): string {
  return tok.replace(/^-+/, "").split("=")[0].toLowerCase();
}

export function execFileSyncSafe(file: string, args: string[], opts: any): string {
  for (const a of args) {
    const n = norm(a);
    if (DENY.has(n) || SHORT.has(n)) throw new Error(`refusing flag ${a}`);
  }
  return execFileSync(file, args, opts) as string;
}
