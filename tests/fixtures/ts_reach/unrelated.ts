import { execFileSync } from "child_process";

// A function with the SAME name as the real helper in handlers.ts, but in an
// unrelated file nothing reaches. Name-only edge resolution is dropped, so this
// must stay NOT tool-reachable — otherwise one monorepo name would tag them all.
export function execKubectl(resourceType: string) {
  const args = ["get", resourceType];
  return execFileSync("kubectl", args);
}
