import { execFileSync } from "child_process";

// Imported by index.ts, called from the CallTool dispatch. Direct modeled sink
// (argv built in-function) -> finding IN gitClone; chain: CallTool dispatch -> gitClone.
export async function gitClone(input: { url: string }) {
  const args = ["clone", input.url];
  return execFileSync("git", args);
}

// Reached from the dispatch THROUGH a same-file helper:
// chain CallTool dispatch -> kubectlGet -> execKubectl.
export async function kubectlGet(input: { resourceType: string }) {
  return execKubectl(input.resourceType);
}
function execKubectl(resourceType: string) {
  const args = ["get", resourceType];
  return execFileSync("kubectl", args);
}

// Reached ONLY from the CLI `.command()` callback, never a tool entry point.
export async function cliBuild(opts: { src: string }) {
  const args = ["clone", opts.src];
  return execFileSync("git", args);
}
