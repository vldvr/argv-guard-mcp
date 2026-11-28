import { execFileSync as run } from "node:child_process";

export function runGit(_label: string, argv: string[]) {
  return run("git", argv);
}

export function runValidated(argv: string[]) {
  if (argv.some(arg => arg.startsWith("-"))) throw new Error("Invalid argument");
  return run("git", argv);
}
