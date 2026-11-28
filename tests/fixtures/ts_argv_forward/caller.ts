import { execFileSync } from "node:child_process";
import { runGit as importedRun, runValidated } from "./helper.js";

const runLocal = (argv: string[]) => execFileSync("git", argv);

server.tool("local", schema, ({ revision }: { revision: string }) => {
  const argv = ["show", revision];
  return runLocal(argv);
});

server.tool("imported", schema, ({ revision }: { revision: string }) => {
  return importedRun("show", ["show", revision]);
});

server.tool("shadowed", schema, ({ revision }: { revision: string }) => {
  const importedRun = (_label: string, argv: string[]) => argv.join(" ");
  return importedRun("show", ["show", revision]);
});

server.tool("validatedHelper", schema, ({ revision }: { revision: string }) => {
  return runValidated(["show", revision]);
});
