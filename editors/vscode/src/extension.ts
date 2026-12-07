import { execFile } from "child_process";
import * as path from "path";
import * as vscode from "vscode";

const SUPPORTED_EXTS = new Set([
  ".py",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".go",
  ".rs",
  ".cs",
  ".java",
  ".kt",
]);

interface SarifReplacement {
  deletedRegion: {
    startLine: number;
    startColumn?: number;
    endLine?: number;
    endColumn?: number;
  };
  insertedContent?: {
    text?: string;
  };
}

interface SarifFix {
  description?: { text?: string };
  artifactChanges?: Array<{
    artifactLocation?: { uri?: string };
    replacements?: SarifReplacement[];
  }>;
}

interface SarifResult {
  ruleId?: string;
  level?: string;
  message?: { text?: string };
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string };
      region?: { startLine?: number; startColumn?: number; endLine?: number; endColumn?: number };
    };
  }>;
  fixes?: SarifFix[];
}

interface StoredFix {
  range: vscode.Range;
  ruleId: string;
  fix: SarifFix;
}

const fixStore = new Map<string, StoredFix[]>();

function getConfig() {
  const cfg = vscode.workspace.getConfiguration("argvGuard");
  return {
    executable: cfg.get<string>("executablePath", "argv-guard"),
    scanOnSave: cfg.get<boolean>("scanOnSave", true),
    reachableOnly: cfg.get<boolean>("reachableOnly", false),
    checkPrompts: cfg.get<boolean>("checkPrompts", true),
    parser: cfg.get<string>("parser", "auto"),
  };
}

function runCli(args: string[], cwd: string): Promise<{ stdout: string; stderr: string; code: number }> {
  const { executable } = getConfig();
  return new Promise((resolve) => {
    execFile(
      executable,
      args,
      { cwd, maxBuffer: 16 * 1024 * 1024 },
      (error, stdout, stderr) => {
        const code = error && typeof (error as NodeJS.ErrnoException).code === "number"
          ? Number((error as NodeJS.ErrnoException).code)
          : error
            ? 1
            : 0;
        resolve({ stdout: stdout || "", stderr: stderr || "", code });
      }
    );
  });
}

function sarifLevelToSeverity(level?: string): vscode.DiagnosticSeverity {
  switch (level) {
    case "error":
      return vscode.DiagnosticSeverity.Error;
    case "warning":
      return vscode.DiagnosticSeverity.Warning;
    case "note":
      return vscode.DiagnosticSeverity.Information;
    default:
      return vscode.DiagnosticSeverity.Warning;
  }
}

function applySarifToDiagnostics(
  sarifText: string,
  baseDir: string,
  collection: vscode.DiagnosticCollection,
  singleTargetUri?: vscode.Uri
): number {
  let parsed: { runs?: Array<{ results?: SarifResult[] }> };
  try {
    parsed = JSON.parse(sarifText);
  } catch {
    return 0;
  }

  const results = parsed.runs?.[0]?.results ?? [];
  const byFile = new Map<string, vscode.Diagnostic[]>();
  const fixesByFile = new Map<string, StoredFix[]>();

  if (singleTargetUri) {
    byFile.set(singleTargetUri.fsPath, []);
    fixesByFile.set(singleTargetUri.fsPath, []);
  } else {
    collection.clear();
    fixStore.clear();
  }

  for (const res of results) {
    const loc = res.locations?.[0]?.physicalLocation;
    const rawUri = loc?.artifactLocation?.uri;
    if (!rawUri) {
      continue;
    }
    const absPath = path.isAbsolute(rawUri) ? rawUri : path.resolve(baseDir, rawUri);
    const startLine = Math.max(0, (loc?.region?.startLine ?? 1) - 1);
    const endLine = Math.max(startLine, (loc?.region?.endLine ?? startLine + 1) - 1);
    const startCol = Math.max(0, (loc?.region?.startColumn ?? 1) - 1);
    const endCol = Math.max(startCol, (loc?.region?.endColumn ?? 200) - 1);
    const range = new vscode.Range(startLine, startCol, endLine, endCol);

    const diag = new vscode.Diagnostic(
      range,
      res.message?.text || "argv-guard security finding",
      sarifLevelToSeverity(res.level)
    );
    diag.source = "argv-guard";
    diag.code = res.ruleId || "argv-guard";

    const list = byFile.get(absPath) ?? [];
    list.push(diag);
    byFile.set(absPath, list);

    if (res.fixes && res.fixes.length > 0) {
      const fList = fixesByFile.get(absPath) ?? [];
      for (const fx of res.fixes) {
        fList.push({ range, ruleId: res.ruleId || "argv-guard", fix: fx });
      }
      fixesByFile.set(absPath, fList);
    }
  }

  for (const [fsPath, diags] of byFile.entries()) {
    collection.set(vscode.Uri.file(fsPath), diags);
  }
  for (const [fsPath, fList] of fixesByFile.entries()) {
    fixStore.set(fsPath, fList);
  }
  return results.length;
}

class ArgvGuardCodeActionProvider implements vscode.CodeActionProvider {
  provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range
  ): vscode.CodeAction[] {
    const stored = fixStore.get(document.uri.fsPath) ?? [];
    const actions: vscode.CodeAction[] = [];

    for (const item of stored) {
      if (!item.range.intersection(range)) {
        continue;
      }
      const title = item.fix.description?.text
        ? `argv-guard: ${item.fix.description.text}`
        : `argv-guard: Apply suggested fix (${item.ruleId})`;

      const action = new vscode.CodeAction(title, vscode.CodeActionKind.QuickFix);
      const edit = new vscode.WorkspaceEdit();
      let hasEdits = false;

      for (const change of item.fix.artifactChanges ?? []) {
        for (const rep of change.replacements ?? []) {
          const dr = rep.deletedRegion;
          if (!dr || !dr.startLine) {
            continue;
          }
          const sLine = Math.max(0, dr.startLine - 1);
          const sCol = Math.max(0, (dr.startColumn ?? 1) - 1);
          const eLine = Math.max(sLine, (dr.endLine ?? dr.startLine) - 1);
          const eCol = Math.max(0, (dr.endColumn ?? 1) - 1);
          edit.replace(
            document.uri,
            new vscode.Range(sLine, sCol, eLine, eCol),
            rep.insertedContent?.text ?? ""
          );
          hasEdits = true;
        }
      }

      if (hasEdits) {
        action.edit = edit;
        action.isPreferred = true;
        actions.push(action);
      }
    }
    return actions;
  }
}

async function scanTarget(
  targetPath: string,
  baseDir: string,
  collection: vscode.DiagnosticCollection,
  singleUri?: vscode.Uri
): Promise<void> {
  const cfg = getConfig();
  const args = ["scan", targetPath, "--format", "sarif", "--parser", cfg.parser];
  if (cfg.reachableOnly) {
    args.push("--reachable-only");
  }
  if (cfg.checkPrompts) {
    args.push("--check-prompts");
  }
  const { stdout } = await runCli(args, baseDir);
  if (stdout.trim().startsWith("{")) {
    applySarifToDiagnostics(stdout, baseDir, collection, singleUri);
  }
}

async function openMarkdownReport(content: string): Promise<void> {
  const doc = await vscode.workspace.openTextDocument({
    language: "markdown",
    content,
  });
  await vscode.window.showTextDocument(doc, { preview: true });
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("argv-guard");
  context.subscriptions.push(diagnostics);

  const selector: vscode.DocumentSelector = [
    "python",
    "typescript",
    "javascript",
    "go",
    "rust",
    "csharp",
    "java",
    "kotlin",
  ].map((language) => ({ scheme: "file", language }));

  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(selector, new ArgvGuardCodeActionProvider(), {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    })
  );

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument(async (doc) => {
      if (!getConfig().scanOnSave) {
        return;
      }
      const ext = path.extname(doc.uri.fsPath).toLowerCase();
      if (!SUPPORTED_EXTS.has(ext)) {
        return;
      }
      const root = vscode.workspace.getWorkspaceFolder(doc.uri)?.uri.fsPath ?? path.dirname(doc.uri.fsPath);
      await scanTarget(doc.uri.fsPath, root, diagnostics, doc.uri);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("argvGuard.scanFile", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        return;
      }
      const uri = editor.document.uri;
      const root = vscode.workspace.getWorkspaceFolder(uri)?.uri.fsPath ?? path.dirname(uri.fsPath);
      await scanTarget(uri.fsPath, root, diagnostics, uri);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("argvGuard.scanWorkspace", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        vscode.window.showWarningMessage("argv-guard: open a workspace folder first.");
        return;
      }
      await scanTarget(folder.uri.fsPath, folder.uri.fsPath, diagnostics);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("argvGuard.auditSurface", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        return;
      }
      const { stdout, stderr } = await runCli(
        ["audit-surface", folder.uri.fsPath, "--format", "markdown"],
        folder.uri.fsPath
      );
      if (stdout.trim()) {
        await openMarkdownReport(stdout);
      } else {
        vscode.window.showErrorMessage(`argv-guard audit-surface failed: ${stderr}`);
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("argvGuard.auditWorkspace", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      const cwd = folder?.uri.fsPath ?? process.cwd();
      const { stdout, stderr } = await runCli(["audit-workspace", "--format", "markdown"], cwd);
      if (stdout.trim()) {
        await openMarkdownReport(stdout);
      } else {
        vscode.window.showErrorMessage(`argv-guard audit-workspace failed: ${stderr}`);
      }
    })
  );
}

export function deactivate(): void {
  fixStore.clear();
}
