import { execFile } from "child_process";
import * as fs from "fs";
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

interface FindingRecord {
  fsPath: string;
  relPath: string;
  ruleId: string;
  level: string;
  message: string;
  range: vscode.Range;
}

const fixStore = new Map<string, StoredFix[]>();
const findingStore = new Map<string, FindingRecord[]>();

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

function resolveExecutable(cwd: string): string {
  const { executable } = getConfig();
  if (executable && executable !== "argv-guard") {
    return executable;
  }
  const candidates = [
    path.join(cwd, ".venv", "bin", "argv-guard"),
    path.join(cwd, "venv", "bin", "argv-guard"),
    path.join(cwd, ".venv", "Scripts", "argv-guard.exe"),
    path.join(cwd, "venv", "Scripts", "argv-guard.exe"),
  ];
  for (const cand of candidates) {
    if (fs.existsSync(cand)) {
      return cand;
    }
  }
  return executable || "argv-guard";
}

function runCli(
  args: string[],
  cwd: string
): Promise<{ stdout: string; stderr: string; code: number; notFound?: boolean }> {
  const exe = resolveExecutable(cwd);
  return new Promise((resolve) => {
    execFile(
      exe,
      args,
      { cwd, maxBuffer: 16 * 1024 * 1024 },
      (error, stdout, stderr) => {
        const errObj = error as NodeJS.ErrnoException | null;
        if (errObj && errObj.code === "ENOENT") {
          resolve({ stdout: "", stderr: `Executable not found: ${exe}`, code: 127, notFound: true });
          return;
        }
        const code = errObj && typeof errObj.code === "number"
          ? Number(errObj.code)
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
  const recordsByFile = new Map<string, FindingRecord[]>();

  if (singleTargetUri) {
    byFile.set(singleTargetUri.fsPath, []);
    fixesByFile.set(singleTargetUri.fsPath, []);
    recordsByFile.set(singleTargetUri.fsPath, []);
  } else {
    collection.clear();
    fixStore.clear();
    findingStore.clear();
  }

  for (const res of results) {
    const loc = res.locations?.[0]?.physicalLocation;
    const rawUri = loc?.artifactLocation?.uri;
    if (!rawUri) {
      continue;
    }
    const absPath = path.isAbsolute(rawUri) ? rawUri : path.resolve(baseDir, rawUri);
    const relPath = path.relative(baseDir, absPath) || path.basename(absPath);
    const startLine = Math.max(0, (loc?.region?.startLine ?? 1) - 1);
    const endLine = Math.max(startLine, (loc?.region?.endLine ?? startLine + 1) - 1);
    const startCol = Math.max(0, (loc?.region?.startColumn ?? 1) - 1);
    const endCol = Math.max(startCol, (loc?.region?.endColumn ?? 200) - 1);
    const range = new vscode.Range(startLine, startCol, endLine, endCol);

    const ruleId = res.ruleId || "argv-guard";
    const level = res.level || "warning";
    const message = res.message?.text || "argv-guard security finding";

    const diag = new vscode.Diagnostic(range, message, sarifLevelToSeverity(level));
    diag.source = "argv-guard";
    diag.code = ruleId;

    const list = byFile.get(absPath) ?? [];
    list.push(diag);
    byFile.set(absPath, list);

    const recList = recordsByFile.get(absPath) ?? [];
    recList.push({ fsPath: absPath, relPath, ruleId, level, message, range });
    recordsByFile.set(absPath, recList);

    if (res.fixes && res.fixes.length > 0) {
      const fList = fixesByFile.get(absPath) ?? [];
      for (const fx of res.fixes) {
        fList.push({ range, ruleId, fix: fx });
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
  for (const [fsPath, recList] of recordsByFile.entries()) {
    if (recList.length > 0) {
      findingStore.set(fsPath, recList);
    } else {
      findingStore.delete(fsPath);
    }
  }

  let total = 0;
  for (const list of findingStore.values()) {
    total += list.length;
  }
  return total;
}

class ActionItem extends vscode.TreeItem {
  constructor(
    label: string,
    description: string,
    iconId: string,
    commandId: string
  ) {
    super(label, vscode.TreeItemCollapsibleState.None);
    this.description = description;
    this.iconPath = new vscode.ThemeIcon(iconId);
    this.command = { command: commandId, title: label };
    this.tooltip = `${label} — ${description}`;
  }
}

class ActionsTreeProvider implements vscode.TreeDataProvider<ActionItem> {
  getTreeItem(element: ActionItem): vscode.TreeItem {
    return element;
  }

  getChildren(): ActionItem[] {
    return [
      new ActionItem("Scan Workspace", "SAST + prompts", "search", "argvGuard.scanWorkspace"),
      new ActionItem("Scan Current File", "active editor", "file-code", "argvGuard.scanFile"),
      new ActionItem("Audit Workspace", "cross-server trifecta", "layers", "argvGuard.auditWorkspace"),
      new ActionItem("Audit Attack Surface", "single repo grade", "shield", "argvGuard.auditSurface"),
      new ActionItem("Client Wrap Status", "Cursor / Claude / Codex", "checklist", "argvGuard.status"),
      new ActionItem("Open Local Web UI", "browser console", "browser", "argvGuard.openWebUi"),
    ];
  }
}

type FindingNode =
  | { kind: "file"; fsPath: string; relPath: string; items: FindingRecord[] }
  | { kind: "finding"; record: FindingRecord };

class FindingsTreeProvider implements vscode.TreeDataProvider<FindingNode> {
  private readonly _onDidChangeTreeData = new vscode.EventEmitter<FindingNode | undefined | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  refresh(): void {
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element: FindingNode): vscode.TreeItem {
    if (element.kind === "file") {
      const item = new vscode.TreeItem(
        element.relPath,
        vscode.TreeItemCollapsibleState.Expanded
      );
      item.description = `${element.items.length}`;
      item.resourceUri = vscode.Uri.file(element.fsPath);
      item.iconPath = vscode.ThemeIcon.File;
      return item;
    }

    const r = element.record;
    const lineNum = r.range.start.line + 1;
    const item = new vscode.TreeItem(
      `${r.ruleId} (line ${lineNum})`,
      vscode.TreeItemCollapsibleState.None
    );
    item.description = r.message;
    item.tooltip = `${r.ruleId} [${r.level}] at ${r.relPath}:${lineNum}\n${r.message}`;
    item.iconPath =
      r.level === "error"
        ? new vscode.ThemeIcon("error", new vscode.ThemeColor("list.errorForeground"))
        : r.level === "note"
          ? new vscode.ThemeIcon("info", new vscode.ThemeColor("editorInfo.foreground"))
          : new vscode.ThemeIcon("warning", new vscode.ThemeColor("list.warningForeground"));
    item.command = {
      command: "vscode.open",
      title: "Open Finding",
      arguments: [vscode.Uri.file(r.fsPath), { selection: r.range }],
    };
    return item;
  }

  getChildren(element?: FindingNode): FindingNode[] {
    if (!element) {
      return Array.from(findingStore.entries())
        .filter(([, items]) => items.length > 0)
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([fsPath, items]) => ({
          kind: "file" as const,
          fsPath,
          relPath: items[0].relPath,
          items,
        }));
    }
    if (element.kind === "file") {
      return element.items.map((record) => ({ kind: "finding" as const, record }));
    }
    return [];
  }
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

async function promptMissingCli(stderr: string): Promise<void> {
  const choice = await vscode.window.showErrorMessage(
    `argv-guard CLI not found (${stderr}). Install with 'pip install argv-guard' or set argvGuard.executablePath.`,
    "Open Settings"
  );
  if (choice === "Open Settings") {
    await vscode.commands.executeCommand("workbench.action.openSettings", "argvGuard.executablePath");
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
  const output = vscode.window.createOutputChannel("argv-guard");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  statusBar.command = "workbench.view.extension.argvGuard";
  statusBar.text = "$(shield) argv-guard";
  statusBar.tooltip = "Open argv-guard MCP Security sidebar";
  statusBar.show();

  const actionsProvider = new ActionsTreeProvider();
  const findingsProvider = new FindingsTreeProvider();

  context.subscriptions.push(
    diagnostics,
    output,
    statusBar,
    vscode.window.registerTreeDataProvider("argvGuard.actions", actionsProvider),
    vscode.window.registerTreeDataProvider("argvGuard.findings", findingsProvider)
  );

  function updateStatus(count: number, scanning = false): void {
    if (scanning) {
      statusBar.text = "$(sync~spin) argv-guard: scanning...";
      return;
    }
    statusBar.text = count > 0
      ? `$(warning) argv-guard: ${count} finding${count === 1 ? "" : "s"}`
      : "$(shield) argv-guard: clean";
  }

  async function scanTarget(
    targetPath: string,
    baseDir: string,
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
    updateStatus(0, true);
    const { stdout, stderr, notFound } = await runCli(args, baseDir);
    if (notFound) {
      updateStatus(0, false);
      await promptMissingCli(stderr);
      return;
    }
    if (stderr.trim()) {
      output.appendLine(stderr.trim());
    }
    if (stdout.trim().startsWith("{")) {
      const total = applySarifToDiagnostics(stdout, baseDir, diagnostics, singleUri);
      findingsProvider.refresh();
      updateStatus(total, false);
    } else {
      updateStatus(0, false);
    }
  }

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
      await scanTarget(doc.uri.fsPath, root, doc.uri);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("argvGuard.scanFile", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showInformationMessage("argv-guard: open a source file to scan.");
        return;
      }
      const uri = editor.document.uri;
      const root = vscode.workspace.getWorkspaceFolder(uri)?.uri.fsPath ?? path.dirname(uri.fsPath);
      await scanTarget(uri.fsPath, root, uri);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("argvGuard.scanWorkspace", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        vscode.window.showWarningMessage("argv-guard: open a workspace folder first.");
        return;
      }
      await scanTarget(folder.uri.fsPath, folder.uri.fsPath);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("argvGuard.auditSurface", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        vscode.window.showWarningMessage("argv-guard: open a workspace folder first.");
        return;
      }
      const { stdout, stderr, notFound } = await runCli(
        ["audit-surface", folder.uri.fsPath, "--format", "markdown"],
        folder.uri.fsPath
      );
      if (notFound) {
        await promptMissingCli(stderr);
        return;
      }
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
      const { stdout, stderr, notFound } = await runCli(["audit-workspace", "--format", "markdown"], cwd);
      if (notFound) {
        await promptMissingCli(stderr);
        return;
      }
      if (stdout.trim()) {
        await openMarkdownReport(stdout);
      } else {
        vscode.window.showErrorMessage(`argv-guard audit-workspace failed: ${stderr}`);
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("argvGuard.status", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      const cwd = folder?.uri.fsPath ?? process.cwd();
      const { stdout, stderr, notFound } = await runCli(["status"], cwd);
      if (notFound) {
        await promptMissingCli(stderr);
        return;
      }
      const content = stdout.trim() || stderr.trim() || "No MCP client configs found.";
      await openMarkdownReport("```text\n" + content + "\n```\n");
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("argvGuard.openWebUi", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      const cwd = folder?.uri.fsPath ?? process.cwd();
      const exe = resolveExecutable(cwd);
      const term = vscode.window.createTerminal({ name: "argv-guard UI", cwd });
      term.show();
      term.sendText(`"${exe}" ui`);
    })
  );
}

export function deactivate(): void {
  fixStore.clear();
  findingStore.clear();
}
