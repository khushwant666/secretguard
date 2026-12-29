import * as vscode from "vscode";
import { DetectOptions } from "./detect";
import { WORKSPACE_EXCLUDE_GLOB, classifyPath, isBinaryPath } from "./exclusions";
import { scanText } from "./scanner";

let diagnosticCollection: vscode.DiagnosticCollection;
let output: vscode.OutputChannel;

/** Schemes we never scan (output panels, git internals, ...). */
const SKIP_SCHEMES = new Set<string>(["output", "vscode", "git", "vscode-scm"]);

/** Files larger than this are skipped by the workspace scan. */
const MAX_WORKSPACE_FILE_BYTES = 1024 * 1024;

interface Settings extends DetectOptions {
  enableOnSave: boolean;
  maxWorkspaceFiles: number;
}

function getSettings(): Settings {
  const config = vscode.workspace.getConfiguration("secretguard");
  return {
    enableOnSave: config.get<boolean>("enableOnSave", true),
    scanGenericAssignments: config.get<boolean>("scanGenericAssignments", true),
    entropyDetection: config.get<"contextual" | "off">(
      "entropyDetection",
      "contextual",
    ),
    scanTestFixturesAndDataFiles: config.get<boolean>(
      "scanTestFixturesAndDataFiles",
      false,
    ),
    excludePatterns: config.get<string[]>("excludePatterns", []),
    maxFindingsPerFile: config.get<number>("maxFindingsPerFile", 100),
    maxWorkspaceFiles: config.get<number>("maxWorkspaceFiles", 2000),
  };
}

/**
 * Scan a document and publish diagnostics. Wrapped in try/catch so a problem
 * in one file never crashes the extension. Returns the finding count.
 */
function scanDocument(document: vscode.TextDocument, settings: Settings): number {
  try {
    if (SKIP_SCHEMES.has(document.uri.scheme)) {
      return 0;
    }
    const diagnostics = scanText(document, settings);
    diagnosticCollection.set(document.uri, diagnostics);
    return diagnostics.length;
  } catch (err) {
    console.error("SecretGuard: failed to scan", document.uri.fsPath, err);
    return 0;
  }
}

/**
 * Walk the whole workspace (not just open editors): findFiles with default
 * excludes, per-file size/binary/exclusion skips, per-file finding cap, and
 * a summary. Cancellable via the progress notification.
 */
async function scanWorkspace(settings: Settings): Promise<void> {
  if (!vscode.workspace.workspaceFolders?.length) {
    void vscode.window.showInformationMessage(
      "SecretGuard: no workspace folder is open.",
    );
    return;
  }

  const uris = await vscode.workspace.findFiles(
    "**/*",
    WORKSPACE_EXCLUDE_GLOB,
    settings.maxWorkspaceFiles,
  );

  let scanned = 0;
  let skipped = 0;
  let filesWithFindings = 0;
  let totalFindings = 0;
  let cancelled = false;

  await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: "SecretGuard: scanning workspace",
      cancellable: true,
    },
    async (progress, token) => {
      for (let i = 0; i < uris.length; i++) {
        if (token.isCancellationRequested) {
          cancelled = true;
          break;
        }
        const uri = uris[i];
        progress.report({
          message: `${i + 1}/${uris.length} files`,
          increment: 100 / Math.max(uris.length, 1),
        });
        if (
          isBinaryPath(uri.fsPath) ||
          classifyPath(uri.fsPath, settings.excludePatterns) === "excluded"
        ) {
          skipped++;
          continue;
        }
        try {
          const stat = await vscode.workspace.fs.stat(uri);
          if (stat.size > MAX_WORKSPACE_FILE_BYTES) {
            skipped++;
            continue;
          }
          const document = await vscode.workspace.openTextDocument(uri);
          const count = scanDocument(document, settings);
          scanned++;
          if (count > 0) {
            filesWithFindings++;
            totalFindings += count;
            output.appendLine(
              `${vscode.workspace.asRelativePath(uri)}: ${count} finding(s)`,
            );
          }
        } catch {
          skipped++; // unreadable / not text — never fail the whole scan
        }
      }
    },
  );

  const capped =
    uris.length >= settings.maxWorkspaceFiles
      ? ` (file cap of ${settings.maxWorkspaceFiles} reached — raise secretguard.maxWorkspaceFiles to scan more)`
      : "";
  const summary =
    `SecretGuard: scanned ${scanned} file(s), skipped ${skipped}, ` +
    `found ${totalFindings} potential secret(s) in ${filesWithFindings} file(s)` +
    `${cancelled ? " (cancelled)" : ""}${capped}.`;
  output.appendLine(summary);
  if (totalFindings > 0) {
    void vscode.window.showWarningMessage(summary);
  } else {
    void vscode.window.showInformationMessage(summary);
  }
}

export function activate(context: vscode.ExtensionContext): void {
  diagnosticCollection = vscode.languages.createDiagnosticCollection("secretguard");
  output = vscode.window.createOutputChannel("SecretGuard");
  context.subscriptions.push(diagnosticCollection, output);

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((document) => {
      const settings = getSettings();
      if (settings.enableOnSave) {
        scanDocument(document, settings);
      }
    }),
  );

  // Scan on open so existing pasted secrets surface immediately.
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((document) => {
      scanDocument(document, getSettings());
    }),
  );

  context.subscriptions.push(
    vscode.workspace.onDidCloseTextDocument((document) => {
      diagnosticCollection.delete(document.uri);
    }),
  );

  // Re-scan open files when settings change so exclusions apply at once.
  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration("secretguard")) {
        const settings = getSettings();
        for (const document of vscode.workspace.textDocuments) {
          scanDocument(document, settings);
        }
      }
    }),
  );

  const initial = getSettings();
  for (const document of vscode.workspace.textDocuments) {
    scanDocument(document, initial);
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("secretguard.scanFile", () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        void vscode.window.showInformationMessage(
          "SecretGuard: no active editor to scan.",
        );
        return;
      }
      const count = scanDocument(editor.document, getSettings());
      if (count > 0) {
        void vscode.window.showWarningMessage(
          `SecretGuard: found ${count} potential secret${count === 1 ? "" : "s"} in this file.`,
        );
      } else {
        void vscode.window.showInformationMessage(
          "SecretGuard: no hardcoded secrets found in this file.",
        );
      }
    }),
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("secretguard.scanWorkspace", async () => {
      await scanWorkspace(getSettings());
    }),
  );
}

export function deactivate(): void {
  diagnosticCollection?.dispose();
  output?.dispose();
}
