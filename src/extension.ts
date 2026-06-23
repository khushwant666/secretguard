import * as vscode from "vscode";
import { scanText } from "./scanner";

let diagnosticCollection: vscode.DiagnosticCollection;

/** Languages we never scan (binary-ish or output panels). */
const SKIP_SCHEMES = new Set<string>(["output", "vscode", "git", "vscode-scm"]);

function getOptions() {
  const config = vscode.workspace.getConfiguration("secretguard");
  return {
    scanGenericAssignments: config.get<boolean>("scanGenericAssignments", true),
  };
}

/**
 * Scan a document and publish diagnostics. Wrapped in try/catch so a problem in
 * one file never crashes the extension. Returns the count of findings.
 */
function scanDocument(document: vscode.TextDocument): number {
  try {
    if (SKIP_SCHEMES.has(document.uri.scheme)) {
      return 0;
    }
    const diagnostics = scanText(document, getOptions());
    diagnosticCollection.set(document.uri, diagnostics);
    return diagnostics.length;
  } catch (err) {
    console.error("SecretGuard: failed to scan", document.uri.fsPath, err);
    return 0;
  }
}

export function activate(context: vscode.ExtensionContext): void {
  diagnosticCollection = vscode.languages.createDiagnosticCollection("secretguard");
  context.subscriptions.push(diagnosticCollection);

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((document) => {
      const config = vscode.workspace.getConfiguration("secretguard");
      if (config.get<boolean>("enableOnSave", true)) {
        scanDocument(document);
      }
    })
  );

  // Always scan on open so existing pasted secrets are surfaced immediately.
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((document) => {
      scanDocument(document);
    })
  );

  // Clean up diagnostics when a file is closed.
  context.subscriptions.push(
    vscode.workspace.onDidCloseTextDocument((document) => {
      diagnosticCollection.delete(document.uri);
    })
  );

  for (const document of vscode.workspace.textDocuments) {
    scanDocument(document);
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("secretguard.scanFile", () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showInformationMessage("SecretGuard: no active editor to scan.");
        return;
      }
      const count = scanDocument(editor.document);
      if (count > 0) {
        vscode.window.showWarningMessage(
          `SecretGuard: found ${count} potential secret${count === 1 ? "" : "s"} in this file.`
        );
      } else {
        vscode.window.showInformationMessage(
          "SecretGuard: no hardcoded secrets found in this file."
        );
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("secretguard.scanWorkspace", () => {
      let total = 0;
      for (const document of vscode.workspace.textDocuments) {
        total += scanDocument(document);
      }
      if (total > 0) {
        vscode.window.showWarningMessage(
          `SecretGuard: found ${total} potential secret${total === 1 ? "" : "s"} across open files.`
        );
      } else {
        vscode.window.showInformationMessage(
          "SecretGuard: no hardcoded secrets found across open files."
        );
      }
    })
  );
}

export function deactivate(): void {
  if (diagnosticCollection) {
    diagnosticCollection.dispose();
  }
}
