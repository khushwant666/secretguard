/**
 * VS Code adapter: maps pure findings from detect.ts to diagnostics.
 * All detection logic lives in detect.ts / patterns.ts / exclusions.ts
 * (vscode-free, unit-tested headlessly).
 */
import * as vscode from "vscode";
import { DetectOptions, detectSecrets } from "./detect";

export type ScanOptions = DetectOptions;

export function scanText(
  document: vscode.TextDocument,
  options: ScanOptions,
): vscode.Diagnostic[] {
  const findings = detectSecrets(document.getText(), {
    ...options,
    filePath: options.filePath ?? document.uri.fsPath,
  });
  return findings.map((finding) => {
    const range = new vscode.Range(
      document.positionAt(finding.start),
      document.positionAt(finding.end),
    );
    const diagnostic = new vscode.Diagnostic(
      range,
      finding.message,
      finding.severity === "error"
        ? vscode.DiagnosticSeverity.Error
        : vscode.DiagnosticSeverity.Warning,
    );
    diagnostic.source = "SecretGuard";
    diagnostic.code = finding.ruleId;
    return diagnostic;
  });
}
