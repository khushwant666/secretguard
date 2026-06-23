import * as vscode from "vscode";
import {
  GENERIC_ASSIGNMENT_REGEX,
  PROVIDER_RULES,
  SecretRule,
  isPlaceholderValue,
} from "./patterns";

/** Inline escape hatch: a line containing this is never flagged. */
const IGNORE_MARKER = "secretguard-ignore";

/**
 * Shannon entropy in bits per character. Random/encoded secrets score high
 * (typically > 4); English words and simple identifiers score low.
 */
export function shannonEntropy(value: string): number {
  if (value.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function lineContainsIgnoreMarker(document: vscode.TextDocument, offset: number): boolean {
  const line = document.lineAt(document.positionAt(offset).line);
  return line.text.includes(IGNORE_MARKER);
}

function makeDiagnostic(
  document: vscode.TextDocument,
  startOffset: number,
  length: number,
  message: string,
  severity: vscode.DiagnosticSeverity
): vscode.Diagnostic {
  const range = new vscode.Range(
    document.positionAt(startOffset),
    document.positionAt(startOffset + length)
  );
  const diagnostic = new vscode.Diagnostic(range, message, severity);
  diagnostic.source = "SecretGuard";
  return diagnostic;
}

/** Truncate a secret so we never echo the whole thing back in a message. */
function preview(secret: string): string {
  const trimmed = secret.trim();
  if (trimmed.length <= 8) {
    return `${trimmed[0] ?? ""}***`;
  }
  return `${trimmed.slice(0, 4)}…${trimmed.slice(-2)}`;
}

interface ScanOptions {
  scanGenericAssignments: boolean;
}

/**
 * Scan a document for hardcoded secrets. Pure/synchronous so it's easy to test
 * and never blocks on I/O.
 */
export function scanText(
  document: vscode.TextDocument,
  options: ScanOptions
): vscode.Diagnostic[] {
  const diagnostics: vscode.Diagnostic[] = [];
  const text = document.getText();

  // De-dupe identical (offset) hits across overlapping rules.
  const seen = new Set<number>();

  // 1) High-confidence provider patterns.
  for (const rule of PROVIDER_RULES) {
    scanWithRule(document, text, rule, diagnostics, seen);
  }

  // 2) Generic secret-looking assignments. Aggressive by design: any literal
  //    value assigned to a secret-looking name is flagged unless it's an obvious
  //    placeholder / env-var reference. Developers silence false positives with
  //    an inline `secretguard-ignore` comment. Entropy is reported as extra
  //    context but is NOT used to suppress findings.
  if (options.scanGenericAssignments) {
    GENERIC_ASSIGNMENT_REGEX.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = GENERIC_ASSIGNMENT_REGEX.exec(text)) !== null) {
      const keyName = match[1];
      const value = match[2];
      // Offset of the value within the full match.
      const valueOffset = match.index + match[0].lastIndexOf(value);

      if (lineContainsIgnoreMarker(document, valueOffset)) {
        continue;
      }
      if (isPlaceholderValue(value)) {
        continue;
      }
      if (seen.has(valueOffset)) {
        continue;
      }
      seen.add(valueOffset);

      const looksHighEntropy = shannonEntropy(value) >= 4.0;
      const hint = looksHighEntropy
        ? "Move it to an environment variable or secret manager before committing."
        : "Hardcoded credentials don't belong in source — move it to an environment variable, even if it looks weak. Add `secretguard-ignore` on this line if it's intentional.";

      diagnostics.push(
        makeDiagnostic(
          document,
          valueOffset,
          value.length,
          `SecretGuard: "${keyName}" is assigned a hardcoded value (${preview(
            value
          )}). ${hint}`,
          vscode.DiagnosticSeverity.Warning
        )
      );
    }
  }

  return diagnostics;
}

function scanWithRule(
  document: vscode.TextDocument,
  text: string,
  rule: SecretRule,
  diagnostics: vscode.Diagnostic[],
  seen: Set<number>
): void {
  rule.regex.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = rule.regex.exec(text)) !== null) {
    const value = match[1] ?? match[0];
    const valueOffset = match.index + match[0].indexOf(value);

    if (lineContainsIgnoreMarker(document, valueOffset)) {
      continue;
    }
    if (seen.has(valueOffset)) {
      continue;
    }
    seen.add(valueOffset);

    const severity =
      rule.severity === "error"
        ? vscode.DiagnosticSeverity.Error
        : vscode.DiagnosticSeverity.Warning;

    diagnostics.push(
      makeDiagnostic(
        document,
        valueOffset,
        value.length,
        `SecretGuard: hardcoded ${rule.label} detected (${preview(
          value
        )}). Remove it and rotate the credential — committed secrets are compromised.`,
        severity
      )
    );

    // Guard against zero-length matches causing an infinite loop.
    if (match.index === rule.regex.lastIndex) {
      rule.regex.lastIndex++;
    }
  }
}
