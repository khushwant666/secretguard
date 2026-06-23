import * as vscode from "vscode";
import {
  GENERIC_ASSIGNMENT_REGEX,
  PROVIDER_RULES,
  SecretRule,
  isPlaceholderValue,
} from "./patterns";

/** Inline escape hatch: a line containing this is never flagged. */
const IGNORE_MARKER = "secretguard-ignore";

/** Matches any single/double/back-quoted string literal (content in group 2). */
const STRING_LITERAL_REGEX = /(['"`])((?:\\.|(?!\1)[^\\\r\n])*)\1/g;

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

/**
 * True when the string literal at `valueOffset` is a module specifier, i.e. the
 * text right before it is an import/require/from/include — those are never
 * secrets (e.g. `import x from 'pkg'`, `require('pkg')`, `@import 'pkg'`).
 */
function isModuleSpecifierContext(document: vscode.TextDocument, valueOffset: number): boolean {
  const pos = document.positionAt(valueOffset);
  // Text on the line before the opening quote (valueOffset is just inside it).
  const before = document.lineAt(pos.line).text.slice(0, Math.max(0, pos.character - 1));
  return /(?:\bfrom|\bimport|\brequire|\binclude|@import)\s*\(?\s*$/.test(before);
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

/**
 * Heuristic: does this raw string value *look like* a secret/key/token on its
 * own, regardless of the variable name it's assigned to? Aggressive by design —
 * random, mixed-character, high-entropy strings are flagged. Obvious non-secrets
 * (placeholders, URLs, emails, file paths/names, plain words) are excluded.
 */
function looksLikeSecretValue(rawValue: string): boolean {
  const v = rawValue.trim();

  if (v.length < 10) {
    return false;
  }
  if (/\s/.test(v)) {
    return false; // secrets don't contain whitespace; sentences do
  }
  if (isPlaceholderValue(v)) {
    return false;
  }
  if (/^https?:\/\//i.test(v)) {
    return false; // URLs (real secrets in URLs are caught by provider rules)
  }
  if (/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(v)) {
    return false; // email address
  }
  if (/^[./~\\]/.test(v)) {
    return false; // file path
  }
  if (/\.(png|jpe?g|gif|svg|webp|ico|css|scss|less|js|mjs|cjs|ts|tsx|jsx|json|html|md|txt|ya?ml|xml|py|java|go|rb|php|sql|sh)$/i.test(v)) {
    return false; // file name
  }
  // Module specifiers / package names / import paths (e.g. @wm-common/presentation,
  // @angular/core, lodash/fp, ./utils/helper, com.example.app). These are
  // lowercase, slash/dot/at separated words — not secrets.
  if (
    (v.includes("/") || v.startsWith("@") || v.startsWith(".") || v.includes(".")) &&
    /^@?\.{0,2}\/?[a-z0-9]+(?:[._/-][a-z0-9]+)*$/.test(v)
  ) {
    return false;
  }
  // UUIDs / GUIDs are identifiers, not secrets.
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)) {
    return false;
  }

  const hasLower = /[a-z]/.test(v);
  const hasUpper = /[A-Z]/.test(v);
  const hasDigit = /[0-9]/.test(v);
  const hasSpecial = /[^A-Za-z0-9]/.test(v);
  const classes = [hasLower, hasUpper, hasDigit, hasSpecial].filter(Boolean).length;
  const entropy = shannonEntropy(v);

  // Long, fairly random strings (typical tokens/keys).
  if (v.length >= 16 && entropy >= 3.3) {
    return true;
  }
  // Shorter but clearly mixed (upper+lower+digit / special) and random-ish.
  if (v.length >= 10 && classes >= 3 && entropy >= 3.3) {
    return true;
  }
  return false;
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
  //    value assigned to a secret-looking name (including compound identifiers
  //    like snowflakeSecret / dbPassword) is flagged unless it's an obvious
  //    placeholder / env-var reference. Developers silence false positives with
  //    an inline `secretguard-ignore` comment.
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

      diagnostics.push(
        makeDiagnostic(
          document,
          valueOffset,
          value.length,
          `SecretGuard: hardcoded secret detected in "${keyName}" (${preview(value)}).`,
          vscode.DiagnosticSeverity.Warning
        )
      );
    }

    // 3) Value-based detection. Any string literal whose VALUE looks like a
    //    secret/key/token is flagged, regardless of the variable name it's
    //    assigned to (e.g. `const x = "aZ3k9...random..."`).
    STRING_LITERAL_REGEX.lastIndex = 0;
    let lit: RegExpExecArray | null;
    while ((lit = STRING_LITERAL_REGEX.exec(text)) !== null) {
      const value = lit[2];
      const valueOffset = lit.index + 1; // skip the opening quote

      if (lit.index === STRING_LITERAL_REGEX.lastIndex) {
        STRING_LITERAL_REGEX.lastIndex++; // guard against empty-string matches
      }
      if (value.length === 0 || seen.has(valueOffset)) {
        continue;
      }
      if (lineContainsIgnoreMarker(document, valueOffset)) {
        continue;
      }
      if (isModuleSpecifierContext(document, valueOffset)) {
        continue; // import/require/from path, not a secret
      }
      if (!looksLikeSecretValue(value)) {
        continue;
      }
      seen.add(valueOffset);

      diagnostics.push(
        makeDiagnostic(
          document,
          valueOffset,
          value.length,
          `SecretGuard: this value looks like a secret or key (${preview(value)}).`,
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
        `SecretGuard: hardcoded ${rule.label} detected (${preview(value)}).`,
        severity
      )
    );

    // Guard against zero-length matches causing an infinite loop.
    if (match.index === rule.regex.lastIndex) {
      rule.regex.lastIndex++;
    }
  }
}
