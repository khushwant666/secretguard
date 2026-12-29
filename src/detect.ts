/**
 * Pure secret detector (no vscode import) so it can be unit-tested headlessly
 * and reused by the workspace scanner. src/scanner.ts adapts findings to
 * vscode diagnostics.
 *
 * Detection order (highest confidence first; overlaps are de-duplicated):
 *  1. Provider formats + connection-string passwords + private keys.
 *  2. Quoted assignment to a secret-looking name.
 *  3. Unquoted assignment in config/markdown files (.env, YAML, compose...).
 *  4. Context-qualified entropy: a high-entropy literal only flags when
 *     secret-like context (token/secret/auth/api-key/...) appears just
 *     before it on the line. Unqualified literals never flag — that rule
 *     caused 98.8% of real-repo false alarms and was removed.
 */

import { classifyPath, isConfigLikePath } from "./exclusions";
import {
  GENERIC_ASSIGNMENT_REGEX,
  PROVIDER_RULES,
  SecretSeverity,
  UNQUOTED_ASSIGNMENT_REGEX,
  hasSecretContext,
  isAllowlistedValue,
  isHashValue,
  isNonSecretKeyName,
  isPlaceholderValue,
  isPublicKeyValue,
  isUuidValue,
} from "./patterns";

export interface Finding {
  start: number;
  end: number;
  ruleId: string;
  label: string;
  severity: SecretSeverity;
  message: string;
}

export interface DetectOptions {
  /** Generic quoted/unquoted assignments + contextual entropy. Default true. */
  scanGenericAssignments?: boolean;
  /** "contextual" (default) or "off". Entropy never runs unqualified. */
  entropyDetection?: "contextual" | "off";
  /** Used for path-tier exclusions and config-format detection. */
  filePath?: string;
  /** Cap findings per file. Default 100. */
  maxFindingsPerFile?: number;
  /** Promote fixture/data/docs paths from provider-only to full scanning. */
  scanTestFixturesAndDataFiles?: boolean;
  /** Extra user glob patterns that are never scanned. */
  excludePatterns?: readonly string[];
}

const IGNORE_MARKER = "secretguard-ignore";
const STRING_LITERAL_REGEX = /(['"`])((?:\\.|(?!\1)[^\\\r\n])*)\1/g;

/** Shannon entropy in bits per character. */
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

/** Truncate a secret so we never echo the whole thing back in a message. */
export function preview(secret: string): string {
  const trimmed = secret.trim();
  if (trimmed.length <= 8) {
    return `${trimmed[0] ?? ""}***`;
  }
  return `${trimmed.slice(0, 4)}…${trimmed.slice(-2)}`;
}

function lineHasIgnoreMarker(text: string, offset: number): boolean {
  const lineStart = text.lastIndexOf("\n", offset - 1) + 1;
  let lineEnd = text.indexOf("\n", offset);
  if (lineEnd === -1) {
    lineEnd = text.length;
  }
  return text.slice(lineStart, lineEnd).includes(IGNORE_MARKER);
}

/**
 * Values that are assigned to secret-looking names but are clearly not
 * secrets: URLs, emails, paths, filenames, env-var names, UI sentences.
 * (Placeholders/public keys/allowlisted examples are checked separately.)
 */
function isPlausibleSecretValue(value: string, keyName: string): boolean {
  const v = value.trim();
  if (/^https?:\/\//i.test(v)) {
    return false; // credential-bearing URLs are caught by provider rules
  }
  if (/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(v)) {
    return false;
  }
  if (/^[./~\\]/.test(v)) {
    return false; // file path
  }
  if (
    /\.(?:png|jpe?g|gif|svg|webp|ico|css|scss|less|js|mjs|cjs|ts|tsx|jsx|json|html|md|txt|ya?ml|xml|py|java|go|rb|php|sql|sh|pem|key|crt)$/i.test(
      v,
    )
  ) {
    return false; // file name, e.g. privateKey: "server.pem"
  }
  // ALL_CAPS_SNAKE value is an env-var / constant name, not the secret:
  // tokenEnv = "MY_API_TOKEN".
  if (/^[A-Z][A-Z0-9_]{3,}$/.test(v)) {
    return false;
  }
  // Sentence-like UI text (passwordLabel is also key-filtered, but values
  // like token = "Enter your token here" occur under plain names too).
  // Passphrases are the exception: they legitimately contain spaces.
  if (/\s/.test(v) && !/passphrase/i.test(keyName)) {
    return false;
  }
  // Password hashes are not usable secrets.
  if (/^\$2[aby]\$/.test(v) || /^\$argon2/.test(v) || /^sha(?:256|384|512)-/.test(v)) {
    return false;
  }
  return true;
}

export function detectSecrets(text: string, options: DetectOptions = {}): Finding[] {
  const maxFindings = options.maxFindingsPerFile ?? 100;
  const tier = classifyPath(options.filePath, options.excludePatterns ?? []);
  if (tier === "excluded" || maxFindings <= 0) {
    return [];
  }
  const fullScan = tier === "normal" || options.scanTestFixturesAndDataFiles === true;
  const scanGeneric = fullScan && options.scanGenericAssignments !== false;

  const findings: Finding[] = [];
  const add = (finding: Finding): boolean => {
    if (findings.length >= maxFindings) {
      return false;
    }
    if (lineHasIgnoreMarker(text, finding.start)) {
      return true;
    }
    // De-dupe overlaps: higher-confidence rules run first and win.
    if (findings.some((f) => finding.start < f.end && f.start < finding.end)) {
      return true;
    }
    findings.push(finding);
    return true;
  };

  // 1) Provider formats, connection strings, private keys. Always on,
  //    including in fixtures/data/docs (allowlist handles doc examples).
  for (const rule of PROVIDER_RULES) {
    rule.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.regex.exec(text)) !== null) {
      if (match.index === rule.regex.lastIndex) {
        rule.regex.lastIndex++;
      }
      const value = match[rule.valueGroup ?? 1] ?? match[0];
      if (isAllowlistedValue(value) || isPublicKeyValue(value)) {
        continue;
      }
      if (
        rule.id === "connection-string-password" &&
        (isPlaceholderValue(value) || value.length < 4)
      ) {
        continue;
      }
      const start = match.index + match[0].lastIndexOf(value);
      if (
        !add({
          start,
          end: start + value.length,
          ruleId: rule.id,
          label: rule.label,
          severity: rule.severity,
          message: `SecretGuard: hardcoded ${rule.label} detected (${preview(value)}).`,
        })
      ) {
        return sortFindings(findings);
      }
    }
  }

  if (!scanGeneric) {
    return sortFindings(findings);
  }

  // 2) Quoted generic assignments.
  GENERIC_ASSIGNMENT_REGEX.lastIndex = 0;
  let generic: RegExpExecArray | null;
  while ((generic = GENERIC_ASSIGNMENT_REGEX.exec(text)) !== null) {
    const keyName = generic[1];
    const value = generic[2];
    if (
      isNonSecretKeyName(keyName) ||
      isPlaceholderValue(value) ||
      !isPlausibleSecretValue(value, keyName)
    ) {
      continue;
    }
    const start = generic.index + generic[0].lastIndexOf(value);
    if (
      !add({
        start,
        end: start + value.length,
        ruleId: "generic-assignment",
        label: "hardcoded secret",
        severity: "warning",
        message: `SecretGuard: hardcoded secret detected in "${keyName}" (${preview(value)}).`,
      })
    ) {
      return sortFindings(findings);
    }
  }

  // 3) Unquoted assignments in config/markdown formats.
  if (isConfigLikePath(options.filePath)) {
    UNQUOTED_ASSIGNMENT_REGEX.lastIndex = 0;
    let unquoted: RegExpExecArray | null;
    while ((unquoted = UNQUOTED_ASSIGNMENT_REGEX.exec(text)) !== null) {
      const keyName = unquoted[1];
      const value = unquoted[2].replace(/[.,;]+$/, "");
      if (
        isNonSecretKeyName(keyName) ||
        isPlaceholderValue(value) ||
        !isPlausibleSecretValue(value, keyName) ||
        /^(?:string|number|boolean|true|false|null|undefined)$/i.test(value)
      ) {
        continue;
      }
      const start = unquoted.index + unquoted[0].lastIndexOf(unquoted[2]);
      if (
        !add({
          start,
          end: start + value.length,
          ruleId: "unquoted-assignment",
          label: "hardcoded secret",
          severity: "warning",
          message: `SecretGuard: hardcoded secret detected in "${keyName}" (${preview(value)}).`,
        })
      ) {
        return sortFindings(findings);
      }
    }
  }

  // 4) Context-qualified entropy. A literal must be long, mixed-class and
  //    high-entropy AND have secret-like context just before it on the line.
  //    Hashes, UUIDs, public keys, URLs, paths and module specifiers pass.
  if (options.entropyDetection !== "off") {
    STRING_LITERAL_REGEX.lastIndex = 0;
    let literal: RegExpExecArray | null;
    while ((literal = STRING_LITERAL_REGEX.exec(text)) !== null) {
      if (literal.index === STRING_LITERAL_REGEX.lastIndex) {
        STRING_LITERAL_REGEX.lastIndex++;
      }
      let value = literal[2];
      let valueOffset = literal.index + 1;
      // Authorization: "Bearer <token>" — evaluate the token part.
      const bearer = /^(?:Bearer|Basic)\s+(\S+)$/.exec(value);
      if (bearer) {
        valueOffset += value.length - bearer[1].length;
        value = bearer[1];
      }
      if (!isHighEntropySecretShape(value)) {
        continue;
      }
      const lineStart = text.lastIndexOf("\n", literal.index - 1) + 1;
      const contextBefore = text.slice(
        Math.max(lineStart, literal.index - 120),
        literal.index,
      );
      if (!hasSecretContext(contextBefore)) {
        continue;
      }
      if (
        /(?:\bfrom|\bimport|\brequire|\binclude|@import)\s*\(?\s*$/.test(contextBefore)
      ) {
        continue; // module specifier
      }
      if (
        !add({
          start: valueOffset,
          end: valueOffset + value.length,
          ruleId: "high-entropy-value",
          label: "possible secret",
          severity: "warning",
          message: `SecretGuard: this value looks like a secret or key (${preview(value)}).`,
        })
      ) {
        return sortFindings(findings);
      }
    }
  }

  return sortFindings(findings);
}

function sortFindings(findings: Finding[]): Finding[] {
  return findings.sort((a, b) => a.start - b.start);
}

function isHighEntropySecretShape(rawValue: string): boolean {
  const v = rawValue.trim();
  if (v.length < 20 || /\s/.test(v)) {
    return false;
  }
  if (
    isPlaceholderValue(v) ||
    isPublicKeyValue(v) ||
    isHashValue(v) ||
    isUuidValue(v)
  ) {
    return false;
  }
  if (/^https?:\/\//i.test(v) || /^[./~\\]/.test(v)) {
    return false;
  }
  if (/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(v)) {
    return false;
  }
  // Module specifiers / package names / dotted identifiers.
  if (/^@?[a-z0-9]+(?:[._/-][a-z0-9]+)*$/.test(v)) {
    return false;
  }
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) =>
    re.test(v),
  ).length;
  return classes >= 3 && shannonEntropy(v) >= 4.0;
}
