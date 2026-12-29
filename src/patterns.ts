/**
 * Secret detection rule definitions (pure, vscode-free).
 *
 * SYNC NOTE: this is the vendored detector. The shared core
 * `@khushwant.r/secret-detect` 0.2.0 was prepared in parallel but not yet
 * published when 0.1.0 of this extension was prepared (npm latest was still
 * the pre-fix 0.1.1), so depending on `^0.2.0` would have broken
 * installs/CI. The rules below implement the same fixes as the core
 * 0.2.0 line (context-qualified entropy, docs-example allowlist,
 * connection-string and unquoted-assignment detection, public-key/hash
 * exclusions). Once secret-detect 0.2.0 is published, replace this module
 * with a dependency on it and delete the vendored copy — do not let the two
 * drift. See CHANGELOG.md.
 */

export type SecretSeverity = "error" | "warning";

export interface SecretRule {
  id: string;
  label: string;
  severity: SecretSeverity;
  /** Global ('g') regex. `valueGroup` (default 1) is the secret value used
   *  for allowlist/placeholder checks and for the diagnostic range. */
  regex: RegExp;
  valueGroup?: number;
}

/**
 * Known provider credential formats. High-signal: a match is almost
 * certainly a real secret, so these are errors (JWT is a warning: tokens in
 * code are often expired samples, but still worth surfacing).
 */
export const PROVIDER_RULES: SecretRule[] = [
  {
    id: "aws-access-key-id",
    label: "AWS Access Key ID",
    severity: "error",
    regex: /\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16})\b/g,
  },
  {
    id: "github-token",
    label: "GitHub token",
    severity: "error",
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b/g,
  },
  {
    id: "github-fine-grained-token",
    label: "GitHub fine-grained token",
    severity: "error",
    regex: /\b(github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  {
    id: "gitlab-token",
    label: "GitLab personal access token",
    severity: "error",
    regex: /\b(glpat-[A-Za-z0-9_-]{20})\b/g,
  },
  {
    id: "anthropic-key",
    label: "Anthropic API key",
    severity: "error",
    regex: /\b(sk-ant-[A-Za-z0-9_-]{20,})\b/g,
  },
  {
    id: "openai-key",
    label: "OpenAI API key",
    severity: "error",
    regex: /\b(sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,})\b/g,
  },
  {
    // Secret/restricted keys only. Publishable keys (pk_live/pk_test) are
    // public by design and must never flag — see isPublicKeyValue.
    id: "stripe-secret-key",
    label: "Stripe secret key",
    severity: "error",
    regex: /\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b/g,
  },
  {
    id: "google-api-key",
    label: "Google API key",
    severity: "error",
    regex: /\b(AIza[A-Za-z0-9_-]{35})\b/g,
  },
  {
    id: "slack-token",
    label: "Slack token",
    severity: "error",
    regex: /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/g,
  },
  {
    id: "slack-webhook",
    label: "Slack incoming webhook URL",
    severity: "error",
    regex:
      /(https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+)/g,
  },
  {
    id: "sendgrid-key",
    label: "SendGrid API key",
    severity: "error",
    regex: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g,
  },
  {
    id: "twilio-api-key",
    label: "Twilio API key SID",
    severity: "error",
    regex: /\b(SK[0-9a-fA-F]{32})\b/g,
  },
  {
    id: "npm-token",
    label: "npm access token",
    severity: "error",
    regex: /\b(npm_[A-Za-z0-9]{36})\b/g,
  },
  {
    id: "jwt",
    label: "JSON Web Token (JWT)",
    severity: "warning",
    regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
  },
  {
    id: "private-key-block",
    label: "Private key block",
    severity: "error",
    regex: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)/g,
  },
  {
    id: "google-oauth-secret",
    label: "Google OAuth client secret",
    severity: "error",
    regex: /\b(GOCSPX-[A-Za-z0-9_-]{20,})\b/g,
  },
  {
    // postgres://user:pass@host and friends. Group 2 is the password; the
    // diagnostic covers the password only, never echoing the whole URL.
    // Placeholder passwords (password, changeme, ${VAR}, <...>) are filtered
    // by isPlaceholderValue in the detector.
    id: "connection-string-password",
    label: "password in a connection string",
    severity: "error",
    regex:
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|cockroachdb|ftp|ldap):\/\/([^:\s/@'"]+):([^@\s/'"]+)@/gi,
    valueGroup: 2,
  },
];

/** Secret-looking name fragment, shared by the assignment patterns. */
const SECRET_NAME =
  "[A-Za-z0-9_.$-]*(?:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|passphrase|private[_-]?key|access[_-]?key|credential|token|pwd)[A-Za-z0-9_.$-]*";

/**
 * Quoted assignment to a secret-looking name: `apiKey = "..."`,
 * `"apiKey": "..."` (JSON), `db-password: '...'` (YAML). The keyword may sit
 * inside a compound identifier (snowflakeSecret, dbPassword, myApiKey).
 * Captures: group 1 = key name, group 2 = quoted value.
 */
export const GENERIC_ASSIGNMENT_REGEX = new RegExp(
  `(?:^|[^A-Za-z0-9_$])["']?(${SECRET_NAME})["']?\\s*[:=]\\s*['"]([^'"\\n]{4,})['"]`,
  "gi",
);

/**
 * Unquoted assignment, for config formats where values are bare:
 * `.env` (`API_KEY=abc123`), YAML/compose (`password: hunter2value`,
 * `- POSTGRES_PASSWORD=abc123`), TOML/INI/properties, shell `export X=...`,
 * and Markdown code fences showing the same. Only applied to config/markdown
 * files (see exclusions.isConfigLikePath) so code like `token = someVar`
 * or `password: string` is never matched. Anchored to line start (allowing
 * list markers / export). Captures: group 1 = key, group 2 = bare value.
 */
export const UNQUOTED_ASSIGNMENT_REGEX = new RegExp(
  `^[ \\t]*(?:[-*][ \\t]+)?(?:export[ \\t]+)?["']?(${SECRET_NAME})["']?[ \\t]*[:=][ \\t]*([^\\s#'"\`,;\\[\\]{}()]{4,})`,
  "gim",
);

/**
 * Well-known documentation example credentials. These appear verbatim in
 * provider docs/tutorials and are not secrets. Compared exactly, plus the
 * substring rules in isAllowlistedValue.
 */
const ALLOWLISTED_VALUES = new Set<string>([
  // AWS documentation example key pair.
  "AKIAIOSFODNN7EXAMPLE",
  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  // Stripe documentation example keys.
  "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc",
  "pk_test_TYooMQauvdEDq54NiTphI7jx",
  // jwt.io sample tokens (current and older sub-only variant).
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpobiBEb2UiLCJpYXQiOjE1MTYyMzkwMjJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
]);

/**
 * True for documentation examples / obvious non-secrets that must never flag,
 * even when they match a provider format. Applied to every rule.
 */
export function isAllowlistedValue(rawValue: string): boolean {
  const value = rawValue.trim();
  if (ALLOWLISTED_VALUES.has(value)) {
    return true;
  }
  const lower = value.toLowerCase();
  // "EXAMPLE" embedded in a credential-shaped string is the providers' own
  // convention for docs keys (AKIA...EXAMPLE, ...EXAMPLEKEY).
  if (lower.includes("example")) {
    return true;
  }
  if (
    lower.includes("placeholder") ||
    lower.includes("your-") ||
    lower.includes("your_") ||
    lower.includes("insert-") ||
    lower.includes("replace-") ||
    lower.includes("replace_")
  ) {
    return true;
  }
  // Masked runs: xxxxxxxx, ********, T00000000/B00000000/XXXX... webhooks.
  if (/x{6,}/i.test(value) || /\*{4,}/.test(value)) {
    return true;
  }
  return false;
}

/**
 * Public keys are meant to ship in client code: Stripe publishable keys,
 * PEM public keys, SSH public keys, age recipients. Never flag them.
 */
export function isPublicKeyValue(rawValue: string): boolean {
  const value = rawValue.trim();
  return (
    /^pk_(?:live|test)_/.test(value) ||
    value.includes("BEGIN PUBLIC KEY") ||
    /^(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-\S+|sk-ssh-ed25519@openssh\.com)\s/.test(
      value,
    ) ||
    /^age1[0-9a-z]{50,}$/.test(value)
  );
}

/**
 * Hash/checksum-shaped values: hex digests, SRI integrity hashes, password
 * hashes (bcrypt/argon2/scrypt), git SHAs. A hash is not a usable secret.
 * Note the detector only applies this to entropy/generic findings where the
 * name does not itself say "secret" — a hex string assigned to `apiKey` can
 * be a real key and still flags.
 */
export function isHashValue(rawValue: string): boolean {
  const value = rawValue.trim();
  return (
    /^[0-9a-f]{32}$/i.test(value) || // MD5
    /^[0-9a-f]{40}$/i.test(value) || // SHA-1 / git SHA
    /^[0-9a-f]{56}$/i.test(value) || // SHA-224
    /^[0-9a-f]{64}$/i.test(value) || // SHA-256
    /^[0-9a-f]{96}$/i.test(value) || // SHA-384
    /^[0-9a-f]{128}$/i.test(value) || // SHA-512
    /^sha(?:256|384|512)-[A-Za-z0-9+/=]+$/.test(value) || // SRI
    /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(value) || // bcrypt
    /^\$argon2(?:i|id|d)\$/.test(value) ||
    /^\$(?:scrypt|pbkdf2)/.test(value)
  );
}

export function isUuidValue(rawValue: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
    rawValue.trim(),
  );
}

const PLACEHOLDER_VALUES = new Set<string>([
  "your_api_key",
  "your-api-key",
  "yourapikey",
  "your_api_key_here",
  "your_secret",
  "your_token",
  "your_password",
  "api_key",
  "apikey",
  "secret",
  "token",
  "password",
  "passwd",
  "pass",
  "changeme",
  "change_me",
  "change-me",
  "example",
  "test",
  "todo",
  "tbd",
  "none",
  "null",
  "undefined",
  "true",
  "false",
  "xxx",
  "xxxx",
  "xxxxxxxx",
  "placeholder",
  "redacted",
  "dummy",
  "sample",
  "foo",
  "bar",
  "foobar",
  "bearer",
  "basic",
  "oauth",
  "default",
  "admin",
  "root",
  "user",
  "username",
  "letmein",
  // Weak fixture/demo passwords: flagging these is noise, and they are not
  // usable credentials. Strong fixture secrets still flag via provider rules.
  "password123",
  "password1",
  "testpass",
  "test1234",
  "admin123",
  "secret123",
]);

/**
 * True if the value is a placeholder / template / reference rather than a
 * literal secret. Used for generic, unquoted and connection-string findings.
 */
export function isPlaceholderValue(rawValue: string): boolean {
  const value = rawValue.trim();
  if (value.length === 0) {
    return true;
  }
  const lower = value.toLowerCase();
  if (PLACEHOLDER_VALUES.has(lower)) {
    return true;
  }
  if (isAllowlistedValue(value) || isPublicKeyValue(value)) {
    return true;
  }
  // Templated / interpolated: <your-key>, ${VAR}, {{VAR}}, %(VAR)s, $VAR, %VAR%.
  if (
    /^[<{[(]/.test(value) ||
    value.includes("${") ||
    value.includes("{{") ||
    value.includes("%(") ||
    /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(value) ||
    /^%[A-Za-z_][A-Za-z0-9_]*%$/.test(value)
  ) {
    return true;
  }
  // Environment-variable references rather than literal secrets.
  if (
    /process\.env|os\.environ|os\.getenv|getenv|ENV\[|import\.meta\.env/.test(value)
  ) {
    return true;
  }
  // All-same-character masks (********, xxxxxxxx, 00000000).
  if (/^(.)\1{4,}$/.test(value)) {
    return true;
  }
  // Test/demo-labelled values (test-key-123, demo_token, sample-secret).
  if (/^(test|demo|sample|example|dummy|fake)[-_]/i.test(lower)) {
    return true;
  }
  // Placeholder-ish phrasing.
  if (/^(your|my|the|some|insert|put|add|enter|replace|change)[ _-]/i.test(lower)) {
    return true;
  }
  // Example / local URLs only (a real credential inside a URL is caught by
  // the connection-string rule, which checks the password separately).
  if (/^https?:\/\/(localhost|example\.(com|org|net)|127\.0\.0\.1)/.test(lower)) {
    return true;
  }
  return false;
}

/**
 * Key names that contain a secret keyword but describe metadata about a
 * secret, not the secret itself: tokenTtl, passwordLabel, apiKeyEnv,
 * secretName, authType, tokenLength, ... Generic/unquoted findings for
 * these names are suppressed.
 */
const NON_SECRET_KEY_SUFFIX =
  /(?:ttl|expiry|expiration|expires|timeout|length|size|count|label|text|message|placeholder|hint|title|description|field|input|type|header|name|env|var|path|file|url|uri|endpoint|enabled|required|policy|strength|min|max|format|pattern|regex|algorithm|algo|version|id|keyid)$/i;

export function isNonSecretKeyName(keyName: string): boolean {
  // Strip separators so api_key_ttl / api-key-ttl are seen as ...ttl.
  const squashed = keyName.replace(/[_.$-]/g, "");
  return NON_SECRET_KEY_SUFFIX.test(squashed);
}

/** True when nearby text qualifies an entropy-only finding as secret-like. */
// Compound identifiers count (authToken, sendAuth, apiKey); a following
// lowercase letter does not (author, tokenizer, secretary).
const SECRET_CONTEXT =
  /(?:api[_-]?key|secret|token|password|passwd|credential|auth|bearer|private[_-]?key|access[_-]?key|authorization)(?![a-z])/i;

export function hasSecretContext(textBefore: string): boolean {
  return SECRET_CONTEXT.test(textBefore);
}
