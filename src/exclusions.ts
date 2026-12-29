/**
 * Path classification for scan exclusions (pure, vscode-free).
 *
 * Three tiers, from measured false-alarm data (real-repo study: data JSON
 * and fixtures dominated false alarms):
 *  - "excluded": never scanned (lockfiles, minified/generated output,
 *    vendored/dependency trees, binary-ish files).
 *  - "soft": only high-confidence provider/connection-string/private-key
 *    rules run; generic/entropy/unquoted heuristics are suppressed
 *    (test fixtures, docs/examples, data files). A real provider-format key
 *    in a fixture still flags; a fixture `password = "hunter2"` does not.
 *  - "normal": everything runs.
 *
 * Users can hard-exclude more paths via `secretguard.excludePatterns`, and
 * can promote soft paths to normal via
 * `secretguard.scanTestFixturesAndDataFiles`.
 */

export type PathTier = "excluded" | "soft" | "normal";

const LOCKFILES = new Set<string>([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "pnpm-lock.yml",
  "bun.lockb",
  "cargo.lock",
  "gemfile.lock",
  "poetry.lock",
  "composer.lock",
  "pipfile.lock",
  "flake.lock",
  "go.sum",
  "packages.lock.json",
]);

const EXCLUDED_SEGMENTS = new Set<string>([
  "node_modules",
  ".git",
  "vendor",
  "dist",
  "build",
  "out",
  "target",
  "coverage",
  ".next",
  ".nuxt",
  ".venv",
  "venv",
  "__pycache__",
  ".tox",
  "bower_components",
  ".terraform",
]);

const SOFT_SEGMENTS = new Set<string>([
  "test",
  "tests",
  "__tests__",
  "spec",
  "specs",
  "fixture",
  "fixtures",
  "__fixtures__",
  "testdata",
  "test-data",
  "mock",
  "mocks",
  "__mocks__",
  "example",
  "examples",
  "sample",
  "samples",
  "docs",
  "doc",
  "e2e",
  "benchmark",
  "benchmarks",
  "snapshots",
  "__snapshots__",
]);

const DATA_EXTENSIONS = new Set<string>([
  ".json",
  ".jsonl",
  ".ndjson",
  ".csv",
  ".tsv",
  ".parquet",
  ".arrow",
  ".feather",
]);

const BINARY_EXTENSIONS = new Set<string>([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".pdf",
  ".zip",
  ".gz",
  ".tar",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".mp3",
  ".mp4",
  ".mov",
  ".wasm",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".class",
  ".jar",
  ".bin",
  ".dat",
]);

/** JSON that is really configuration, not data: generic rules still run. */
const CONFIG_JSON_NAME =
  /(?:^|[._-])(?:config|settings?|secrets?|credentials?|appsettings|env)(?:[._-]|$)/i;

function normalize(filePath: string): string {
  return filePath.replace(/\\/g, "/");
}

function basename(filePath: string): string {
  const parts = normalize(filePath).split("/");
  return parts[parts.length - 1] ?? "";
}

function extension(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot >= 0 ? name.slice(dot).toLowerCase() : "";
}

/**
 * Minimal glob matcher for user exclude patterns: `**` crosses directories,
 * `*` stays within a segment, `?` is one non-separator character. A pattern
 * without a slash matches the basename anywhere.
 */
export function matchesGlob(filePath: string, pattern: string): boolean {
  const path = normalize(filePath);
  const pat = normalize(pattern.trim());
  if (!pat) {
    return false;
  }
  const target = pat.includes("/") ? path : basename(path);
  let regex = "";
  for (let i = 0; i < pat.length; i++) {
    const ch = pat[i];
    if (ch === "*") {
      if (pat[i + 1] === "*") {
        // `**/` or trailing `**`
        if (pat[i + 2] === "/") {
          regex += "(?:.*/)?";
          i += 2;
        } else {
          regex += ".*";
          i += 1;
        }
      } else {
        regex += "[^/]*";
      }
    } else if (ch === "?") {
      regex += "[^/]";
    } else {
      regex += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp(`^${regex}$`, "i").test(target);
}

export function classifyPath(
  filePath: string | undefined,
  userExcludePatterns: readonly string[] = [],
): PathTier {
  if (!filePath) {
    return "normal";
  }
  const path = normalize(filePath);
  const name = basename(path);
  const lowerName = name.toLowerCase();
  const ext = extension(name);
  const segments = path.split("/").map((s) => s.toLowerCase());

  if (userExcludePatterns.some((pattern) => matchesGlob(path, pattern))) {
    return "excluded";
  }
  if (LOCKFILES.has(lowerName) || BINARY_EXTENSIONS.has(ext)) {
    return "excluded";
  }
  if (
    /\.min\.(?:js|css)$/i.test(name) ||
    ext === ".map" ||
    /\.generated\./i.test(name) ||
    /\.g\.dart$/i.test(name) ||
    /_pb2\.py$/i.test(name) ||
    /\.pb\.go$/i.test(name) ||
    /\.snap$/i.test(name)
  ) {
    return "excluded";
  }
  if (segments.some((segment) => EXCLUDED_SEGMENTS.has(segment))) {
    return "excluded";
  }

  if (segments.slice(0, -1).some((segment) => SOFT_SEGMENTS.has(segment))) {
    return "soft";
  }
  if (
    /\.(?:test|spec)\.[a-z]+$/i.test(name) ||
    /_test\.[a-z]+$/i.test(name) ||
    /^test_.*\.py$/i.test(name) ||
    /\.(?:example|sample|template|dist)$/i.test(name) ||
    /^\.env\.(?:example|sample|template)$/i.test(name)
  ) {
    return "soft";
  }
  if (DATA_EXTENSIONS.has(ext)) {
    // config/settings/secrets JSON is configuration, not benchmark data.
    if (ext === ".json" && CONFIG_JSON_NAME.test(name)) {
      return "normal";
    }
    return "soft";
  }
  return "normal";
}

/**
 * Files where bare (unquoted) assignments are a real format: dotenv, YAML
 * (incl. docker-compose), TOML, INI/properties, shell, and Markdown (code
 * fences documenting env setup). Unknown path: treat as config-like so the
 * detector still catches `API_KEY=...` in untitled/plaintext buffers — the
 * pattern is line-anchored and placeholder-filtered.
 */
export function isConfigLikePath(filePath: string | undefined): boolean {
  if (!filePath) {
    return true;
  }
  const name = basename(filePath).toLowerCase();
  if (name === ".env" || name.startsWith(".env.") || name.endsWith(".env")) {
    return true;
  }
  if (/^(?:docker-)?compose.*\.ya?ml$/.test(name)) {
    return true;
  }
  return /\.(?:ya?ml|toml|ini|properties|conf|cfg|sh|bash|zsh|md|markdown|txt|env)$/.test(
    name,
  );
}

/** Glob for vscode.workspace.findFiles excludes (workspace scan). */
export const WORKSPACE_EXCLUDE_GLOB =
  "{**/node_modules/**,**/.git/**,**/vendor/**,**/dist/**,**/build/**,**/out/**,**/target/**,**/coverage/**,**/.next/**,**/.venv/**,**/__pycache__/**,**/*.min.js,**/*.min.css,**/*.map,**/package-lock.json,**/yarn.lock,**/pnpm-lock.yaml,**/Cargo.lock,**/Gemfile.lock,**/poetry.lock,**/composer.lock,**/go.sum}";

export function isBinaryPath(filePath: string): boolean {
  return BINARY_EXTENSIONS.has(extension(basename(filePath)));
}
