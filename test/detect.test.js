"use strict";
/**
 * Regression tests for the measured failures (real-repo study + E1/E2):
 * entropy false alarms, data/fixture noise, docs examples, pk_live, hashes,
 * missed connection strings and unquoted assignments. All credential-shaped
 * strings below are fabricated for tests.
 */
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { detectSecrets } = require("../out/detect");
const { classifyPath, matchesGlob, isConfigLikePath } = require("../out/exclusions");

const rules = (text, options) => detectSecrets(text, options).map((f) => f.ruleId);
const HIGH_ENTROPY = "aB3xY9kLmN8pQrStUvWxYz12";

// ---------- false alarms that must pass ----------

test("unqualified high-entropy literal does not flag (98.8% FP source)", () => {
  assert.deepEqual(rules(`const x = "${HIGH_ENTROPY}";`), []);
  assert.deepEqual(
    rules(
      `const label = "${HIGH_ENTROPY}"; const id = "550e8400-e29b-41d4-a716-446655440000";`,
    ),
    [],
  );
});

test("data JSON: generic/entropy suppressed, provider still flags", () => {
  const data = JSON.stringify({
    token: HIGH_ENTROPY,
    password: "hunter2value",
    values: [HIGH_ENTROPY, "Zk8mQ2wErTyUiOpAsDfGhJkL"],
  });
  assert.deepEqual(rules(data, { filePath: "data/benchmark.json" }), []);
  const withKey = JSON.stringify({ k: "AKIAZZZZZZZZZZZZZZZZ" });
  assert.deepEqual(rules(withKey, { filePath: "data/benchmark.json" }), [
    "aws-access-key-id",
  ]);
});

test("fixture password passes; override setting re-enables generic scan", () => {
  const text = `const password = "hunter2value";`;
  assert.deepEqual(rules(text, { filePath: "test/fixtures/users.ts" }), []);
  assert.deepEqual(rules(text, { filePath: "src/users.test.ts" }), []);
  assert.deepEqual(
    rules(text, {
      filePath: "test/fixtures/users.ts",
      scanTestFixturesAndDataFiles: true,
    }),
    ["generic-assignment"],
  );
});

test("docs examples pass (AWS, Stripe, jwt.io, placeholders)", () => {
  const docs = [
    `aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"`,
    `const k = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc";`,
    `const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpobiBEb2UiLCJpYXQiOjE1MTYyMzkwMjJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";`,
    `apiKey = "YOUR_API_KEY_HERE"`,
    `password = "<your-password>"`,
    `const secret = process.env.MY_SECRET;`,
  ].join("\n");
  assert.deepEqual(rules(docs, { filePath: "README.md" }), []);
});

test("pk_live / pk_test publishable keys pass everywhere", () => {
  const text = `const stripeKey = "pk_live_51H7examplePublishableKey0000";\nconst apiKey = "pk_test_TYooMQauvdEDq54NiTphI7jx";`;
  // Note: first value contains "example" too; use a non-example shape as well.
  assert.deepEqual(rules(text), []);
  assert.deepEqual(rules(`const apiKey = "pk_live_51H7qK2eZvKYlo2C9aB3xY9kL";`), []);
});

test("hashes, SRI, bcrypt and UUIDs pass in non-secret context", () => {
  const text = [
    `const checksum = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";`,
    `const integrity = "sha384-OLBgp1GsljhM2TJ+sbHjaiH9txEUvgdDTAzHax2P24donTt6/529l+9Ua0vFImLlb";`,
    `const passwordHash = "$2b$12$LJ3m4y9cLYpQapfLpJkrQOeHkLmNoPqRsTuVwXyZ0123456789abc";`,
    `const commit = "da39a3ee5e6b4b0d3255bfef95601890afd80709";`,
  ].join("\n");
  assert.deepEqual(rules(text), []);
});

test("metadata key names pass (ttl/label/env/type)", () => {
  const text = [
    `const tokenTtl = "3600seconds";`,
    `const passwordLabel = "Enter your password";`,
    `const apiKeyEnv = "MY_API_TOKEN";`,
    `const authType = "oauth2-flow";`,
  ].join("\n");
  assert.deepEqual(rules(text), []);
});

test("lockfiles, minified, node_modules and generated files are excluded", () => {
  const secret = `const k = "AKIAZZZZZZZZZZZZZZZZ";`;
  for (const filePath of [
    "package-lock.json",
    "yarn.lock",
    "src/app.min.js",
    "node_modules/pkg/index.js",
    "dist/bundle.js",
    "src/types.generated.ts",
  ]) {
    assert.deepEqual(rules(secret, { filePath }), [], filePath);
  }
  assert.deepEqual(
    rules(secret, { filePath: "src/app.ts", excludePatterns: ["src/**"] }),
    [],
  );
});

test("secretguard-ignore silences a line", () => {
  assert.deepEqual(
    rules(`const apiKey = "realLookingValue123"; // secretguard-ignore`),
    [],
  );
});

// ---------- real secrets that must be caught ----------

test("provider formats are caught", () => {
  const cases = [
    [`const k = "AKIAZZZZZZZZZZZZZZZZ";`, "aws-access-key-id"],
    [`const k = "ghp_${"A1b2C3d4".repeat(4)}E5f6";`, "github-token"],
    [`const k = "sk-ant-api03-${"aB3xY9kL".repeat(4)}";`, "anthropic-key"],
    [`const k = "sk-proj-${"aB3xY9kL".repeat(4)}";`, "openai-key"],
    [`const k = "sk_live_51H7qK2eZvKYlo2C9aB3xY";`, "stripe-secret-key"],
    [`const k = "AIza${"aB3xY9kL-_".repeat(3)}aB3xY";`, "google-api-key"],
    [`const k = "xoxb-123456789012-abcdefghijkl";`, "slack-token"],
    [`const k = "npm_${"aB3xY9kL".repeat(4)}M9n8";`, "npm-token"],
    [`-----BEGIN RSA PRIVATE KEY-----`, "private-key-block"],
    [`const k = "GOCSPX-${"aB3xY9kL".repeat(3)}";`, "google-oauth-secret"],
  ];
  for (const [text, ruleId] of cases) {
    assert.ok(rules(text).includes(ruleId), `${ruleId}: ${rules(text)}`);
  }
});

test("connection-string passwords are caught; placeholders pass", () => {
  assert.deepEqual(
    rules(`const url = "postgres://app:S3cretPass99@db.internal:5432/prod";`),
    ["connection-string-password"],
  );
  assert.deepEqual(
    rules(`DATABASE_URL=mongodb+srv://admin:Hunter2Pass@cluster.example.net/db`, {
      filePath: ".env",
    }),
    ["connection-string-password"],
  );
  assert.deepEqual(
    rules(`const url = "postgres://user:password@localhost:5432/dev";`),
    [],
  );
  assert.deepEqual(
    rules("const url = `postgres://user:${DB_PASS}@localhost/dev`;"),
    [],
  );
});

test("unquoted assignments in .env / YAML / compose / Markdown are caught", () => {
  assert.deepEqual(rules(`API_KEY=abc123XYZ789\nPORT=3000`, { filePath: ".env" }), [
    "unquoted-assignment",
  ]);
  assert.deepEqual(
    rules(`database:\n  password: hunter2value\n  host: localhost`, {
      filePath: "config.yaml",
    }),
    ["unquoted-assignment"],
  );
  assert.deepEqual(
    rules(
      `services:\n  db:\n    environment:\n      - POSTGRES_PASSWORD=S3cretPass99`,
      {
        filePath: "docker-compose.yml",
      },
    ),
    ["unquoted-assignment"],
  );
  assert.deepEqual(
    rules("```bash\nexport SERVICE_API_KEY=abc123XYZ789qwerty\n```", {
      filePath: "README.md",
    }),
    ["unquoted-assignment"],
  );
  // Env references and placeholders in the same formats pass.
  assert.deepEqual(
    rules(`API_KEY=\${MY_API_KEY}\nDB_PASSWORD=changeme`, { filePath: ".env" }),
    [],
  );
  assert.deepEqual(rules(`password: \${DB_PASSWORD}`, { filePath: "config.yaml" }), []);
});

test("unquoted pattern does not run on code files", () => {
  assert.deepEqual(rules(`token = someVariableValue`, { filePath: "src/app.ts" }), []);
  assert.deepEqual(rules(`password: string`, { filePath: "src/types.ts" }), []);
});

test("quoted generic assignments, incl. JSON and compound names", () => {
  assert.deepEqual(rules(`const dbPassword = "hunter2value";`), ["generic-assignment"]);
  assert.deepEqual(rules(`{ "apiKey": "abc123XYZ789" }`, { filePath: "config.json" }), [
    "generic-assignment",
  ]);
  // Hex value assigned to a secret name can be a real key: still flags.
  assert.deepEqual(
    rules(
      `const apiKey = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";`,
    ),
    ["generic-assignment"],
  );
});

test("context-qualified entropy catches secret-context literals only", () => {
  assert.deepEqual(rules(`sendAuth("${HIGH_ENTROPY}");`), ["high-entropy-value"]);
  assert.deepEqual(rules(`headers = { Authorization: "Bearer ${HIGH_ENTROPY}" };`), [
    "high-entropy-value",
  ]);
  assert.deepEqual(
    rules(`sendAuth("${HIGH_ENTROPY}");`, { entropyDetection: "off" }),
    [],
  );
});

test("scanGenericAssignments=false leaves provider rules only", () => {
  const text = `const password = "hunter2value";\nconst k = "AKIAZZZZZZZZZZZZZZZZ";`;
  assert.deepEqual(rules(text, { scanGenericAssignments: false }), [
    "aws-access-key-id",
  ]);
});

test("per-file finding cap is honoured", () => {
  const text = Array.from(
    { length: 20 },
    (_, i) => `const apiKey${i} = "valueNumber${i}xyz";`,
  ).join("\n");
  assert.equal(detectSecrets(text, { maxFindingsPerFile: 5 }).length, 5);
});

test("findings never echo the full secret", () => {
  const [finding] = detectSecrets(`const apiKey = "supersecretvalue123";`);
  assert.ok(!finding.message.includes("supersecretvalue123"));
});

// ---------- path classification ----------

test("classifyPath tiers", () => {
  assert.equal(classifyPath("src/app.ts"), "normal");
  assert.equal(classifyPath("config.json"), "normal");
  assert.equal(classifyPath("data/results.json"), "soft");
  assert.equal(classifyPath("tests/app.test.ts"), "soft");
  assert.equal(classifyPath(".env.example"), "soft");
  assert.equal(classifyPath("package-lock.json"), "excluded");
  assert.equal(classifyPath(undefined), "normal");
});

test("matchesGlob and isConfigLikePath", () => {
  assert.ok(matchesGlob("src/generated/api.ts", "src/generated/**"));
  assert.ok(matchesGlob("a/b/c.lock", "*.lock"));
  assert.ok(!matchesGlob("src/app.ts", "src/generated/**"));
  assert.ok(isConfigLikePath(".env.production"));
  assert.ok(isConfigLikePath("docker-compose.yml"));
  assert.ok(!isConfigLikePath("src/app.ts"));
});
