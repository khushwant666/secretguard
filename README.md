# SecretGuard

It's way too easy to leave a secret in your code. You paste an API key "just to
test it," an AI assistant inlines a real-looking token, or a password slips into
a config file. Once a secret is committed, it's already compromised — deleting
it later doesn't help, because it lives on in your git history.

SecretGuard watches for hardcoded secrets while you work and flags them before
they ever reach a commit. It scans when you open a file and every time you
save, and it can scan your whole workspace on demand.

## What it catches

**Known credentials** (flagged as errors): AWS keys, GitHub and GitLab tokens,
OpenAI and Anthropic API keys, Stripe secret keys, Google API keys and OAuth
secrets, Slack tokens and webhooks, SendGrid, Twilio, npm tokens, private key
blocks, JWTs, and **passwords inside connection strings** such as
`postgres://user:pass@host/db`.

**Hardcoded values assigned to secret-looking names** (flagged as warnings):
`apiKey`, `password`, `token`, `secret`, `clientSecret`, compound names like
`dbPassword` — quoted in code/JSON, and **unquoted in `.env`, YAML,
docker-compose, TOML/INI and Markdown** (`API_KEY=...`, `password: ...`).

**High-entropy values in secret-like context** (warnings): a long
random-looking literal only flags when secret-like context (`token`, `secret`,
`auth`, `api-key`, an `Authorization: Bearer ...` header, ...) appears just
before it. A random-looking string on its own never flags.

Secret values are always shown truncated (like `sk-a…2f`), so the extension
never prints your full key back at you.

## What it deliberately does not flag

Detection is tuned against measured false alarms on real repositories:

- **Documentation examples** — the AWS docs key, Stripe's example keys, the
  jwt.io sample token, `YOUR_API_KEY`, `<your-key>`, `${VAR}`, `changeme`, and
  other placeholders.
- **Public keys** — Stripe publishable keys (`pk_live_...` / `pk_test_...`),
  PEM/SSH public keys. These are meant to ship in client code.
- **Hashes and identifiers** — SHA/MD5 digests, SRI integrity hashes, bcrypt /
  argon2 password hashes, UUIDs, git SHAs. (A hex string assigned to `apiKey`
  still flags: that can be a real key.)
- **Metadata names** — `tokenTtl`, `passwordLabel`, `apiKeyEnv`, `authType`.
- **Test fixtures, docs/examples and data files** (JSON/CSV/...) are scanned
  with the high-confidence provider rules only, so a fixture
  `password = "hunter2"` and benchmark data stay quiet — while a real
  provider-format key in a fixture still flags. Config-shaped JSON
  (`config.json`, `appsettings.json`, ...) gets full scanning.
- **Lockfiles, minified/generated files, and `node_modules`/`dist`/`vendor`
  trees** are never scanned.

## How to use it

There's nothing to set up. Open any code or config file and SecretGuard scans
it automatically. Findings appear as underlines in the editor and in the
Problems panel (`Ctrl+Shift+M` / `Cmd+Shift+M`).

To scan on demand, open the Command Palette (`Ctrl+Shift+P`) and run:

- **SecretGuard: Scan Current File**
- **SecretGuard: Scan Entire Workspace** — walks the whole workspace (not just
  open files), respecting the exclusions above, and reports a summary: files
  scanned/skipped and findings per file (also in the SecretGuard output
  channel).

### Got a false positive?

Add a comment containing `secretguard-ignore` on the same line and SecretGuard
will skip it:

```js
const sample = "not-a-real-secret-value"; // secretguard-ignore (docs example)
```

## Settings

| Setting                                    | Default        | What it does                                                                                                                                          |
| ------------------------------------------ | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `secretguard.enableOnSave`                 | `true`         | Scan a file automatically when it is saved.                                                                                                           |
| `secretguard.scanGenericAssignments`       | `true`         | Also flag values assigned to secret-looking names (quoted and unquoted) and contextual entropy. Turn off for provider formats only.                   |
| `secretguard.entropyDetection`             | `"contextual"` | `"contextual"` flags high-entropy literals only with secret-like context nearby; `"off"` disables entropy detection. Unqualified literals never flag. |
| `secretguard.scanTestFixturesAndDataFiles` | `false`        | Run generic/entropy detection in test fixtures, docs/examples and data files too (provider rules always run there).                                   |
| `secretguard.excludePatterns`              | `[]`           | Extra glob patterns never scanned, e.g. `["src/generated/**", "*.snap"]`.                                                                             |
| `secretguard.maxFindingsPerFile`           | `100`          | Cap on findings reported per file.                                                                                                                    |
| `secretguard.maxWorkspaceFiles`            | `2000`         | Cap on files examined by the workspace scan.                                                                                                          |

## Development

```bash
npm install
npm run typecheck
npm run lint
npm test        # headless unit tests (pure detector, no VS Code needed)
npm run build
npm run package # build a .vsix locally (does not publish)
```

The detector is pure and vscode-free (`src/detect.ts`, `src/patterns.ts`,
`src/exclusions.ts`); `src/scanner.ts` adapts findings to diagnostics and
`src/extension.ts` owns activation and the workspace scan. See
[CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request, and
[SECURITY.md](./SECURITY.md) for reporting a vulnerability.

## Support

If SecretGuard saved you from a security breach, consider giving it a ⭐ on
[GitHub](https://github.com/khushwant666/secretguard) and a review on the
VS Code Marketplace!

## License

Proprietary — all rights reserved. See [LICENSE](./LICENSE).
