# SecretGuard — Catch Hardcoded Secrets & API Keys

SecretGuard is a VS Code extension that flags **hardcoded API keys, tokens,
private keys, and other secrets** in your code before they get committed — the
kind of thing that quick copy-paste and AI assistants routinely leave behind.

## Why this exists

Secrets end up in source code constantly: a key pasted "just to test it," an
example from docs, or AI-generated code that inlines a real-looking credential.
Once a secret is committed, it's effectively compromised — even if you delete it
later, it lives in git history. SecretGuard catches these **as you type and
save**, so they never reach a commit.

It checks your code **from outside** any AI's context — the AI that wrote the
snippet can't reliably police its own output, but a static scan over the final
file can.

## What it detects

**Known provider credentials (reported as errors):**

- AWS Access Key IDs
- GitHub tokens (classic `ghp_…`/`gho_…` and fine-grained `github_pat_…`)
- GitLab personal access tokens
- OpenAI (`sk-…`, `sk-proj-…`) and Anthropic (`sk-ant-…`) API keys
- Stripe secret/restricted keys (`sk_live_…`, `rk_live_…`)
- Google API keys (`AIza…`) and OAuth client secrets (`GOCSPX-…`)
- Slack tokens & incoming webhook URLs
- SendGrid, Twilio, npm tokens
- Private key blocks (`-----BEGIN … PRIVATE KEY-----`)
- JSON Web Tokens (JWT) — reported as a warning

**Generic secret assignments (reported as warnings):**

Assignments like `apiKey = "…"`, `password: "…"`, `clientSecret = "…"` are
flagged **aggressively** — *any* hardcoded value assigned to a secret-looking
name is reported (including weak ones like `password = "password123"`), because
credentials simply don't belong in source. The only things skipped are obvious
**placeholders** (`YOUR_API_KEY`, `process.env.X`, `<your-key>`, masks like
`********`, etc.). Entropy is shown as extra context but is **not** used to hide
findings — the philosophy is "flag anything that might be a secret, and let the
developer dismiss false positives" via `secretguard-ignore`.

Findings appear as squiggles (source: `SecretGuard`) in the editor and the
Problems panel. Secret values are **truncated** in messages (e.g. `sk-a…2f`) so
the extension never echoes the full secret back.

## How to use (after installing)

It runs automatically:

- **On open** — existing files are scanned immediately.
- **On save** — re-scanned (toggle with `secretguard.enableOnSave`).

Or run it manually from the Command Palette (`Ctrl+Shift+P`):

- **SecretGuard: Scan Current File**
- **SecretGuard: Scan Entire Workspace**

### Ignoring a false positive

Add an inline comment containing `secretguard-ignore` on the same line:

```js
const sample = "AKIAIOSFODNN7EXAMPLE"; // secretguard-ignore (docs example)
```

## Settings

- `secretguard.enableOnSave` (boolean, default `true`) — auto-scan on save.
- `secretguard.scanGenericAssignments` (boolean, default `true`) — in addition to
  known provider patterns, aggressively flag any hardcoded value assigned to a
  secret-looking name. Turn this off if you only want high-confidence provider
  credentials flagged.

## Running locally (F5)

1. `npm install`
2. Press **F5** to compile and launch an Extension Development Host with
   SecretGuard loaded.
3. Open a file and paste a fake key to see the squiggle.

## Packaging & publishing

```bash
npm install -g @vscode/vsce
vsce package         # builds a .vsix
vsce publish         # publishes to the Marketplace (requires publisher + PAT)
```

## Author

Created and maintained by **Khushwant R.**

## License

**Proprietary — All Rights Reserved.** The source is published for transparency
and evaluation only. You may view it and use the official extension from the
Marketplace, but you may **not** copy, modify, redistribute, or republish it.
See the [LICENSE](./LICENSE) file for full terms.

## Limitations (v1)

- Detection is pattern/entropy based; it can miss novel secret formats and may
  occasionally flag a high-entropy non-secret. Tune `entropyThreshold` or use
  `secretguard-ignore` as needed.
- It scans open documents and on save; it does not (yet) do a background crawl of
  every file on disk or scan git history.
