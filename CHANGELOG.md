# Changelog

All notable changes to SecretGuard are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

Prepared locally; not yet published. Detection retuned from measured
real-repository false alarms (entropy rule caused 98.8% of them; data JSON
and fixtures dominated the rest) and missed-secret cases.

### Added

- Connection-string password detection (`postgres://user:pass@host`, MySQL,
  MongoDB, Redis, AMQP, MSSQL, and similar), placeholder-filtered.
- Unquoted assignment detection in `.env`, YAML/docker-compose, TOML/INI,
  shell, and Markdown (`API_KEY=...`, `password: ...`).
- Quoted generic assignments now also match JSON (`"apiKey": "..."`) and
  hyphenated YAML keys.
- Documentation-example allowlist (AWS docs key, Stripe example keys, jwt.io
  sample, `EXAMPLE`-marked credentials), applied to every rule.
- Public-key exclusion: Stripe `pk_live`/`pk_test`, PEM/SSH public keys.
- Hash/identifier exclusion for entropy detection: hex digests, SRI hashes,
  bcrypt/argon2 hashes, UUIDs.
- Path tiers: lockfiles, minified/generated files, and dependency/build trees
  are never scanned; test fixtures, docs/examples, and data files get
  provider-rules-only scanning by default (config-shaped JSON keeps full
  scanning). Overrides: `secretguard.excludePatterns` and
  `secretguard.scanTestFixturesAndDataFiles`.
- Workspace scan now walks the whole workspace with excludes, a file cap
  (`secretguard.maxWorkspaceFiles`), a per-file finding cap
  (`secretguard.maxFindingsPerFile`), progress/cancellation, and a summary.
- Settings: `secretguard.entropyDetection` (`contextual`/`off`),
  `secretguard.scanTestFixturesAndDataFiles`, `secretguard.excludePatterns`,
  `secretguard.maxFindingsPerFile`, `secretguard.maxWorkspaceFiles`.
  Open files re-scan when settings change.
- Headless unit tests (`npm test`), ESLint + Prettier, CI on Node 20/22,
  CONTRIBUTING/SECURITY docs. Detector split into pure, vscode-free modules
  (`src/detect.ts`, `src/patterns.ts`, `src/exclusions.ts`).

### Changed

- Entropy detection is context-qualified: a high-entropy literal flags only
  with secret-like context nearby (token/secret/auth/api-key/Authorization).
  Unqualified literals never flag.
- Generic-assignment values that are URLs, emails, paths, filenames, env-var
  names, UI sentences, or password hashes no longer flag; metadata key names
  (`tokenTtl`, `passwordLabel`, `apiKeyEnv`, ...) no longer flag.
- The vendored detector implements the same fixes as the shared
  `@khushwant.r/secret-detect` 0.2.0 core. The extension does not depend on
  that package yet because 0.2.0 was prepared but unpublished when this
  release was prepared (npm latest was still 0.1.1; depending on `^0.2.0`
  would break installs); switch to the dependency
  and delete the vendored copy once 0.2.0 is on npm. See the sync note in
  `src/patterns.ts`.

## [0.0.4] - 2026

- Stop flagging import paths / module specifiers.

## [0.0.3] - 2026

- Simpler diagnostics; broader secret detection.

## [0.0.2] - 2026

- README rewritten for users.
