# Contributing to SecretGuard

Thanks for your interest. Bug reports, false-positive/false-negative reports
(with a minimal, **redacted** example — never paste a real secret), and pull
requests are welcome.

## Licence note (please read first)

SecretGuard is **proprietary** software (see [LICENSE](./LICENSE)): the source
is publicly viewable for transparency and evaluation, but it is not open
source, and the licence does not grant rights to copy, modify, or redistribute
it. That sits in tension with accepting outside pull requests. By opening a
pull request you agree that your contribution may be incorporated into
SecretGuard under the project's proprietary licence, with no additional rights
granted back. If you are not comfortable with that, please open an issue
describing the problem instead of sending code. The maintainer may revisit
this licence position in future; until then, this note is the deal.

## Who merges

Anyone may open a pull request. Only the maintainer, **@khushwant666**,
reviews and merges (see [.github/CODEOWNERS](./.github/CODEOWNERS)). Please
keep changes focused: one fix or feature per PR.

## Development setup

```bash
npm install
npm run typecheck   # tsc --noEmit
npm run lint        # eslint
npm run format:check
npm test            # build + headless unit tests (node:test)
npm run build       # compile to out/
```

To try the extension, open this folder in VS Code and press `F5`
(Extension Development Host).

## Ground rules for detection changes

Detection changes are judged on measured false alarms vs. missed secrets, not
on intuition:

- Every new/changed rule needs regression tests in `test/` for both sides:
  a real-shaped secret that must flag, and the nearest look-alike that must
  not (docs example, fixture, hash, public key, placeholder...).
- All credential-shaped strings in tests/issues must be fabricated.
- The detector (`src/detect.ts`, `src/patterns.ts`, `src/exclusions.ts`) must
  stay vscode-free so it remains headlessly testable.
- Findings must never echo a full secret value in a message or log.
- No new runtime dependencies without maintainer approval; the extension
  currently ships with zero.

## Reporting security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](./SECURITY.md).
