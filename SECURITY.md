# Security Policy

## Supported versions

Only the latest published version of SecretGuard receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately via GitHub's private vulnerability
reporting for this repository ("Security" tab → "Report a vulnerability"), or
by contacting the maintainer, @khushwant666, through GitHub. Do not open a
public issue, and never include a real secret in a report — use a fabricated,
redacted example.

You can expect an acknowledgement within a few days. Please allow time for a
fix to be published before disclosing publicly.

## Scope notes

SecretGuard runs locally in VS Code, makes no network requests, and collects
no telemetry. Secret values found in your code are shown truncated in
diagnostics and are never transmitted or logged in full. Reports about
detection bypasses (a real secret format that is missed) and false positives
are welcome as regular issues with fabricated examples.
