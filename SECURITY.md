# Security policy

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability or include secrets, private scanner
reports or affected repository content in a report. Use GitHub's private vulnerability reporting
feature for this repository. Include the affected version, reproduction with synthetic data,
impact and any suggested mitigation.

The maintainer will acknowledge a report when practical, coordinate validation and publish a
fix or advisory after impact is understood. No bounty or response-time guarantee is offered.

## Supported versions

Until the first release, only the latest commit on `develop` is supported. Security fixes are
developed in a private or minimally disclosed branch and flow through review; they are never
merged or deployed by the remediation platform.

## Scope

Especially relevant reports include trust-boundary bypass, path traversal, allowlist bypass,
arbitrary command execution, secret leakage, audit-chain corruption and a way to produce a PR
preview after failed validation. Findings that require real private data should be minimized and
redacted.
