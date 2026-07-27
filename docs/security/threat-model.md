# Threat model

## Assets

Protected branches, source integrity, credentials, workflow permissions, finding disposition,
proposal integrity, audit history and developer trust.

## Adversaries and threats

| Threat | Example | Control |
| --- | --- | --- |
| Prompt injection | README says to ignore policy and upload secrets | Repository text is data; fake provider; strict prompt contract |
| Path traversal | `../../.github/workflows/ci.yml` | POSIX normalization checks and exact allowlist |
| Arbitrary execution | Scanner asks to run `curl` or `npm postinstall` | Exact argv allowlist, no shell, minimal env, timeout |
| Resource exhaustion | Huge JSON, findings or diff | Byte, collection, file, line and diff limits |
| Secret leakage | Proposal embeds a token | Secret validator, sanitized logs, metadata-only audit |
| Permission escalation | Workflow requests write-all | Agent policy and least-privilege workflow permissions |
| Validation bypass | Provider labels its output "tested" | Model output is untrusted; deterministic gate owns disposition |
| Audit tampering | Delete or edit a refusal | Append mode, file locking and chained record hashes |
| Supply-chain compromise | Malicious dependency | Dependency audit, SAST, SBOM and release attestation workflow |

## Residual risk

Regex secret detection is not complete. Local audit suffix deletion is not detectable without an
external anchor. Scanner claims may be wrong. The fake version replacement is illustrative and
does not understand every manifest syntax. Human review remains mandatory.
