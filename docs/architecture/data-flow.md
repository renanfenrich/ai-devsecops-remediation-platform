# Data-flow diagram

```mermaid
sequenceDiagram
  actor Human
  participant CLI
  participant Collector
  participant Policy
  participant FakeAI as Deterministic fake provider
  participant Validator
  participant Preview
  participant Audit

  Human->>CLI: report, source, repository, exact editable files
  CLI->>Collector: bounded bytes
  Collector-->>CLI: NormalizedFinding v1 or refusal
  CLI->>Policy: normalized findings
  Policy-->>CLI: approved / manual review / rejected
  CLI->>FakeAI: approved remediation plans only
  FakeAI-->>CLI: structured untrusted proposal
  CLI->>Validator: proposal + allowlist + limits
  alt every validator passes
    Validator-->>Preview: validated metadata and rendered diffs
    Preview-->>Human: draft PR payload
  else a validator fails
    Validator-->>Human: refusal, no PR payload
  end
  CLI->>Audit: hashes, decisions, validators, disposition
```

No full source file, secret or production credential enters the audit record. The runtime has no
outbound HTTP client. The preview is data printed locally, not a GitHub operation.
