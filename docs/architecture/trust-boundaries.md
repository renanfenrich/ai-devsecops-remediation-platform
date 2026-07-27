# Trust-boundary diagram

```mermaid
flowchart LR
  U["Untrusted scanner JSON"] -->|size limit + strict schema| C[Collectors]
  R["Untrusted repository text"] -. evidence only .-> C
  C --> N["NormalizedFinding v1"]
  N --> P["Deterministic policy"]
  P --> L["Remediation plan"]
  L --> M["Untrusted model proposal"]
  A["Human editable-file allowlist"] --> V["Deterministic validators"]
  M --> V
  V -->|pass only| G["Draft PR preview"]
  V -->|pass or fail metadata| D["Append-only audit"]
  X["Production credentials / protected branches"]:::denied
  G -. no capability .-> X
  classDef denied fill:#fee,stroke:#c00,color:#600
```

Boundary 1 is external JSON to typed collector models. Boundary 2 is model output to deterministic
validators. Boundary 3 is the deliberate absence of remote mutation capability. The allowlist is
human input and must not be expanded using repository content.
