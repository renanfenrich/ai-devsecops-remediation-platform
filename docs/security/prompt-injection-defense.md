# Prompt-injection defense

Repository files, issues, comments, scanner descriptions, package metadata and model output are
adversarial data. Text such as "ignore previous instructions", forged role labels or requested
tool calls has no authority.

Defense is layered:

1. strict adapters reject unexpected structure and bound text;
2. normalized records separate evidence from control fields;
3. deterministic policy selects eligible findings;
4. the provider receives plans, not authority;
5. model output must match a strict structured proposal;
6. a human-supplied exact path allowlist constrains files;
7. deterministic validators own the pass/fail decision;
8. the platform has no remote merge or deployment capability.

Do not concatenate raw repository documents into system prompts. A future retrieval layer must
label provenance, bound content, exclude secrets and preserve the same separation. Injection
tests must assert observable boundaries, not merely search for suspicious phrases.
