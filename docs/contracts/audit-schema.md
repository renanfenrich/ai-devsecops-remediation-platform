# Audit schema

Each run appends one JSON object to a mode-`0600` JSONL file. Records contain:

- record version, run ID and UTC timestamp;
- SHA-256 input hashes when bounded input was read;
- finding IDs and policy decisions;
- provider and prompt template versions;
- proposed filenames;
- deterministic validator names and results;
- final disposition and refusal reason;
- previous record hash and current SHA-256 record hash.

The hash covers the canonical JSON record excluding `record_hash`, including
`previous_record_hash`. `verify-audit` checks the chain from `GENESIS`. This detects modification,
reordering and deletion except deletion of a suffix; durable remote anchoring is future work.

Audit records intentionally exclude prompts, full evidence, diffs, source content, environment
variables, credentials and command output. A hash is evidence of identity, not proof that scanner
content was correct.
