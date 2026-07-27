# Project goal

Build a clean-room, public security remediation platform that:

1. ingests a small, explicit set of scanner reports;
2. normalizes and evaluates findings against policy;
3. creates an AI-assisted but untrusted remediation proposal;
4. validates the proposal deterministically;
5. emits a draft pull-request preview for human review; and
6. appends a tamper-evident, secret-safe audit record.

The platform never merges or deploys automatically. The initial slice supports only the
committed Dependabot-style fixture and the documented Trivy JSON subset. A deterministic fake
provider keeps local development reproducible and free of paid API requirements.
