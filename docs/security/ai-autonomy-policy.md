# AI autonomy policy

## Allowed

The platform may parse supported reports, normalize and prioritize findings, create explanations
and plans, form structured proposals, render preview-only patches, run exact approved validators
in an isolated repository and generate a draft pull-request payload.

## Forbidden

It must never merge, deploy, write a protected branch, suppress a finding, access production
secrets, broaden permissions, execute arbitrary scripts, make an unconfigured external network
call or change a path outside the human allowlist.

Model output has proposal status only. It cannot approve policy, select its own tools, expand
scope, declare validation successful or authorize external changes. Failed deterministic
validation always wins. Suppression requires a human-authored justification and expiry in a
future, separately reviewed feature.

The default mode is dry-run. Real providers and GitHub integrations must be separately enabled,
credential-scoped and auditable; their presence must not change the default.
