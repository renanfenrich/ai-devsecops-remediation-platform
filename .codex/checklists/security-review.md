# Security review checklist

- [ ] External models reject unknown fields and oversized input.
- [ ] Repository text remains data and cannot select tools, commands or paths.
- [ ] Every changed file appears in the human-provided exact allowlist.
- [ ] Paths are relative POSIX paths without traversal or backslashes.
- [ ] File-count, changed-line and byte limits pass.
- [ ] Proposed content passes secret detection.
- [ ] Commands are exact allowlist entries and run without a shell.
- [ ] Validation failures result in no pull-request preview.
- [ ] Audit records contain hashes and metadata, not sensitive repository content.
- [ ] No merge, deploy, suppression or permission-broadening capability was introduced.
- [ ] Assumptions, evidence, validation and unresolved risks are documented.
