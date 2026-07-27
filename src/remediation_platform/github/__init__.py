from remediation_platform.models import (
    NormalizedFinding,
    PullRequestPreview,
    RemediationProposal,
    RenderedPatch,
)


def create_preview(
    proposal: RemediationProposal,
    findings: list[NormalizedFinding],
    patches: list[RenderedPatch],
) -> PullRequestPreview:
    identifiers = sorted(
        {
            identifier
            for finding in findings
            if finding.finding_id in proposal.finding_ids
            for identifier in finding.vulnerability_identifiers
        }
    )
    files = sorted({change.path for change in proposal.changes})
    body = "\n".join(
        [
            "## Security remediation proposal",
            "",
            proposal.summary,
            "",
            f"- Findings: {', '.join(identifiers)}",
            f"- Provider: `{proposal.provider}`",
            f"- Prompt template: `{proposal.prompt_template_version}`",
            f"- Files: {', '.join(f'`{path}`' for path in files)}",
            "- Validation: deterministic proposal checks passed",
            "",
            "This is a draft preview only. Human review is required; no merge or deployment "
            "operation is available.",
        ]
    )
    return PullRequestPreview(
        title="fix(deps): apply reviewed security updates",
        body=body,
        files=files,
        patches=patches,
    )


__all__ = ["create_preview"]
