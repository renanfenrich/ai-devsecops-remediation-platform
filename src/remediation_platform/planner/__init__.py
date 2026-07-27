from remediation_platform.models import (
    NormalizedFinding,
    PolicyDecision,
    RemediationPlan,
)


def create_plans(findings: list[NormalizedFinding]) -> list[RemediationPlan]:
    return [
        RemediationPlan(
            finding_id=finding.finding_id,
            target_file=finding.artifact,
            component=finding.component,
            installed_version=finding.installed_version,
            fixed_version=finding.fixed_version,
            rationale=(
                f"Upgrade {finding.component} to the scanner-reported fixed version "
                f"for {finding.vulnerability_identifiers[0]}."
            ),
        )
        for finding in findings
        if finding.policy_decision is PolicyDecision.APPROVED and finding.fixed_version is not None
    ]


__all__ = ["create_plans"]
