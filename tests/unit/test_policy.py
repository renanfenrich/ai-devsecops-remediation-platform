from remediation_platform.models import (
    FindingSource,
    NormalizedFinding,
    PolicyDecision,
    RecommendedAction,
    Severity,
)
from remediation_platform.policy import evaluate


def _finding(severity: Severity, fixed_version: str | None = "2.0") -> NormalizedFinding:
    return NormalizedFinding(
        finding_id="finding-1",
        source=FindingSource.TRIVY,
        repository="octo/demo",
        artifact="requirements.txt",
        component="example-lib",
        installed_version="1.0",
        fixed_version=fixed_version,
        severity=severity,
        vulnerability_identifiers=["CVE-2099-0001"],
        remediation_available=fixed_version is not None,
    )


def test_high_severity_with_fix_is_approved() -> None:
    result = evaluate(_finding(Severity.HIGH))

    assert result.policy_decision is PolicyDecision.APPROVED
    assert result.recommended_next_action is RecommendedAction.PROPOSE_PATCH


def test_low_severity_is_rejected() -> None:
    result = evaluate(_finding(Severity.LOW))

    assert result.policy_decision is PolicyDecision.REJECTED
    assert result.recommended_next_action is RecommendedAction.MONITOR


def test_missing_fix_requires_human_review() -> None:
    result = evaluate(_finding(Severity.CRITICAL, fixed_version=None))

    assert result.policy_decision is PolicyDecision.MANUAL_REVIEW
    assert result.recommended_next_action is RecommendedAction.HUMAN_TRIAGE
