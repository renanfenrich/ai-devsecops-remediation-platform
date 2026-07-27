from remediation_platform.models import (
    NormalizedFinding,
    PolicyDecision,
    RecommendedAction,
    Severity,
)


def evaluate(finding: NormalizedFinding) -> NormalizedFinding:
    if not finding.remediation_available:
        decision = PolicyDecision.MANUAL_REVIEW
        action = RecommendedAction.HUMAN_TRIAGE
    elif finding.severity in {Severity.CRITICAL, Severity.HIGH}:
        decision = PolicyDecision.APPROVED
        action = RecommendedAction.PROPOSE_PATCH
    elif finding.severity is Severity.MEDIUM:
        decision = PolicyDecision.MANUAL_REVIEW
        action = RecommendedAction.HUMAN_TRIAGE
    else:
        decision = PolicyDecision.REJECTED
        action = RecommendedAction.MONITOR
    return finding.model_copy(
        update={"policy_decision": decision, "recommended_next_action": action}
    )


__all__ = ["evaluate"]
