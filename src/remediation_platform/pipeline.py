from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from pydantic import ValidationError

from remediation_platform.audit import AuditEvent, AuditLog
from remediation_platform.collectors import collector_for
from remediation_platform.github import create_preview
from remediation_platform.models import (
    Disposition,
    FindingSource,
    NormalizedFinding,
    RemediationProposal,
    RunOutcome,
    ValidationResult,
)
from remediation_platform.normalizers import normalize_report
from remediation_platform.patcher import render_proposal
from remediation_platform.planner import create_plans
from remediation_platform.planner.providers import DeterministicFakeProvider, ModelProvider
from remediation_platform.policy import evaluate
from remediation_platform.settings import DEFAULT_LIMITS, SecurityLimits
from remediation_platform.validators import all_passed, validate_proposal


def read_limited(path: Path, limit: int) -> bytes:
    if path.stat().st_size > limit:
        raise ValueError("input_too_large")
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input_too_large")
    return data


class RemediationPipeline:
    def __init__(
        self,
        audit_path: Path,
        *,
        limits: SecurityLimits = DEFAULT_LIMITS,
        provider: ModelProvider | None = None,
    ) -> None:
        self.limits = limits
        self.provider = provider or DeterministicFakeProvider()
        self.audit = AuditLog(audit_path, limits)

    def run(
        self,
        *,
        source: FindingSource,
        report_path: Path,
        repository: str,
        editable_files: frozenset[str],
    ) -> RunOutcome:
        run_id = str(uuid4())
        timestamp = datetime.now(UTC)
        input_hashes: dict[str, str] = {}
        findings: list[NormalizedFinding] = []
        proposal: RemediationProposal | None = None
        validations: list[ValidationResult] = []
        try:
            raw = read_limited(report_path, self.limits.max_input_bytes)
            input_hashes["report_sha256"] = hashlib.sha256(raw).hexdigest()
            report = collector_for(source).parse(raw)
            findings = normalize_report(source, report, repository)
            if not findings or len(findings) > self.limits.max_findings:
                raise ValueError("finding_count_out_of_bounds")
        except (OSError, ValueError, ValidationError):
            reason = "input_validation_failed"
            outcome = RunOutcome(
                run_id=run_id,
                timestamp=timestamp,
                disposition=Disposition.INGEST_REJECTED,
                refusal_reason=reason,
            )
            self._append_audit(outcome, input_hashes)
            return outcome

        findings = [evaluate(finding) for finding in findings]
        plans = create_plans(findings)
        if not plans:
            outcome = RunOutcome(
                run_id=run_id,
                timestamp=timestamp,
                disposition=Disposition.POLICY_REJECTED,
                findings=findings,
                refusal_reason="no_finding_approved_for_automated_planning",
            )
            self._append_audit(outcome, input_hashes)
            return outcome

        proposal = self.provider.propose(plans)
        patches = render_proposal(proposal)
        validations = validate_proposal(proposal, patches, editable_files, self.limits)
        if not all_passed(validations):
            outcome = RunOutcome(
                run_id=run_id,
                timestamp=timestamp,
                disposition=Disposition.VALIDATION_FAILED,
                findings=findings,
                proposal=proposal,
                validations=validations,
                refusal_reason="deterministic_validation_failed",
            )
            self._append_audit(outcome, input_hashes)
            return outcome

        preview = create_preview(proposal, findings, patches)
        outcome = RunOutcome(
            run_id=run_id,
            timestamp=timestamp,
            disposition=Disposition.PROPOSAL_READY,
            findings=findings,
            proposal=proposal,
            validations=validations,
            pull_request_preview=preview,
        )
        self._append_audit(outcome, input_hashes)
        return outcome

    def _append_audit(self, outcome: RunOutcome, input_hashes: dict[str, str]) -> None:
        proposal = outcome.proposal
        policy_decisions = {
            finding.finding_id: finding.policy_decision
            for finding in outcome.findings
            if finding.policy_decision is not None
        }
        self.audit.append(
            AuditEvent(
                run_id=outcome.run_id,
                timestamp=outcome.timestamp,
                input_hashes=input_hashes,
                finding_identifiers=[finding.finding_id for finding in outcome.findings],
                policy_decisions=policy_decisions,
                model_provider=proposal.provider if proposal else self.provider.name,
                prompt_template_version=(
                    proposal.prompt_template_version if proposal else "remediation-v1"
                ),
                files_proposed=(
                    sorted({change.path for change in proposal.changes}) if proposal else []
                ),
                validation_commands=[result.validator for result in outcome.validations],
                validation_results=outcome.validations,
                final_disposition=outcome.disposition,
                refusal_reason=outcome.refusal_reason,
            )
        )
