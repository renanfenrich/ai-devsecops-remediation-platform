from __future__ import annotations

from typing import Protocol

from remediation_platform.models import FileChange, RemediationPlan, RemediationProposal


class ModelProvider(Protocol):
    name: str

    def propose(self, plans: list[RemediationPlan]) -> RemediationProposal: ...


class DeterministicFakeProvider:
    name = "deterministic-fake-v1"
    prompt_template_version = "remediation-v1"

    def propose(self, plans: list[RemediationPlan]) -> RemediationProposal:
        changes = [
            FileChange(
                path=plan.target_file,
                original=f"{plan.component}=={plan.installed_version}",
                replacement=f"{plan.component}=={plan.fixed_version}",
                reason=plan.rationale,
            )
            for plan in plans
        ]
        return RemediationProposal(
            provider=self.name,
            prompt_template_version=self.prompt_template_version,
            summary=f"Propose {len(changes)} deterministic dependency update(s).",
            finding_ids=[plan.finding_id for plan in plans],
            changes=changes,
        )


__all__ = ["DeterministicFakeProvider", "ModelProvider"]
