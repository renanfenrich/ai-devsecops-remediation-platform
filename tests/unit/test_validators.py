from remediation_platform.models import FileChange, RemediationProposal
from remediation_platform.patcher import render_proposal
from remediation_platform.settings import SecurityLimits
from remediation_platform.validators import all_passed, validate_proposal


def _proposal(path: str, replacement: str = "example-lib==2.0") -> RemediationProposal:
    return RemediationProposal(
        provider="test-provider",
        prompt_template_version="test-v1",
        summary="Test proposal.",
        finding_ids=["finding-1"],
        changes=[
            FileChange(
                path=path,
                original="example-lib==1.0",
                replacement=replacement,
                reason="Test security update.",
            )
        ],
    )


def test_path_traversal_is_rejected() -> None:
    proposal = _proposal("../requirements.txt")
    results = validate_proposal(
        proposal,
        render_proposal(proposal),
        frozenset({"../requirements.txt"}),
        SecurityLimits(),
    )

    assert not all_passed(results)
    assert results[0].validator == "path-policy"


def test_file_outside_explicit_allowlist_is_rejected() -> None:
    proposal = _proposal(".github/workflows/ci.yml")
    results = validate_proposal(
        proposal,
        render_proposal(proposal),
        frozenset({"requirements.txt"}),
        SecurityLimits(),
    )

    assert not all_passed(results)


def test_secret_like_replacement_is_rejected() -> None:
    proposal = _proposal("requirements.txt", "api_key=abcdefghijklmnopqrstuvwxyz123456")
    results = validate_proposal(
        proposal,
        render_proposal(proposal),
        frozenset({"requirements.txt"}),
        SecurityLimits(),
    )

    assert not all_passed(results)
    assert results[-1].validator == "secret-detection"


def test_diff_limit_failure_blocks_proposal() -> None:
    proposal = _proposal("requirements.txt")
    results = validate_proposal(
        proposal,
        render_proposal(proposal),
        frozenset({"requirements.txt"}),
        SecurityLimits(max_diff_lines=1),
    )

    assert not all_passed(results)
