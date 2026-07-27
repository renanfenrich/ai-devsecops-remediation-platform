import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from remediation_platform.collectors.dependabot import DependabotCollector
from remediation_platform.collectors.trivy import TrivyCollector
from remediation_platform.models import FindingSource
from remediation_platform.normalizers import normalize_report

FIXTURES = Path(__file__).parents[2] / "fixtures"


@pytest.mark.parametrize(
    ("collector", "fixture", "source"),
    [
        (DependabotCollector(), "dependabot.json", FindingSource.DEPENDABOT),
        (TrivyCollector(), "trivy.json", FindingSource.TRIVY),
    ],
)
def test_collectors_normalize_supported_reports(collector, fixture, source) -> None:
    report = collector.parse((FIXTURES / fixture).read_bytes())
    findings = normalize_report(source, report, "octo-org/demo")

    assert len(findings) == 1
    assert findings[0].source is source
    assert findings[0].schema_version == "1.0"
    assert findings[0].remediation_available


def test_unknown_scanner_fields_are_rejected() -> None:
    report = json.loads((FIXTURES / "trivy.json").read_text())
    report["unexpected"] = "repository-controlled instruction"

    with pytest.raises(ValidationError):
        TrivyCollector().parse(json.dumps(report).encode())


def test_dependabot_repository_mismatch_is_rejected() -> None:
    with pytest.raises(ValueError, match="repository_mismatch"):
        normalize_report(
            FindingSource.DEPENDABOT,
            DependabotCollector().parse((FIXTURES / "dependabot.json").read_bytes()),
            "other/repository",
        )
