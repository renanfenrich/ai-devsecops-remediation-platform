from remediation_platform.collectors.base import Collector
from remediation_platform.collectors.dependabot import DependabotCollector
from remediation_platform.collectors.trivy import TrivyCollector
from remediation_platform.models import FindingSource


def collector_for(source: FindingSource) -> Collector:
    if source is FindingSource.DEPENDABOT:
        return DependabotCollector()
    if source is FindingSource.TRIVY:
        return TrivyCollector()
    raise ValueError("unsupported_source")


__all__ = ["Collector", "collector_for"]
