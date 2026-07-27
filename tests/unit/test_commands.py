from pathlib import Path

import pytest

from remediation_platform.settings import SecurityLimits
from remediation_platform.validators.commands import run_approved_command


def test_non_allowlisted_command_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="command_not_allowlisted"):
        run_approved_command(("sh", "-c", "echo unsafe"), tmp_path, SecurityLimits())
