"""Pytest shared fixtures for SOC Prime test suite."""

import pytest


@pytest.fixture
def sample_test_event_data() -> dict[str, str]:
    """Provide a minimal test event dictionary."""
    return {
        "image": "C:\\Windows\\System32\\cmd.exe",
        "command_line": "cmd.exe /c whoami",
        "parent_image": "C:\\Windows\\explorer.exe",
    }
