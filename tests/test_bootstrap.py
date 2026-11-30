"""P0 Bootstrap verification tests."""

import trace_soc


def test_package_metadata() -> None:
    """Verify trace_soc package metadata is available."""
    assert trace_soc.__version__ == "0.1.0"
