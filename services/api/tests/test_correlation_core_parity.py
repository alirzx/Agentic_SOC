from pathlib import Path


def test_vendored_correlation_core_is_byte_identical() -> None:
    root = Path(__file__).resolve().parents[3]
    correlation_core = root / "services" / "correlation" / "app" / "_vendor" / "correlation_core.py"
    api_core = root / "services" / "api" / "app" / "_vendor" / "correlation_core.py"

    assert correlation_core.read_bytes() == api_core.read_bytes()
