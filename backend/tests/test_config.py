import pytest

from app.core.config import load_settings


def test_settings_use_local_development_defaults() -> None:
    settings = load_settings({})

    assert settings.backend_host == "127.0.0.1"
    assert settings.backend_port == 8000
    assert settings.frontend_origins == (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    )
    assert settings.max_scan_hosts == 256


def test_settings_parse_explicit_origins_and_runtime_limits() -> None:
    settings = load_settings(
        {
            "FRONTEND_ORIGINS": "https://lab.example, https://lab.example/",
            "BACKEND_PORT": "9000",
            "MAX_SCAN_HOSTS": "128",
            "ARP_TIMEOUT_SECONDS": "3.5",
        }
    )

    assert settings.frontend_origins == ("https://lab.example",)
    assert settings.backend_port == 9000
    assert settings.max_scan_hosts == 128
    assert settings.arp_timeout_seconds == 3.5


@pytest.mark.parametrize(
    "environment",
    [
        {"FRONTEND_ORIGINS": "*"},
        {"FRONTEND_ORIGINS": ""},
        {"FRONTEND_ORIGINS": "https://example.test/path"},
        {"BACKEND_PORT": "70000"},
        {"MAX_SCAN_HOSTS": "257"},
        {"ARP_TIMEOUT_SECONDS": "nan"},
        {"LOG_LEVEL": "TRACE"},
    ],
)
def test_settings_reject_unsafe_or_invalid_values(
    environment: dict[str, str],
) -> None:
    with pytest.raises(ValueError):
        load_settings(environment)
