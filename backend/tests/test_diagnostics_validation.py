import ipaddress
from collections.abc import Callable

import pytest

from app.services.diagnostics.validation import (
    DiagnosticsValidationError,
    validate_dns_timeout_ms,
    validate_host,
    validate_hostname,
    validate_ip_address,
    validate_ipv4_address,
    validate_ipv6_address,
    validate_packet_count,
    validate_ping_timeout_ms,
    validate_port,
    validate_traceroute_max_hops,
    validate_traceroute_timeout_ms,
    validate_tcp_timeout_ms,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.0.2.20", ipaddress.IPv4Address("192.0.2.20")),
        ("2001:db8::20", ipaddress.IPv6Address("2001:db8::20")),
    ],
)
def test_valid_ip_addresses(value: str, expected: object) -> None:
    assert validate_ip_address(value) == expected


def test_ip_validators_enforce_address_family() -> None:
    assert validate_ipv4_address("192.0.2.1") == ipaddress.IPv4Address("192.0.2.1")
    assert validate_ipv6_address("2001:db8::1") == ipaddress.IPv6Address("2001:db8::1")
    with pytest.raises(DiagnosticsValidationError):
        validate_ipv4_address("2001:db8::1")
    with pytest.raises(DiagnosticsValidationError):
        validate_ipv6_address("192.0.2.1")


def test_ipv4_mapped_ipv6_is_normalized_to_ipv4() -> None:
    normalized = validate_ip_address("::ffff:192.0.2.10")

    assert normalized == ipaddress.IPv4Address("192.0.2.10")
    assert isinstance(normalized, ipaddress.IPv4Address)
    assert validate_host("::ffff:192.0.2.10") == "192.0.2.10"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("router.local", "router.local"),
        ("EXAMPLE.Test.", "example.test"),
        ("münchen.example", "xn--mnchen-3ya.example"),
    ],
)
def test_valid_hostnames_are_normalized(value: str, expected: str) -> None:
    assert validate_hostname(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        " has-space.test",
        "bad..example",
        "-bad.example",
        "bad-.example",
        "bad_name.example",
        "name/path",
        "999.1.1.1",
        "a" * 64 + ".example",
    ],
)
def test_invalid_or_ambiguous_hostnames_are_rejected(value: str) -> None:
    with pytest.raises(DiagnosticsValidationError):
        validate_hostname(value)


@pytest.mark.parametrize("value", ["", "192.0.2.999", "2001:::1", "fe80::1%12"])
def test_invalid_ip_addresses_are_rejected(value: str) -> None:
    with pytest.raises(DiagnosticsValidationError):
        validate_ip_address(value)


@pytest.mark.parametrize("value", ["bad host", "example.test/path", "2001:::1"])
def test_invalid_hosts_are_rejected(value: str) -> None:
    with pytest.raises(DiagnosticsValidationError):
        validate_host(value)


@pytest.mark.parametrize("port", [1, 65535])
def test_port_boundaries_are_accepted(port: int) -> None:
    assert validate_port(port) == port


@pytest.mark.parametrize("port", [0, 65536, True, 443.0])
def test_invalid_ports_are_rejected(port: int | float | bool) -> None:
    with pytest.raises(DiagnosticsValidationError):
        validate_port(port)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("validator", "values"),
    [
        (validate_ping_timeout_ms, [100, 5000]),
        (validate_dns_timeout_ms, [100, 5000]),
        (validate_tcp_timeout_ms, [100, 5000]),
        (validate_traceroute_timeout_ms, [100, 5000]),
        (validate_packet_count, [1, 10]),
        (validate_traceroute_max_hops, [1, 30]),
    ],
)
def test_diagnostic_limit_boundaries_are_accepted(
    validator: Callable[[int], int],
    values: list[int],
) -> None:
    for value in values:
        assert validator(value) == value


@pytest.mark.parametrize(
    ("validator", "values"),
    [
        (validate_ping_timeout_ms, [99, 5001]),
        (validate_dns_timeout_ms, [99, 5001]),
        (validate_tcp_timeout_ms, [99, 5001]),
        (validate_traceroute_timeout_ms, [99, 5001]),
        (validate_packet_count, [0, 11]),
        (validate_traceroute_max_hops, [0, 31]),
    ],
)
def test_diagnostic_limits_reject_out_of_range_values(
    validator: Callable[[int], int],
    values: list[int],
) -> None:
    for value in values:
        with pytest.raises(DiagnosticsValidationError):
            validator(value)
