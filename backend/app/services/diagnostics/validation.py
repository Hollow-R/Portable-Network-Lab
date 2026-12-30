import ipaddress
import re
from ipaddress import IPv4Address, IPv6Address


MIN_PORT = 1
MAX_PORT = 65535

MIN_PING_PACKET_COUNT = 1
MAX_PING_PACKET_COUNT = 10
MIN_PING_TIMEOUT_MS = 100
MAX_PING_TIMEOUT_MS = 5000
PING_ABSOLUTE_DEADLINE_SECONDS = 20

MIN_DNS_TIMEOUT_MS = 100
MAX_DNS_TIMEOUT_MS = 5000
DEFAULT_DNS_TIMEOUT_MS = 3000

MIN_TCP_TIMEOUT_MS = 100
MAX_TCP_TIMEOUT_MS = 5000
DEFAULT_TCP_TIMEOUT_MS = 3000
MAX_TCP_ADDRESS_ATTEMPTS = 16

MIN_TRACEROUTE_MAX_HOPS = 1
MAX_TRACEROUTE_MAX_HOPS = 30
MIN_TRACEROUTE_TIMEOUT_MS = 100
MAX_TRACEROUTE_TIMEOUT_MS = 5000
TRACEROUTE_ABSOLUTE_DEADLINE_SECONDS = 35

MAX_DIAGNOSTICS_CONCURRENCY = 4
MAX_TRACEROUTE_CONCURRENCY = 1
MAX_DNS_RESOLVER_CONCURRENCY = 2

_HOSTNAME_LABEL = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


class DiagnosticsValidationError(ValueError):
    """Raised when a diagnostics input is malformed or outside its bounds."""


def _require_text(value: str, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise DiagnosticsValidationError(f"{label} must be a non-empty string.")
    if value != value.strip():
        raise DiagnosticsValidationError(f"{label} must not contain surrounding whitespace.")
    if any(ord(character) <= 32 or ord(character) == 127 for character in value):
        raise DiagnosticsValidationError(f"{label} must not contain control characters.")
    return value


def validate_hostname(value: str) -> str:
    hostname = _require_text(value, "Hostname")
    if "%" in hostname or any(character in hostname for character in "/\\:@[]?#"):
        raise DiagnosticsValidationError("Hostname contains invalid characters.")

    if hostname.endswith("."):
        hostname = hostname[:-1]
    if not hostname or len(hostname) > 253:
        raise DiagnosticsValidationError("Hostname must be between 1 and 253 characters.")

    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise DiagnosticsValidationError("Hostname is not a valid IDN name.") from error

    if len(hostname) > 253:
        raise DiagnosticsValidationError("Hostname must be at most 253 characters.")
    labels = hostname.split(".")
    if any(not _HOSTNAME_LABEL.fullmatch(label) for label in labels):
        raise DiagnosticsValidationError("Hostname contains an invalid label.")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise DiagnosticsValidationError(
            "Use the IP address validator for an IP literal."
        )

    if all(label.isdecimal() for label in labels):
        raise DiagnosticsValidationError("Numeric dotted hosts are ambiguous.")

    return hostname.lower()


def validate_ip_address(value: str) -> IPv4Address | IPv6Address:
    address_text = _require_text(value, "IP address")
    if "%" in address_text:
        raise DiagnosticsValidationError("Scoped IP addresses are not supported.")
    try:
        address = ipaddress.ip_address(address_text)
    except ValueError as error:
        raise DiagnosticsValidationError("Invalid IP address.") from error

    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def validate_ipv4_address(value: str) -> IPv4Address:
    address = validate_ip_address(value)
    if not isinstance(address, IPv4Address):
        raise DiagnosticsValidationError("An IPv4 address is required.")
    return address


def validate_ipv6_address(value: str) -> IPv6Address:
    address = validate_ip_address(value)
    if not isinstance(address, IPv6Address):
        raise DiagnosticsValidationError("An IPv6 address is required.")
    return address


def validate_host(value: str) -> str:
    host = _require_text(value, "Host")
    try:
        return str(validate_ip_address(host))
    except DiagnosticsValidationError as ip_error:
        if ":" in host or "[" in host or "]" in host:
            raise ip_error
        return validate_hostname(host)


def validate_port(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DiagnosticsValidationError("Port must be an integer.")
    if not MIN_PORT <= value <= MAX_PORT:
        raise DiagnosticsValidationError(
            f"Port must be between {MIN_PORT} and {MAX_PORT}."
        )
    return value


def validate_timeout_ms(
    value: int,
    *,
    minimum: int,
    maximum: int,
    label: str = "Timeout",
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DiagnosticsValidationError(f"{label} must be an integer.")
    if not minimum <= value <= maximum:
        raise DiagnosticsValidationError(
            f"{label} must be between {minimum} and {maximum} ms."
        )
    return value


def validate_ping_timeout_ms(value: int) -> int:
    return validate_timeout_ms(
        value,
        minimum=MIN_PING_TIMEOUT_MS,
        maximum=MAX_PING_TIMEOUT_MS,
        label="Ping timeout",
    )


def validate_traceroute_timeout_ms(value: int) -> int:
    return validate_timeout_ms(
        value,
        minimum=MIN_TRACEROUTE_TIMEOUT_MS,
        maximum=MAX_TRACEROUTE_TIMEOUT_MS,
        label="Traceroute per-hop timeout",
    )


def validate_dns_timeout_ms(value: int) -> int:
    return validate_timeout_ms(
        value,
        minimum=MIN_DNS_TIMEOUT_MS,
        maximum=MAX_DNS_TIMEOUT_MS,
        label="DNS timeout",
    )


def validate_resolver_timeout_ms(value: int) -> int:
    return validate_timeout_ms(
        value,
        minimum=1,
        maximum=MAX_DNS_TIMEOUT_MS,
        label="Resolver timeout",
    )


def validate_tcp_timeout_ms(value: int) -> int:
    return validate_timeout_ms(
        value,
        minimum=MIN_TCP_TIMEOUT_MS,
        maximum=MAX_TCP_TIMEOUT_MS,
        label="TCP timeout",
    )


def validate_packet_count(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DiagnosticsValidationError("Packet count must be an integer.")
    if not MIN_PING_PACKET_COUNT <= value <= MAX_PING_PACKET_COUNT:
        raise DiagnosticsValidationError(
            "Packet count must be between "
            f"{MIN_PING_PACKET_COUNT} and {MAX_PING_PACKET_COUNT}."
        )
    return value


def validate_traceroute_max_hops(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DiagnosticsValidationError("Maximum hops must be an integer.")
    if not MIN_TRACEROUTE_MAX_HOPS <= value <= MAX_TRACEROUTE_MAX_HOPS:
        raise DiagnosticsValidationError(
            "Maximum hops must be between "
            f"{MIN_TRACEROUTE_MAX_HOPS} and {MAX_TRACEROUTE_MAX_HOPS}."
        )
    return value
