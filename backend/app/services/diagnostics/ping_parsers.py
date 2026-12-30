import re
from collections.abc import Callable
from dataclasses import dataclass
from math import isfinite

from app.schemas.diagnostics import DiagnosticStatus

_WINDOWS_PACKET_COUNTS = re.compile(
    r"(?<!\d)(\d+)\D+(\d+)\D+(\d+)\s*\(\s*(\d+(?:[.,]\d+)?)\s*%"
)
_WINDOWS_LATENCY = re.compile(r"=\s*(\d+(?:[.,]\d+)?)\s*ms", re.IGNORECASE)
_UNIX_LATENCY = re.compile(
    r"=\s*(\d+(?:[.,]\d+)?(?:\s*/\s*\d+(?:[.,]\d+)?){2,3})\s*ms",
    re.IGNORECASE,
)
_WINDOWS_UNREACHABLE = re.compile(
    r"(?:destination\s+(?:host|net|network)\s+unreachable|"
    r"general\s+failure)",
    re.IGNORECASE,
)
_LINUX_UNREACHABLE = re.compile(
    r"(?:destination\s+(?:host|net|network)\s+unreachable|"
    r"network\s+is\s+unreachable|"
    r"connect:\s+network\s+is\s+unreachable|"
    r"sendmsg:\s+network\s+is\s+unreachable|"
    r"sendto:\s+network\s+is\s+unreachable)",
    re.IGNORECASE,
)
_MACOS_UNREACHABLE = re.compile(
    r"(?:no\s+route\s+to\s+host|"
    r"network\s+is\s+unreachable|"
    r"destination\s+(?:host|net|network)\s+unreachable)",
    re.IGNORECASE,
)
_NUMBER = re.compile(r"^\d+(?:[.,]\d+)?$")
LatencyParser = Callable[[str], tuple[float, float, float] | None]


@dataclass(frozen=True)
class PingParseResult:
    status: DiagnosticStatus
    packets_transmitted: int | None = None
    packets_received: int | None = None
    packet_loss_percentage: float | None = None
    minimum_latency_ms: float | None = None
    average_latency_ms: float | None = None
    maximum_latency_ms: float | None = None
    error_message: str | None = None


def parse_windows_ping_output(output: str) -> PingParseResult:
    unreachable = _WINDOWS_UNREACHABLE.search(output) is not None
    return _parse_output(
        output,
        unreachable=unreachable,
        packet_parser=_parse_windows_packet_counts,
        latency_parser=_parse_windows_latency,
    )


def parse_linux_ping_output(output: str) -> PingParseResult:
    unreachable = _LINUX_UNREACHABLE.search(output) is not None
    return _parse_output(
        output,
        unreachable=unreachable,
        packet_parser=_parse_packet_counts,
        latency_parser=_parse_unix_latency,
    )


def parse_macos_ping_output(output: str) -> PingParseResult:
    unreachable = _MACOS_UNREACHABLE.search(output) is not None
    return _parse_output(
        output,
        unreachable=unreachable,
        packet_parser=_parse_packet_counts,
        latency_parser=_parse_unix_latency,
    )


def _parse_output(
    output: str,
    *,
    unreachable: bool,
    packet_parser: Callable[[str], tuple[int, int] | None],
    latency_parser: LatencyParser,
) -> PingParseResult:
    counts = packet_parser(output)
    if counts is None:
        if unreachable:
            return PingParseResult(status=DiagnosticStatus.UNREACHABLE)
        return PingParseResult(
            status=DiagnosticStatus.ERROR,
            error_message="Ping output did not contain recognizable packet statistics.",
        )

    transmitted, received = counts
    if received == 0 and unreachable:
        result_status = DiagnosticStatus.UNREACHABLE
    elif received == 0:
        result_status = DiagnosticStatus.TIMEOUT
    elif received < transmitted:
        result_status = DiagnosticStatus.PARTIAL
    else:
        result_status = DiagnosticStatus.SUCCESS

    loss = 100.0 * (transmitted - received) / transmitted
    latency_values = latency_parser(output)
    minimum, average, maximum = latency_values or (None, None, None)
    if received == 0:
        minimum = average = maximum = None

    return PingParseResult(
        status=result_status,
        packets_transmitted=transmitted,
        packets_received=received,
        packet_loss_percentage=loss,
        minimum_latency_ms=minimum,
        average_latency_ms=average,
        maximum_latency_ms=maximum,
    )


def _parse_packet_counts(output: str) -> tuple[int, int] | None:
    for line in output.splitlines():
        if "%" not in line:
            continue
        numbers = re.findall(r"\d+(?:[.,]\d+)?", line.split("%", 1)[0])
        if len(numbers) < 3:
            continue
        transmitted = int(numbers[0])
        received = int(numbers[1])
        reported_loss = float(numbers[-1].replace(",", "."))
        if (
            transmitted < 1
            or received > transmitted
            or not 0 <= reported_loss <= 100
        ):
            return None
        expected_loss = 100.0 * (transmitted - received) / transmitted
        if abs(reported_loss - expected_loss) > 0.51:
            return None
        return transmitted, received
    return None


def _parse_windows_packet_counts(output: str) -> tuple[int, int] | None:
    for line in output.splitlines():
        if "%" not in line:
            continue
        match = _WINDOWS_PACKET_COUNTS.search(line)
        if match is None:
            continue
        transmitted = int(match.group(1))
        received = int(match.group(2))
        lost = int(match.group(3))
        reported_loss = float(match.group(4).replace(",", "."))
        if (
            transmitted < 1
            or received > transmitted
            or lost != transmitted - received
            or not 0 <= reported_loss <= 100
        ):
            return None
        expected_loss = 100.0 * (transmitted - received) / transmitted
        if abs(reported_loss - expected_loss) > 0.51:
            return None
        return transmitted, received
    return None


def _parse_windows_latency(output: str) -> tuple[float, float, float] | None:
    for line in output.splitlines():
        matches = _WINDOWS_LATENCY.findall(line)
        if len(matches) < 3:
            continue
        minimum, maximum, average = (
            _parse_latency(match) for match in matches[:3]
        )
        return _valid_latency_order((minimum, average, maximum))
    return None


def _parse_unix_latency(output: str) -> tuple[float, float, float] | None:
    for line in output.splitlines():
        match = _UNIX_LATENCY.search(line)
        if match is None:
            continue
        values = tuple(
            _parse_latency(value.strip())
            for value in match.group(1).split("/")
        )
        return _valid_latency_order((values[0], values[1], values[2]))
    return None


def _parse_latency(value: str) -> float:
    if not _NUMBER.fullmatch(value):
        raise ValueError("Invalid latency value.")
    return float(value.replace(",", "."))


def _valid_latency_order(
    values: tuple[float, ...],
) -> tuple[float, float, float] | None:
    if len(values) != 3 or not all(isfinite(value) and value >= 0 for value in values):
        return None
    minimum, average, maximum = values
    if minimum > average or average > maximum:
        return None
    return minimum, average, maximum
