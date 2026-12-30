import errno
import ipaddress
import math
import socket
import time
from datetime import UTC, datetime

from app.schemas.diagnostics import (
    DiagnosticError,
    DiagnosticErrorCategory,
    DiagnosticErrorCode,
    DiagnosticMetadata,
    DiagnosticOperation,
    DiagnosticStatus,
    DiagnosticTimingPhase,
    TcpAddressAttempt,
    TcpConnectResponse,
    TimingMeasurement,
)
from app.services.diagnostics.resolver import (
    DnsResolverOperations,
    ResolverProcessError,
    ResolverResultKind,
    ResolverTimeoutError,
    ResolverUnavailableError,
)
from app.services.diagnostics.validation import (
    DEFAULT_TCP_TIMEOUT_MS,
    MAX_TCP_ADDRESS_ATTEMPTS,
    DiagnosticsValidationError,
    validate_host,
    validate_ip_address,
    validate_port,
    validate_tcp_timeout_ms,
)

_CONNECTION_REFUSED_NUMBERS = {
    errno.ECONNREFUSED,
    10061,
}
_TIMEOUT_NUMBERS = {
    errno.ETIMEDOUT,
    10060,
}
_UNREACHABLE_NUMBERS = {
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
    getattr(errno, "EHOSTDOWN", errno.EHOSTUNREACH),
    10051,
    10065,
}


def check_tcp_connection(
    host: str,
    port: int,
    timeout_ms: int | None,
    resolver: DnsResolverOperations,
) -> TcpConnectResponse:
    normalized_host = validate_host(host)
    normalized_port = validate_port(port)
    timeout = (
        DEFAULT_TCP_TIMEOUT_MS
        if timeout_ms is None
        else validate_tcp_timeout_ms(timeout_ms)
    )
    started_at = datetime.now(UTC)
    started = time.perf_counter()
    deadline = started + timeout / 1000
    resolution_ms: float | None = None

    try:
        literal = validate_ip_address(normalized_host)
    except DiagnosticsValidationError:
        remaining_ms = math.floor((deadline - time.perf_counter()) * 1000)
        if remaining_ms < 1:
            return _response(
                DiagnosticStatus.TIMEOUT,
                normalized_host,
                normalized_port,
                started_at,
                started,
                error=_error(
                    DiagnosticStatus.TIMEOUT,
                    DiagnosticErrorCode.DNS_TIMEOUT,
                    "The TCP check deadline expired during name resolution.",
                ),
            )

        resolution_started = time.perf_counter()
        try:
            result = resolver.resolve_forward(
                normalized_host,
                min(remaining_ms, timeout),
            )
        except ResolverTimeoutError:
            resolution_ms = _elapsed_ms(resolution_started)
            return _response(
                DiagnosticStatus.TIMEOUT,
                normalized_host,
                normalized_port,
                started_at,
                started,
                error=_error(
                    DiagnosticStatus.TIMEOUT,
                    DiagnosticErrorCode.DNS_TIMEOUT,
                    "The TCP check deadline expired during name resolution.",
                ),
                resolution_ms=resolution_ms,
            )
        except ResolverUnavailableError:
            raise
        except ResolverProcessError:
            resolution_ms = _elapsed_ms(resolution_started)
            return _response(
                DiagnosticStatus.ERROR,
                normalized_host,
                normalized_port,
                started_at,
                started,
                error=_error(
                    DiagnosticStatus.ERROR,
                    DiagnosticErrorCode.RESOLVER_FAILURE,
                    "The TCP check could not resolve the target hostname.",
                    category=DiagnosticErrorCategory.DNS,
                ),
                resolution_ms=resolution_ms,
            )
        resolution_ms = _elapsed_ms(resolution_started)
        addresses = [
            ipaddress.ip_address(address) for address in result.addresses
        ]
        if result.kind is not ResolverResultKind.SUCCESS or not addresses:
            code, message = _resolver_failure(result.kind)
            return _response(
                DiagnosticStatus.ERROR,
                normalized_host,
                normalized_port,
                started_at,
                started,
                error=_error(
                    DiagnosticStatus.ERROR,
                    code,
                    message,
                    category=DiagnosticErrorCategory.DNS,
                ),
                resolution_ms=resolution_ms,
            )
    else:
        addresses = [literal]

    attempted_addresses = addresses[:MAX_TCP_ADDRESS_ATTEMPTS]
    attempts: list[TcpAddressAttempt] = []
    for address in attempted_addresses:
        remaining_seconds = deadline - time.perf_counter()
        if remaining_seconds <= 0:
            return _response(
                DiagnosticStatus.TIMEOUT,
                normalized_host,
                normalized_port,
                started_at,
                started,
                resolved_addresses=addresses,
                attempts=attempts,
                error=_error(
                    DiagnosticStatus.TIMEOUT,
                    DiagnosticErrorCode.CONNECTION_TIMEOUT,
                    "The TCP check exceeded its overall timeout.",
                ),
                resolution_ms=resolution_ms,
            )

        attempt_started = time.perf_counter()
        try:
            _connect(address, normalized_port, remaining_seconds)
        except OSError as error:
            status, code, message = _classify_socket_error(error)
            attempts.append(
                TcpAddressAttempt(
                    address=address,
                    status=status,
                    elapsed_ms=_elapsed_ms(attempt_started),
                    error=_error(status, code, message),
                )
            )
        else:
            attempts.append(
                TcpAddressAttempt(
                    address=address,
                    status=DiagnosticStatus.SUCCESS,
                    elapsed_ms=_elapsed_ms(attempt_started),
                )
            )
            return _response(
                DiagnosticStatus.SUCCESS,
                normalized_host,
                normalized_port,
                started_at,
                started,
                resolved_addresses=addresses,
                selected_remote_ip=address,
                attempts=attempts,
                resolution_ms=resolution_ms,
            )

    if len(addresses) > MAX_TCP_ADDRESS_ATTEMPTS:
        return _response(
            DiagnosticStatus.PARTIAL,
            normalized_host,
            normalized_port,
            started_at,
            started,
            resolved_addresses=addresses,
            attempts=attempts,
            error=_error(
                DiagnosticStatus.PARTIAL,
                DiagnosticErrorCode.ADDRESS_ATTEMPT_LIMIT,
                "The address attempt limit was reached before all resolved addresses were checked.",
            ),
            resolution_ms=resolution_ms,
        )

    status, code, message = _aggregate_attempts(attempts)
    return _response(
        status,
        normalized_host,
        normalized_port,
        started_at,
        started,
        resolved_addresses=addresses,
        attempts=attempts,
        error=_error(status, code, message),
        resolution_ms=resolution_ms,
    )


def _connect(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    port: int,
    timeout: float,
) -> None:
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    sockaddr: tuple[object, ...]
    if family == socket.AF_INET:
        sockaddr = (str(address), port)
    else:
        sockaddr = (str(address), port, 0, 0)

    with socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP) as client:
        client.settimeout(timeout)
        client.connect(sockaddr)


def _classify_socket_error(
    error: OSError,
) -> tuple[DiagnosticStatus, DiagnosticErrorCode, str]:
    error_number = error.errno
    if error_number in _CONNECTION_REFUSED_NUMBERS or getattr(
        error, "winerror", None
    ) in _CONNECTION_REFUSED_NUMBERS:
        return (
            DiagnosticStatus.REFUSED,
            DiagnosticErrorCode.CONNECTION_REFUSED,
            "The target actively refused the TCP connection.",
        )
    if isinstance(error, TimeoutError) or error_number in _TIMEOUT_NUMBERS or getattr(
        error, "winerror", None
    ) in _TIMEOUT_NUMBERS:
        return (
            DiagnosticStatus.TIMEOUT,
            DiagnosticErrorCode.CONNECTION_TIMEOUT,
            "The TCP connection attempt timed out.",
        )
    if error_number in _UNREACHABLE_NUMBERS or getattr(
        error, "winerror", None
    ) in _UNREACHABLE_NUMBERS:
        return (
            DiagnosticStatus.UNREACHABLE,
            DiagnosticErrorCode.NETWORK_UNREACHABLE,
            "The target network or host is unreachable.",
        )
    return (
        DiagnosticStatus.ERROR,
        DiagnosticErrorCode.CONNECTION_ERROR,
        "The TCP connection attempt failed.",
    )


def _aggregate_attempts(
    attempts: list[TcpAddressAttempt],
) -> tuple[DiagnosticStatus, DiagnosticErrorCode, str]:
    statuses = {attempt.status for attempt in attempts}
    if statuses == {DiagnosticStatus.REFUSED}:
        return (
            DiagnosticStatus.REFUSED,
            DiagnosticErrorCode.CONNECTION_REFUSED,
            "All resolved addresses refused the TCP connection.",
        )
    if statuses == {DiagnosticStatus.TIMEOUT}:
        return (
            DiagnosticStatus.TIMEOUT,
            DiagnosticErrorCode.CONNECTION_TIMEOUT,
            "All TCP connection attempts timed out.",
        )
    if statuses == {DiagnosticStatus.UNREACHABLE}:
        return (
            DiagnosticStatus.UNREACHABLE,
            DiagnosticErrorCode.NETWORK_UNREACHABLE,
            "All resolved addresses were unreachable.",
        )
    return (
        DiagnosticStatus.ERROR,
        DiagnosticErrorCode.MULTIPLE_ADDRESS_FAILURES,
        "The TCP connection failed for all resolved addresses.",
    )


def _resolver_failure(
    kind: ResolverResultKind,
) -> tuple[DiagnosticErrorCode, str]:
    if kind is ResolverResultKind.NAME_NOT_FOUND:
        return DiagnosticErrorCode.NAME_NOT_FOUND, "The requested DNS name was not found."
    if kind is ResolverResultKind.NO_ADDRESSES:
        return DiagnosticErrorCode.NO_ADDRESSES, "The resolver returned no valid addresses."
    if kind is ResolverResultKind.TEMPORARY_FAILURE:
        return (
            DiagnosticErrorCode.TEMPORARY_RESOLVER_FAILURE,
            "The DNS resolver reported a temporary failure.",
        )
    return DiagnosticErrorCode.RESOLVER_FAILURE, "The DNS resolver operation failed."


def _error(
    status: DiagnosticStatus,
    code: DiagnosticErrorCode,
    message: str,
    *,
    category: DiagnosticErrorCategory | None = None,
) -> DiagnosticError:
    if category is None:
        category = (
            DiagnosticErrorCategory.TIMEOUT
            if status is DiagnosticStatus.TIMEOUT
            else DiagnosticErrorCategory.CONNECTION
        )
    return DiagnosticError(category=category, code=code, message=message)


def _response(
    status: DiagnosticStatus,
    host: str,
    port: int,
    started_at: datetime,
    started: float,
    *,
    resolved_addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] | None = None,
    selected_remote_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None,
    attempts: list[TcpAddressAttempt] | None = None,
    error: DiagnosticError | None = None,
    resolution_ms: float | None = None,
) -> TcpConnectResponse:
    timings: list[TimingMeasurement] = []
    if resolution_ms is not None:
        timings.append(
            TimingMeasurement(
                phase=DiagnosticTimingPhase.RESOLUTION,
                duration_ms=resolution_ms,
            )
        )
    timings.append(
        TimingMeasurement(
            phase=DiagnosticTimingPhase.CONNECTION,
            duration_ms=sum(
                attempt.elapsed_ms or 0.0 for attempt in (attempts or [])
            ),
        )
    )
    timings.append(
        TimingMeasurement(
            phase=DiagnosticTimingPhase.TOTAL,
            duration_ms=_elapsed_ms(started),
        )
    )
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return TcpConnectResponse(
        metadata=DiagnosticMetadata(
            operation=DiagnosticOperation.TCP,
            target=target,
            started_at=started_at,
            completed_at=datetime.now(UTC),
            duration_ms=_elapsed_ms(started),
        ),
        status=status,
        port=port,
        resolved_addresses=resolved_addresses or [],
        selected_remote_ip=selected_remote_ip,
        attempts=attempts or [],
        error=error,
        timings=timings,
    )


def _elapsed_ms(started: float) -> float:
    return max(0.0, (time.perf_counter() - started) * 1000)
