import ipaddress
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
    DnsResolveResponse,
    ReverseDnsResponse,
    TimingMeasurement,
)
from app.services.diagnostics.resolver import (
    DnsResolverOperations,
    ResolverProcessError,
    ResolverResult,
    ResolverResultKind,
    ResolverTimeoutError,
    ResolverUnavailableError,
)
from app.services.diagnostics.validation import (
    DEFAULT_DNS_TIMEOUT_MS,
    DiagnosticsValidationError,
    validate_dns_timeout_ms,
    validate_host,
    validate_hostname,
    validate_ip_address,
)


def resolve_dns(
    host: str,
    timeout_ms: int | None,
    resolver: DnsResolverOperations,
) -> DnsResolveResponse:
    normalized_host = validate_host(host)
    timeout = (
        DEFAULT_DNS_TIMEOUT_MS
        if timeout_ms is None
        else validate_dns_timeout_ms(timeout_ms)
    )
    started_at = datetime.now(UTC)
    started = time.perf_counter()
    resolution_ms: float | None = None

    try:
        literal = validate_ip_address(normalized_host)
    except DiagnosticsValidationError:
        resolution_started = time.perf_counter()
        try:
            result = resolver.resolve_forward(normalized_host, timeout)
        except ResolverTimeoutError:
            resolution_ms = _elapsed_ms(resolution_started)
            return _dns_response(
                DiagnosticStatus.TIMEOUT,
                normalized_host,
                started_at,
                started,
                error=DiagnosticError(
                    category=DiagnosticErrorCategory.TIMEOUT,
                    code=DiagnosticErrorCode.DNS_TIMEOUT,
                    message="DNS resolution exceeded the configured timeout.",
                ),
                resolution_ms=resolution_ms,
            )
        except ResolverUnavailableError:
            raise
        except ResolverProcessError:
            resolution_ms = _elapsed_ms(resolution_started)
            return _dns_response(
                DiagnosticStatus.ERROR,
                normalized_host,
                started_at,
                started,
                error=DiagnosticError(
                    category=DiagnosticErrorCategory.EXECUTION,
                    code=DiagnosticErrorCode.RESOLVER_FAILURE,
                    message="The DNS resolver operation failed.",
                ),
                resolution_ms=resolution_ms,
            )
        resolution_ms = _elapsed_ms(resolution_started)
    else:
        result = ResolverResult(
            kind=ResolverResultKind.SUCCESS,
            addresses=(str(literal),),
        )

    if result.kind is ResolverResultKind.SUCCESS:
        addresses = [ipaddress.ip_address(address) for address in result.addresses]
        return _dns_response(
            DiagnosticStatus.SUCCESS,
            normalized_host,
            started_at,
            started,
            addresses=addresses,
            resolution_ms=resolution_ms,
        )

    code, message = _resolver_error(result)
    return _dns_response(
        DiagnosticStatus.ERROR,
        normalized_host,
        started_at,
        started,
        error=DiagnosticError(
            category=DiagnosticErrorCategory.DNS,
            code=code,
            message=message,
        ),
        resolution_ms=resolution_ms,
    )


def resolve_reverse_dns(
    address: str,
    timeout_ms: int | None,
    resolver: DnsResolverOperations,
) -> ReverseDnsResponse:
    normalized_address = validate_ip_address(address)
    timeout = (
        DEFAULT_DNS_TIMEOUT_MS
        if timeout_ms is None
        else validate_dns_timeout_ms(timeout_ms)
    )
    started_at = datetime.now(UTC)
    started = time.perf_counter()
    resolution_started = time.perf_counter()
    try:
        result = resolver.resolve_reverse(str(normalized_address), timeout)
    except ResolverTimeoutError:
        resolution_ms = _elapsed_ms(resolution_started)
        return _reverse_response(
            DiagnosticStatus.TIMEOUT,
            normalized_address,
            None,
            False,
            started_at,
            started,
            DiagnosticError(
                category=DiagnosticErrorCategory.TIMEOUT,
                code=DiagnosticErrorCode.DNS_TIMEOUT,
                message="Reverse DNS resolution exceeded the configured timeout.",
            ),
            resolution_ms,
        )
    except ResolverUnavailableError:
        raise
    except ResolverProcessError:
        resolution_ms = _elapsed_ms(resolution_started)
        return _reverse_response(
            DiagnosticStatus.ERROR,
            normalized_address,
            None,
            False,
            started_at,
            started,
            DiagnosticError(
                category=DiagnosticErrorCategory.EXECUTION,
                code=DiagnosticErrorCode.RESOLVER_FAILURE,
                message="The reverse DNS resolver operation failed.",
            ),
            resolution_ms,
        )

    resolution_ms = _elapsed_ms(resolution_started)
    if result.kind is ResolverResultKind.SUCCESS and result.hostname is not None:
        try:
            hostname = validate_hostname(result.hostname)
        except DiagnosticsValidationError:
            return _reverse_response(
                DiagnosticStatus.ERROR,
                normalized_address,
                None,
                False,
                started_at,
                started,
                DiagnosticError(
                    category=DiagnosticErrorCategory.EXECUTION,
                    code=DiagnosticErrorCode.RESOLVER_FAILURE,
                    message="The reverse DNS resolver returned an invalid hostname.",
                ),
                resolution_ms,
            )
        return _reverse_response(
            DiagnosticStatus.SUCCESS,
            normalized_address,
            hostname,
            True,
            started_at,
            started,
            None,
            resolution_ms,
        )

    if result.kind is ResolverResultKind.NAME_NOT_FOUND:
        return _reverse_response(
            DiagnosticStatus.SUCCESS,
            normalized_address,
            None,
            False,
            started_at,
            started,
            None,
            resolution_ms,
        )

    code, message = _resolver_error(result)
    return _reverse_response(
        DiagnosticStatus.ERROR,
        normalized_address,
        None,
        False,
        started_at,
        started,
        DiagnosticError(
            category=DiagnosticErrorCategory.DNS,
            code=code,
            message=message,
        ),
        resolution_ms,
    )


def _resolver_error(
    result: ResolverResult,
) -> tuple[DiagnosticErrorCode, str]:
    if result.kind is ResolverResultKind.NAME_NOT_FOUND:
        return DiagnosticErrorCode.NAME_NOT_FOUND, "The requested DNS name was not found."
    if result.kind is ResolverResultKind.NO_ADDRESSES:
        return DiagnosticErrorCode.NO_ADDRESSES, "The resolver returned no valid addresses."
    if result.kind is ResolverResultKind.TEMPORARY_FAILURE:
        return (
            DiagnosticErrorCode.TEMPORARY_RESOLVER_FAILURE,
            "The DNS resolver reported a temporary failure.",
        )
    return DiagnosticErrorCode.RESOLVER_FAILURE, "The DNS resolver operation failed."


def _dns_response(
    status: DiagnosticStatus,
    host: str,
    started_at: datetime,
    started: float,
    *,
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] | None = None,
    error: DiagnosticError | None = None,
    resolution_ms: float | None = None,
) -> DnsResolveResponse:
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
            phase=DiagnosticTimingPhase.TOTAL,
            duration_ms=_elapsed_ms(started),
        )
    )
    normalized_addresses = addresses or []
    return DnsResolveResponse(
        metadata=_metadata(DiagnosticOperation.DNS, host, started_at, started),
        status=status,
        ipv4_addresses=[
            address
            for address in normalized_addresses
            if isinstance(address, ipaddress.IPv4Address)
        ],
        ipv6_addresses=[
            address
            for address in normalized_addresses
            if isinstance(address, ipaddress.IPv6Address)
        ],
        error=error,
        timings=timings,
    )


def _reverse_response(
    status: DiagnosticStatus,
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    hostname: str | None,
    ptr_record_found: bool,
    started_at: datetime,
    started: float,
    error: DiagnosticError | None,
    resolution_ms: float,
) -> ReverseDnsResponse:
    return ReverseDnsResponse(
        metadata=_metadata(
            DiagnosticOperation.DNS,
            str(address),
            started_at,
            started,
        ),
        status=status,
        ip=address,
        hostname=hostname,
        ptr_record_found=ptr_record_found,
        error=error,
        timings=[
            TimingMeasurement(
                phase=DiagnosticTimingPhase.RESOLUTION,
                duration_ms=resolution_ms,
            ),
            TimingMeasurement(
                phase=DiagnosticTimingPhase.TOTAL,
                duration_ms=_elapsed_ms(started),
            ),
        ],
    )


def _metadata(
    operation: DiagnosticOperation,
    target: str,
    started_at: datetime,
    started: float,
) -> DiagnosticMetadata:
    return DiagnosticMetadata(
        operation=operation,
        target=target,
        started_at=started_at,
        completed_at=datetime.now(UTC),
        duration_ms=_elapsed_ms(started),
    )


def _elapsed_ms(started: float) -> float:
    return max(0.0, (time.perf_counter() - started) * 1000)
