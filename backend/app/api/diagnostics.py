from collections.abc import Iterator
from typing import NoReturn

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.schemas.diagnostics import (
    DnsResolveRequest,
    DnsResolveResponse,
    DiagnosticsCapabilitiesResponse,
    PingRequest,
    PingResponse,
    ReverseDnsRequest,
    ReverseDnsResponse,
    TcpConnectRequest,
    TcpConnectResponse,
)
from app.services.diagnostics.capabilities import get_diagnostics_capabilities
from app.services.diagnostics.admission import (
    AdmissionLease,
    AdmissionRejectedError,
    DiagnosticsAdmission,
)
from app.services.diagnostics.dns import resolve_dns, resolve_reverse_dns
from app.services.diagnostics.ping import (
    PingProcessRunner,
    PingProcessRunnerUnavailableError,
    ping,
)
from app.services.diagnostics.resolver import (
    DnsResolver,
    ResolverUnavailableError,
)
from app.services.diagnostics.tcp import check_tcp_connection

router = APIRouter()


def get_diagnostics_resolver(request: Request) -> Iterator[DnsResolver]:
    resolver: DnsResolver | None = getattr(request.app.state, "dns_resolver", None)
    admission: DiagnosticsAdmission | None = getattr(
        request.app.state,
        "diagnostics_admission",
        None,
    )
    if resolver is None or admission is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The diagnostics service is not initialized.",
        )

    try:
        lease: AdmissionLease = admission.acquire_operation()
    except AdmissionRejectedError as error:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "capacity_full",
                "resource": error.resource,
            },
        ) from error
    except RuntimeError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The diagnostics service is shutting down.",
        ) from error

    try:
        yield resolver
    finally:
        lease.release()


def _raise_resolver_http_error(error: Exception) -> NoReturn:
    if isinstance(error, AdmissionRejectedError):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "capacity_full",
                "resource": error.resource,
            },
        ) from error
    if isinstance(error, ResolverUnavailableError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The DNS resolver is unavailable.",
        ) from error
    if isinstance(error, PingProcessRunnerUnavailableError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The Ping process manager is unavailable.",
        ) from error
    raise error


@router.get(
    "/diagnostics/capabilities",
    response_model=DiagnosticsCapabilitiesResponse,
    tags=["diagnostics"],
)
def diagnostics_capabilities(request: Request) -> DiagnosticsCapabilitiesResponse:
    resolver: DnsResolver | None = getattr(request.app.state, "dns_resolver", None)
    return get_diagnostics_capabilities(
        resolver_available=resolver is not None and resolver.available,
    )


@router.post(
    "/diagnostics/dns/resolve",
    response_model=DnsResolveResponse,
    tags=["diagnostics"],
)
def dns_resolve(
    request: DnsResolveRequest,
    resolver: DnsResolver = Depends(get_diagnostics_resolver),
) -> DnsResolveResponse:
    try:
        return resolve_dns(request.host, request.timeout_ms, resolver)
    except (AdmissionRejectedError, ResolverUnavailableError) as error:
        _raise_resolver_http_error(error)


@router.post(
    "/diagnostics/dns/reverse",
    response_model=ReverseDnsResponse,
    tags=["diagnostics"],
)
def dns_reverse(
    request: ReverseDnsRequest,
    resolver: DnsResolver = Depends(get_diagnostics_resolver),
) -> ReverseDnsResponse:
    try:
        return resolve_reverse_dns(request.ip.compressed, request.timeout_ms, resolver)
    except (AdmissionRejectedError, ResolverUnavailableError) as error:
        _raise_resolver_http_error(error)


@router.post(
    "/diagnostics/tcp/connect",
    response_model=TcpConnectResponse,
    tags=["diagnostics"],
)
def tcp_connect(
    request: TcpConnectRequest,
    resolver: DnsResolver = Depends(get_diagnostics_resolver),
) -> TcpConnectResponse:
    try:
        return check_tcp_connection(
            request.host,
            request.port,
            request.timeout_ms,
            resolver,
        )
    except (AdmissionRejectedError, ResolverUnavailableError) as error:
        _raise_resolver_http_error(error)


@router.post(
    "/diagnostics/ping",
    response_model=PingResponse,
    tags=["diagnostics"],
)
def diagnostics_ping(
    body: PingRequest,
    request: Request,
) -> PingResponse:
    admission: DiagnosticsAdmission | None = getattr(
        request.app.state,
        "diagnostics_admission",
        None,
    )
    resolver: DnsResolver | None = getattr(
        request.app.state,
        "dns_resolver",
        None,
    )
    process_runner: PingProcessRunner | None = getattr(
        request.app.state,
        "ping_process_runner",
        None,
    )
    if admission is None or resolver is None or process_runner is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The Ping diagnostics service is not initialized.",
        )

    try:
        lease = admission.acquire_operation()
    except AdmissionRejectedError as error:
        _raise_resolver_http_error(error)
    except RuntimeError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The diagnostics service is shutting down.",
        ) from error

    try:
        try:
            return ping(
                body.host,
                body.packet_count,
                body.timeout_ms,
                resolver,
                process_runner,
            )
        except (
            AdmissionRejectedError,
            ResolverUnavailableError,
            PingProcessRunnerUnavailableError,
        ) as error:
            _raise_resolver_http_error(error)
    finally:
        lease.release()
