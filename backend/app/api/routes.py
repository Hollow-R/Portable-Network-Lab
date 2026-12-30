from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.schemas.health import HealthResponse
from app.schemas.network import (
    NetworkInterfacesResponse,
    NetworkScanRequest,
    NetworkScanResponse,
    NetworkTargetsResponse,
    ScanCapabilitiesResponse,
)
from app.services.discovery.capabilities import get_scan_capabilities
from app.services.discovery.interfaces import get_network_interfaces
from app.services.discovery.scan_manager import (
    ScanManager,
    ScanAlreadyRunningError,
    ScanManagerClosedError,
)
from app.services.discovery.subnet import MAX_USABLE_HOSTS, SubnetValidationError
from app.services.discovery.targets import get_network_targets, select_scan_target

router = APIRouter()


def get_scan_manager(request: Request) -> ScanManager:
    return request.app.state.scan_manager


@router.get("/health", response_model=HealthResponse, tags=["health"])
def get_health() -> HealthResponse:
    return HealthResponse(status="ok")


@router.get(
    "/network/interfaces",
    response_model=NetworkInterfacesResponse,
    tags=["network"],
)
def list_network_interfaces() -> NetworkInterfacesResponse:
    interfaces = get_network_interfaces()
    return NetworkInterfacesResponse(interfaces=interfaces)


@router.get(
    "/network/discovery/targets",
    response_model=NetworkTargetsResponse,
    tags=["network"],
)
def list_network_targets() -> NetworkTargetsResponse:
    targets = get_network_targets()
    return NetworkTargetsResponse(targets=targets, host_limit=MAX_USABLE_HOSTS)


@router.get(
    "/network/discovery/capabilities",
    response_model=ScanCapabilitiesResponse,
    tags=["network"],
)
def get_discovery_capabilities() -> ScanCapabilitiesResponse:
    return get_scan_capabilities()


@router.post(
    "/network/discovery/scans",
    response_model=NetworkScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["network"],
)
def start_network_scan(
    request: NetworkScanRequest,
    manager: ScanManager = Depends(get_scan_manager),
) -> NetworkScanResponse:
    if not request.confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirm that you are authorized to scan this local subnet.",
        )

    try:
        target = select_scan_target(
            interface_name=request.interface_name,
            ipv4=request.ipv4,
            confirmed_subnet=request.target_subnet,
        )
    except SubnetValidationError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error),
        ) from error

    capabilities = get_scan_capabilities()
    if request.method == "active_arp" and not capabilities.active_arp_available:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=capabilities.active_arp_message
            or "Active ARP discovery is unavailable.",
        )
    if request.method == "arp_cache" and not capabilities.arp_cache_available:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=capabilities.arp_cache_message
            or "ARP-cache discovery is unavailable.",
        )

    try:
        return manager.start(target, request.method)
    except ScanAlreadyRunningError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from error
    except ScanManagerClosedError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The scan service is shutting down.",
        ) from error


@router.get(
    "/network/discovery/scans/{scan_id}",
    response_model=NetworkScanResponse,
    tags=["network"],
)
def get_network_scan(
    scan_id: str,
    manager: ScanManager = Depends(get_scan_manager),
) -> NetworkScanResponse:
    scan = manager.get(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The requested scan was not found.",
        )
    return scan


@router.post(
    "/network/discovery/scans/{scan_id}/cancel",
    response_model=NetworkScanResponse,
    tags=["network"],
)
def cancel_network_scan(
    scan_id: str,
    manager: ScanManager = Depends(get_scan_manager),
) -> NetworkScanResponse:
    scan = manager.cancel(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The requested scan was not found.",
        )
    return scan
