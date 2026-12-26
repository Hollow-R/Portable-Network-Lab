import asyncio
import ipaddress
import socket
import threading
import time
from datetime import UTC, datetime

import httpx
import pytest

from app.main import app
from app.schemas.network import (
    InterfaceClassification,
    IPv4InterfaceAddress,
    NetworkDevice,
    NetworkInterface,
    NetworkScanResponse,
)
from app.services.discovery import (
    arp,
    arp_cache,
    capabilities,
    classification,
    hostnames,
    targets,
)
from app.services.discovery.arp import ActiveScanError
from app.services.discovery.models import ArpObservation
from app.services.discovery.scan_manager import ScanManager
from app.services.discovery.subnet import (
    MAX_USABLE_HOSTS,
    SubnetTooLargeError,
    SubnetValidationError,
    calculate_subnet,
    validate_scan_subnet,
)
from app.services.discovery.targets import ScanTarget
from app.services.discovery.windows import WindowsAdapter


def _interface(
    name: str = "Wi-Fi",
    address: str = "192.168.1.10",
    subnet_mask: str = "255.255.255.0",
    is_up: bool | None = True,
    interface_type: InterfaceClassification = "physical",
    is_loopback: bool | None = False,
) -> NetworkInterface:
    details = calculate_subnet(address, subnet_mask)
    ipv4_details = IPv4InterfaceAddress(
        address=address,
        subnet_mask=subnet_mask,
        broadcast=None,
        is_link_local=ipaddress.IPv4Address(address).is_link_local,
        cidr=details.cidr,
        network_address=details.network_address,
        network_broadcast=details.broadcast_address,
        usable_host_count=details.usable_host_count,
    )
    return NetworkInterface(
        name=name,
        is_up=is_up,
        ipv4=address,
        ipv4_addresses=[ipv4_details],
        ipv6=[],
        mac_address=None,
        subnet_mask=subnet_mask,
        broadcast=None,
        mtu=1500,
        speed_mbps=None,
        is_loopback=is_loopback,
        interface_type=interface_type,
    )


def _scan_target(interface: NetworkInterface | None = None) -> ScanTarget:
    selected_interface = interface or _interface()
    return ScanTarget(
        interface=selected_interface,
        details=calculate_subnet(
            selected_interface.ipv4 or "",
            selected_interface.subnet_mask,
        ),
    )


def _request_api(
    method: str,
    path: str,
    payload: dict[str, object] | None = None,
) -> httpx.Response:
    async def send_request() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            return await client.request(method, path, json=payload)

    return asyncio.run(send_request())


def _scan_payload(**overrides: object) -> dict[str, object]:
    return {
        "interface_name": "Wi-Fi",
        "ipv4": "192.168.1.10",
        "target_subnet": "192.168.1.0/24",
        "method": "arp_cache",
        "confirmed": True,
        **overrides,
    }


def test_windows_classification_uses_hardware_interface_property(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(classification.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        classification,
        "get_windows_adapters",
        lambda: {
            "ethernet": WindowsAdapter(hardware_interface=True, interface_index=4),
            "vpn": WindowsAdapter(hardware_interface=False, interface_index=8),
        },
    )
    interfaces = [
        _interface("Ethernet"),
        _interface("VPN", interface_type="unknown"),
        _interface("Loopback", address="127.0.0.1", subnet_mask="255.0.0.0", is_loopback=True),
        _interface("Unreported"),
    ]

    result = classification.classify_interfaces(interfaces)

    assert result == {
        "Ethernet": "physical",
        "VPN": "virtual",
        "Loopback": "loopback",
        "Unreported": "unknown",
    }


def test_subnet_calculation_validates_address_and_host_limit() -> None:
    details = calculate_subnet("192.168.50.23", "255.255.255.0")

    assert details.cidr == "192.168.50.23/24"
    assert details.target_subnet == "192.168.50.0/24"
    assert details.network_address == "192.168.50.0"
    assert details.broadcast_address == "192.168.50.255"
    assert details.usable_host_count == 254
    assert MAX_USABLE_HOSTS == 256

    with pytest.raises(SubnetValidationError):
        calculate_subnet("192.168.50.23", "255.0.255.0")

    with pytest.raises(SubnetTooLargeError):
        validate_scan_subnet(calculate_subnet("10.0.0.5", "255.255.0.0"))


def test_target_listing_excludes_loopback_and_link_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        targets,
        "get_network_interfaces",
        lambda: [
            _interface(),
            _interface(
                "Loopback",
                "127.0.0.1",
                "255.0.0.0",
                interface_type="loopback",
                is_loopback=True,
            ),
            _interface("Ethernet", "169.254.1.8", "255.255.0.0"),
        ],
    )

    result = targets.get_network_targets()

    assert len(result) == 1
    assert result[0].interface_name == "Wi-Fi"
    assert result[0].target_subnet == "192.168.1.0/24"
    assert result[0].scan_allowed is True


def test_active_arp_discovery_returns_empty_without_responses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(arp, "srp", lambda *args, **kwargs: ([], []))

    assert arp.discover_active_arp(_scan_target(), threading.Event()) == []


def test_active_arp_discovery_reports_current_scan_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeArpResponse:
        psrc = "192.168.1.25"
        hwsrc = "00:11:22:33:44:55"

        def haslayer(self, _layer: object) -> bool:
            return True

        def __getitem__(self, _layer: object) -> "FakeArpResponse":
            return self

    response = FakeArpResponse()
    monkeypatch.setattr(
        arp,
        "srp",
        lambda *args, **kwargs: ([(None, response)], []),
    )

    assert arp.discover_active_arp(_scan_target(), threading.Event()) == [
        ArpObservation(
            ipv4="192.168.1.25",
            mac_address="00:11:22:33:44:55",
            discovery_method="active_arp",
        )
    ]


def test_active_arp_discovery_surfaces_permission_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(arp.platform, "system", lambda: "Windows")

    def fail_scan(*args: object, **kwargs: object) -> tuple[list[object], list[object]]:
        raise PermissionError("access denied")

    monkeypatch.setattr(arp, "srp", fail_scan)

    with pytest.raises(ActiveScanError, match="Npcap"):
        arp.discover_active_arp(_scan_target(), threading.Event())


def test_active_arp_discovery_surfaces_scapy_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_scan(*args: object, **kwargs: object) -> tuple[list[object], list[object]]:
        raise arp.Scapy_Exception("capture setup failed")

    monkeypatch.setattr(arp, "srp", fail_scan)

    with pytest.raises(ActiveScanError, match="active ARP scan failed"):
        arp.discover_active_arp(_scan_target(), threading.Event())


def test_capabilities_report_missing_npcap_and_privileges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(capabilities.platform, "system", lambda: "Windows")
    monkeypatch.setattr(capabilities, "_npcap_is_installed", lambda: False)
    monkeypatch.setattr(capabilities, "_is_elevated", lambda _system: False)

    result = capabilities.get_scan_capabilities()

    assert result.scapy_available is True
    assert result.npcap_installed is False
    assert result.elevated is False
    assert result.active_arp_available is False
    assert "Npcap" in (result.active_arp_message or "")
    assert "Administrator" in (result.active_arp_message or "")


def test_windows_arp_cache_fallback_filters_to_selected_subnet(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(arp_cache.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        arp_cache,
        "get_windows_adapters",
        lambda: {
            "wi-fi": WindowsAdapter(hardware_interface=True, interface_index=17)
        },
    )
    monkeypatch.setattr(
        arp_cache,
        "get_windows_neighbors",
        lambda _index: [
            {"ipv4": "192.168.1.20", "mac_address": "00-11-22-33-44-55"},
            {"ipv4": "192.168.2.20", "mac_address": "00-11-22-33-44-66"},
            {"ipv4": "192.168.1.30", "mac_address": "00-00-00-00-00-00"},
            {"ipv4": "192.168.1.255", "mac_address": "FF-FF-FF-FF-FF-FF"},
            {"ipv4": "192.168.1.31", "mac_address": "01-00-5E-00-00-01"},
        ],
    )

    devices = arp_cache.discover_from_arp_cache(_scan_target())

    assert devices == [
        ArpObservation(
            ipv4="192.168.1.20",
            mac_address="00-11-22-33-44-55",
            discovery_method="arp_cache",
        )
    ]


def test_hostname_resolution_failure_is_unavailable_not_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_lookup(_address: str) -> tuple[str, list[str], list[str]]:
        raise socket.gaierror("no reverse record")

    monkeypatch.setattr(hostnames.socket, "gethostbyaddr", fail_lookup)

    assert hostnames.resolve_hostname("192.168.1.20") is None


def test_scan_manager_supports_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan_started = threading.Event()

    def wait_for_cancel(
        _target: ScanTarget,
        cancel_event: threading.Event,
    ) -> list[ArpObservation]:
        scan_started.set()
        cancel_event.wait(timeout=2)
        return []

    monkeypatch.setattr(
        "app.services.discovery.scan_manager.discover_active_arp",
        wait_for_cancel,
    )
    manager = ScanManager()

    try:
        scan = manager.start(_scan_target(), "active_arp")
        assert scan_started.wait(timeout=1)
        cancelling = manager.cancel(scan.scan_id)
        assert cancelling is not None
        assert cancelling.status == "cancelling"

        deadline = time.monotonic() + 2
        result = manager.get(scan.scan_id)
        while result is not None and result.status not in {"cancelled", "failed"}:
            if time.monotonic() >= deadline:
                pytest.fail("The cancelled scan did not finish.")
            time.sleep(0.01)
            result = manager.get(scan.scan_id)

        assert result is not None
        assert result.status == "cancelled"
    finally:
        manager._executor.shutdown(wait=True)


def test_scan_api_requires_confirmation_before_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_if_called(*args: object, **kwargs: object) -> None:
        pytest.fail("A scan target must not be resolved without confirmation.")

    monkeypatch.setattr(
        "app.api.routes.select_scan_target",
        fail_if_called,
    )

    response = _request_api(
        "POST",
        "/api/network/discovery/scans",
        _scan_payload(confirmed=False),
    )

    assert response.status_code == 400
    assert "authorized" in response.json()["detail"]


def test_scan_api_rejects_invalid_interface_and_subnet(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(targets, "get_network_interfaces", lambda: [])
    invalid_interface = _request_api(
        "POST",
        "/api/network/discovery/scans",
        _scan_payload(),
    )
    assert invalid_interface.status_code == 422

    monkeypatch.setattr(
        targets,
        "get_network_interfaces",
        lambda: [_interface()],
    )
    invalid_subnet = _request_api(
        "POST",
        "/api/network/discovery/scans",
        _scan_payload(target_subnet="192.168.2.0/24"),
    )
    assert invalid_subnet.status_code == 422


def test_scan_api_returns_typed_job_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = _scan_target()
    monkeypatch.setattr(targets, "get_network_interfaces", lambda: [target.interface])
    monkeypatch.setattr(
        "app.api.routes.get_scan_capabilities",
        lambda: capabilities.ScanCapabilitiesResponse(
            scapy_available=True,
            npcap_installed=True,
            elevated=True,
            active_arp_available=True,
            active_arp_message=None,
            arp_cache_available=True,
            arp_cache_message=None,
            host_limit=MAX_USABLE_HOSTS,
        ),
    )
    monkeypatch.setattr(
        "app.api.routes.scan_manager.start",
        lambda _target, _method: NetworkScanResponse(
            scan_id="scan-id",
            interface_name="Wi-Fi",
            ipv4="192.168.1.10",
            target_subnet="192.168.1.0/24",
            method="active_arp",
            status="queued",
            progress=0,
            progress_message="Queued",
            started_at=datetime.now(UTC),
            completed_at=None,
            devices=[
                NetworkDevice(
                    ipv4="192.168.1.20",
                    mac_address="00:11:22:33:44:55",
                    hostname=None,
                    discovery_method="active_arp",
                    first_discovered_at=None,
                    last_seen_at=None,
                )
            ],
            error=None,
        ),
    )

    response = _request_api(
        "POST",
        "/api/network/discovery/scans",
        _scan_payload(method="active_arp"),
    )

    assert response.status_code == 202
    body = response.json()
    assert body["target_subnet"] == "192.168.1.0/24"
    assert body["devices"][0]["discovery_method"] == "active_arp"


def test_network_targets_api_returns_subnet_summary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        targets,
        "get_network_interfaces",
        lambda: [_interface()],
    )

    response = _request_api("GET", "/api/network/discovery/targets")

    assert response.status_code == 200
    body = response.json()
    assert body["host_limit"] == MAX_USABLE_HOSTS
    assert body["targets"][0]["target_subnet"] == "192.168.1.0/24"
    assert body["targets"][0]["usable_host_count"] == 254
    assert body["targets"][0]["scan_allowed"] is True


def test_capabilities_api_returns_platform_requirements(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "app.api.routes.get_scan_capabilities",
        lambda: capabilities.ScanCapabilitiesResponse(
            scapy_available=True,
            npcap_installed=False,
            elevated=False,
            active_arp_available=False,
            active_arp_message="Install Npcap and run as Administrator.",
            arp_cache_available=True,
            arp_cache_message=None,
            host_limit=MAX_USABLE_HOSTS,
        ),
    )

    response = _request_api("GET", "/api/network/discovery/capabilities")

    assert response.status_code == 200
    body = response.json()
    assert body["active_arp_available"] is False
    assert body["arp_cache_available"] is True
    assert body["npcap_installed"] is False
