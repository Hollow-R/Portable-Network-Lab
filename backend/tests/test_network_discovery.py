import asyncio
import builtins
import ipaddress
import socket
import subprocess
import threading
import time
from collections.abc import Callable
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
    ScanCapabilitiesResponse,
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
from app.services.discovery.scan_manager import (
    ScanManager,
    ScanAlreadyRunningError,
    ScanManagerClosedError,
)
from app.services.discovery.subnet import (
    MAX_USABLE_HOSTS,
    SubnetTooLargeError,
    SubnetValidationError,
    calculate_subnet,
    validate_scan_subnet,
)
from app.services.discovery.targets import ScanTarget
from app.services.discovery.windows import (
    WindowsAdapter,
    WindowsCommandError,
    run_powershell_json,
)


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


class _FakeScapyLayer:
    def __truediv__(self, _other: object) -> "_FakeScapyLayer":
        return self


class _FakeScapyException(Exception):
    pass


def _mock_scapy(
    monkeypatch: pytest.MonkeyPatch,
    send_receive: Callable[..., tuple[list[object], list[object]]],
) -> None:
    monkeypatch.setattr(
        arp,
        "_load_scapy",
        lambda: arp._ScapyBindings(
            arp_layer=lambda **_kwargs: _FakeScapyLayer(),
            ethernet_layer=lambda **_kwargs: _FakeScapyLayer(),
            send_receive=send_receive,
            exception_type=_FakeScapyException,
        ),
    )


def _request_api(
    method: str,
    path: str,
    payload: dict[str, object] | None = None,
) -> httpx.Response:
    async def send_request() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with app.router.lifespan_context(app):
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


def test_linux_classification_uses_sysfs_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakePath:
        def __init__(self, value: str) -> None:
            self.value = value

        def __truediv__(self, child: str) -> "FakePath":
            return FakePath(f"{self.value}/{child}")

        def exists(self) -> bool:
            return self.value in {
                "/sys/class/net/eth0/device",
                "/sys/devices/virtual/net/tun0",
            }

    monkeypatch.setattr(classification.platform, "system", lambda: "Linux")
    monkeypatch.setattr(classification, "Path", FakePath)

    result = classification.classify_interfaces(
        [_interface("eth0"), _interface("tun0"), _interface("mystery")]
    )

    assert result == {
        "eth0": "physical",
        "tun0": "virtual",
        "mystery": "unknown",
    }


def test_unknown_platform_does_not_infer_interface_type(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(classification.platform, "system", lambda: "FreeBSD")

    assert classification.classify_interfaces([_interface()]) == {
        "Wi-Fi": "unknown"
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


@pytest.mark.parametrize(
    "address,subnet_mask",
    [
        ("127.0.0.1", "255.0.0.0"),
        ("169.254.1.10", "255.255.0.0"),
        ("224.0.0.1", "255.0.0.0"),
        ("0.0.0.0", "0.0.0.0"),
    ],
)
def test_scan_subnet_rejects_loopback_link_local_multicast_and_unspecified(
    address: str,
    subnet_mask: str,
) -> None:
    with pytest.raises(SubnetValidationError):
        validate_scan_subnet(calculate_subnet(address, subnet_mask))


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
    _mock_scapy(monkeypatch, lambda *args, **kwargs: ([], []))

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
    _mock_scapy(monkeypatch, lambda *args, **kwargs: ([(None, response)], []))

    assert arp.discover_active_arp(_scan_target(), threading.Event()) == [
        ArpObservation(
            ipv4="192.168.1.25",
            mac_address="00:11:22:33:44:55",
            discovery_method="active_arp",
        )
    ]


def test_active_arp_results_are_deduplicated_and_sorted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeArpResponse:
        def __init__(self, address: str, mac_address: str) -> None:
            self.psrc = address
            self.hwsrc = mac_address

        def haslayer(self, _layer: object) -> bool:
            return True

        def __getitem__(self, _layer: object) -> "FakeArpResponse":
            return self

    replies = [
        FakeArpResponse("192.168.1.25", "00:11:22:33:44:55"),
        FakeArpResponse("192.168.1.20", "00:11:22:33:44:44"),
        FakeArpResponse("192.168.1.25", "00:11:22:33:44:55"),
    ]
    _mock_scapy(monkeypatch, lambda *args, **kwargs: ([(None, reply) for reply in replies], []))

    results = arp.discover_active_arp(_scan_target(), threading.Event())

    assert [result.ipv4 for result in results] == [
        "192.168.1.20",
        "192.168.1.25",
    ]


def test_active_arp_excludes_local_host_and_invalid_mac_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeArpResponse:
        def __init__(self, address: str, mac_address: str) -> None:
            self.psrc = address
            self.hwsrc = mac_address

        def haslayer(self, _layer: object) -> bool:
            return True

        def __getitem__(self, _layer: object) -> "FakeArpResponse":
            return self

    replies = [
        FakeArpResponse("192.168.1.10", "00:11:22:33:44:55"),
        FakeArpResponse("192.168.1.25", "01:00:5e:00:00:01"),
        FakeArpResponse("192.168.1.26", "00:11:22:33:44:66"),
    ]
    _mock_scapy(
        monkeypatch,
        lambda *args, **kwargs: ([(None, reply) for reply in replies], []),
    )

    results = arp.discover_active_arp(_scan_target(), threading.Event())

    assert [result.ipv4 for result in results] == ["192.168.1.26"]


def test_active_arp_reports_missing_scapy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_import = builtins.__import__

    def import_without_scapy(name: str, *args: object, **kwargs: object) -> object:
        if name.startswith("scapy"):
            raise ModuleNotFoundError("No module named 'scapy'", name="scapy")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", import_without_scapy)

    with pytest.raises(arp.ScapyUnavailableError, match="Scapy is unavailable"):
        arp.discover_active_arp(_scan_target(), threading.Event())


def test_active_arp_discovery_surfaces_permission_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(arp.platform, "system", lambda: "Windows")

    def fail_scan(*args: object, **kwargs: object) -> tuple[list[object], list[object]]:
        raise PermissionError("access denied")

    _mock_scapy(monkeypatch, fail_scan)

    with pytest.raises(ActiveScanError, match="Npcap"):
        arp.discover_active_arp(_scan_target(), threading.Event())


def test_active_arp_discovery_surfaces_scapy_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_scan(*args: object, **kwargs: object) -> tuple[list[object], list[object]]:
        raise _FakeScapyException("capture setup failed")

    _mock_scapy(monkeypatch, fail_scan)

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


def test_capabilities_report_missing_scapy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(capabilities.platform, "system", lambda: "Linux")
    monkeypatch.setattr(capabilities.importlib.util, "find_spec", lambda _name: None)
    monkeypatch.setattr(capabilities, "_is_elevated", lambda _system: True)

    result = capabilities.get_scan_capabilities()

    assert result.scapy_available is False
    assert result.active_arp_available is False
    assert "Install the backend dependencies" in (result.active_arp_message or "")


def test_missing_scapy_does_not_prevent_capabilities_api_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(capabilities.platform, "system", lambda: "Linux")
    monkeypatch.setattr(capabilities.importlib.util, "find_spec", lambda _name: None)
    monkeypatch.setattr(capabilities, "_is_elevated", lambda _system: True)

    response = _request_api("GET", "/api/network/discovery/capabilities")

    assert response.status_code == 200
    assert response.json()["scapy_available"] is False
    assert response.json()["active_arp_available"] is False


def test_unsupported_platform_reports_active_and_cache_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(capabilities.platform, "system", lambda: "FreeBSD")

    result = capabilities.get_scan_capabilities()

    assert result.active_arp_available is False
    assert "not supported on FreeBSD" in (result.active_arp_message or "")
    assert result.arp_cache_available is False
    assert "not supported" in (result.arp_cache_message or "")


def test_linux_arp_cache_parsing_filters_incomplete_and_other_interfaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(arp_cache.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        arp_cache.Path,
        "read_text",
        lambda _path, encoding: (
            "IP address HW type Flags HW address Mask Device\n"
            "192.168.1.20 0x1 0x2 00:11:22:33:44:55 * eth0\n"
            "192.168.1.21 0x1 0x0 00:11:22:33:44:66 * eth0\n"
            "192.168.1.22 0x1 0x2 00:11:22:33:44:77 * wlan0\n"
        ),
    )

    devices = arp_cache.discover_from_arp_cache(
        _scan_target(_interface(name="eth0"))
    )

    assert devices == [
        ArpObservation(
            ipv4="192.168.1.20",
            mac_address="00:11:22:33:44:55",
            discovery_method="arp_cache",
        )
    ]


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


def test_windows_powershell_timeout_is_reported_clearly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def timeout(*_args: object, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired("powershell.exe", 5)

    monkeypatch.setattr("app.services.discovery.windows.subprocess.run", timeout)

    with pytest.raises(WindowsCommandError, match="could not be queried"):
        run_powershell_json("Get-NetAdapter")


def test_windows_powershell_invalid_json_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "app.services.discovery.windows.subprocess.run",
        lambda *_args, **_kwargs: subprocess.CompletedProcess(
            args="powershell.exe",
            returncode=0,
            stdout="{invalid json",
            stderr="",
        ),
    )

    with pytest.raises(WindowsCommandError, match="invalid network information"):
        run_powershell_json("Get-NetAdapter")


def test_hostname_resolution_failure_is_unavailable_not_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_lookup(_address: str) -> tuple[str, list[str], list[str]]:
        raise socket.gaierror("no reverse record")

    monkeypatch.setattr(hostnames.socket, "gethostbyaddr", fail_lookup)

    assert hostnames.resolve_hostname("192.168.1.20") is None


def test_hostname_resolution_timeout_returns_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookup_started = threading.Event()
    release_lookup = threading.Event()

    def slow_lookup(_address: str) -> tuple[str, list[str], list[str]]:
        lookup_started.set()
        release_lookup.wait(timeout=2)
        return "host.example", [], []

    monkeypatch.setattr(hostnames.socket, "gethostbyaddr", slow_lookup)

    try:
        started_at = time.monotonic()
        assert (
            hostnames.resolve_hostname("192.168.1.20", timeout_seconds=0.05)
            is None
        )
        assert lookup_started.wait(timeout=1)
        assert time.monotonic() - started_at < 0.5
    finally:
        release_lookup.set()

    assert hostnames._lookup_slot.acquire(timeout=1)
    hostnames._lookup_slot.release()


def test_hostname_resolution_observes_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookup_started = threading.Event()
    release_lookup = threading.Event()
    cancel_event = threading.Event()
    results: list[str | None] = []

    def slow_lookup(_address: str) -> tuple[str, list[str], list[str]]:
        lookup_started.set()
        release_lookup.wait(timeout=2)
        return "host.example", [], []

    monkeypatch.setattr(hostnames.socket, "gethostbyaddr", slow_lookup)
    caller = threading.Thread(
        target=lambda: results.append(
            hostnames.resolve_hostname(
                "192.168.1.20",
                timeout_seconds=1,
                cancel_event=cancel_event,
            )
        )
    )
    caller.start()
    assert lookup_started.wait(timeout=1)
    cancel_event.set()
    caller.join(timeout=0.5)
    release_lookup.set()
    caller.join(timeout=1)

    assert not caller.is_alive()
    assert results == [None]
    assert hostnames._lookup_slot.acquire(timeout=1)
    hostnames._lookup_slot.release()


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
        manager.shutdown()


def test_scan_manager_prevents_concurrent_scans(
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
        manager.start(_scan_target(), "active_arp")
        assert scan_started.wait(timeout=1)
        with pytest.raises(RuntimeError, match="already running"):
            manager.start(_scan_target(), "active_arp")
    finally:
        manager.shutdown()


def test_scan_manager_retains_only_configured_number_of_completed_jobs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "app.services.discovery.scan_manager.discover_from_arp_cache",
        lambda _target: [],
    )
    manager = ScanManager(retention_limit=1)

    try:
        first = manager.start(_scan_target(), "arp_cache")
        deadline = time.monotonic() + 2
        first_result = manager.get(first.scan_id)
        while first_result is not None and first_result.status in {
            "queued",
            "scanning",
            "cancelling",
        }:
            if time.monotonic() >= deadline:
                pytest.fail("The first scan did not finish.")
            time.sleep(0.01)
            first_result = manager.get(first.scan_id)
        assert first_result is not None

        second = manager.start(_scan_target(), "arp_cache")

        deadline = time.monotonic() + 2
        result = manager.get(second.scan_id)
        while result is not None and result.status in {
            "queued",
            "scanning",
            "cancelling",
        }:
            if time.monotonic() >= deadline:
                pytest.fail("The retained scan did not finish.")
            time.sleep(0.01)
            result = manager.get(second.scan_id)

        assert result is not None
        assert result.status == "completed"
        assert manager.get(first.scan_id) is None
        assert manager.get(second.scan_id) is not None
    finally:
        manager.shutdown()


def test_scan_manager_shutdown_cancels_running_work(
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
    scan = manager.start(_scan_target(), "active_arp")
    assert scan_started.wait(timeout=1)

    manager.shutdown()

    result = manager.get(scan.scan_id)
    assert result is not None
    assert result.status == "cancelled"


def test_scan_manager_skips_hostnames_when_scan_is_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observation = ArpObservation(
        ipv4="192.168.1.20",
        mac_address="00:11:22:33:44:55",
        discovery_method="active_arp",
    )

    def cancel_after_discovery(
        _target: ScanTarget,
        cancel_event: threading.Event,
    ) -> list[ArpObservation]:
        cancel_event.set()
        return [observation]

    monkeypatch.setattr(
        "app.services.discovery.scan_manager.discover_active_arp",
        cancel_after_discovery,
    )
    monkeypatch.setattr(
        "app.services.discovery.scan_manager.resolve_hostname",
        lambda *_args, **_kwargs: pytest.fail(
            "Hostname resolution must not start after cancellation."
        ),
    )
    manager = ScanManager()

    try:
        scan = manager.start(_scan_target(), "active_arp")
        deadline = time.monotonic() + 2
        result = manager.get(scan.scan_id)
        while result is not None and result.status not in {"cancelled", "failed"}:
            if time.monotonic() >= deadline:
                pytest.fail("The cancelled scan did not finish.")
            time.sleep(0.01)
            result = manager.get(scan.scan_id)

        assert result is not None
        assert result.status == "cancelled"
        assert len(result.devices) == 1
        assert result.devices[0].hostname is None
        assert result.devices[0].first_discovered_at is not None
    finally:
        manager.shutdown()


def test_scan_manager_deduplicates_and_sorts_cache_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observations = [
        ArpObservation("192.168.1.25", "00:11:22:33:44:55", "arp_cache"),
        ArpObservation("192.168.1.20", "00:11:22:33:44:44", "arp_cache"),
        ArpObservation("192.168.1.25", "00:11:22:33:44:55", "arp_cache"),
    ]
    monkeypatch.setattr(
        "app.services.discovery.scan_manager.discover_from_arp_cache",
        lambda _target: observations,
    )
    monkeypatch.setattr(
        "app.services.discovery.scan_manager.resolve_hostname",
        lambda *_args, **_kwargs: None,
    )
    manager = ScanManager()

    try:
        scan = manager.start(_scan_target(), "arp_cache")
        deadline = time.monotonic() + 2
        result = manager.get(scan.scan_id)
        while result is not None and result.status in {
            "queued",
            "scanning",
            "cancelling",
        }:
            if time.monotonic() >= deadline:
                pytest.fail("The ARP-cache scan did not finish.")
            time.sleep(0.01)
            result = manager.get(scan.scan_id)

        assert result is not None
        assert result.status == "completed"
        assert [device.ipv4 for device in result.devices] == [
            "192.168.1.20",
            "192.168.1.25",
        ]
        assert all(device.first_discovered_at is None for device in result.devices)
        assert all(device.last_seen_at is None for device in result.devices)
    finally:
        manager.shutdown()


def test_application_lifespan_creates_and_shuts_down_scan_manager() -> None:
    async def run_lifespan() -> ScanManager:
        async with app.router.lifespan_context(app):
            manager = app.state.scan_manager
            assert isinstance(manager, ScanManager)
            return manager

    manager = asyncio.run(run_lifespan())

    with pytest.raises(ScanManagerClosedError):
        manager.start(_scan_target(), "active_arp")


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


def test_scan_status_and_cancel_return_404_for_expired_jobs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ScanManager, "get", lambda _self, _scan_id: None)
    status_response = _request_api(
        "GET",
        "/api/network/discovery/scans/expired",
    )
    monkeypatch.setattr(ScanManager, "cancel", lambda _self, _scan_id: None)
    cancel_response = _request_api(
        "POST",
        "/api/network/discovery/scans/expired/cancel",
    )

    assert status_response.status_code == 404
    assert cancel_response.status_code == 404


def test_scan_api_maps_busy_and_unavailable_services(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(targets, "get_network_interfaces", lambda: [_interface()])
    monkeypatch.setattr(
        "app.api.routes.get_scan_capabilities",
        lambda: ScanCapabilitiesResponse(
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

    def fail_busy(
        _self: ScanManager,
        _target: ScanTarget,
        _method: str,
    ) -> NetworkScanResponse:
        raise ScanAlreadyRunningError("A local network scan is already running.")

    monkeypatch.setattr(ScanManager, "start", fail_busy)
    busy_response = _request_api(
        "POST",
        "/api/network/discovery/scans",
        _scan_payload(method="arp_cache"),
    )
    assert busy_response.status_code == 409

    monkeypatch.setattr(
        "app.api.routes.get_scan_capabilities",
        lambda: ScanCapabilitiesResponse(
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
    unavailable_response = _request_api(
        "POST",
        "/api/network/discovery/scans",
        _scan_payload(method="active_arp"),
    )

    assert unavailable_response.status_code == 503
    assert "Npcap" in unavailable_response.json()["detail"]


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


def test_scan_target_selection_rejects_inactive_interface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        targets,
        "get_network_interfaces",
        lambda: [_interface(is_up=False)],
    )

    with pytest.raises(SubnetValidationError, match="not operationally active"):
        targets.select_scan_target(
            "Wi-Fi",
            "192.168.1.10",
            "192.168.1.0/24",
        )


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
        ScanManager,
        "start",
        lambda _self, _target, _method: NetworkScanResponse(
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
