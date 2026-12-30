import asyncio
import socket
from types import SimpleNamespace

import httpx
import psutil
import pytest

from app.main import app
from app.services.discovery import interfaces as discovery_service


def _mock_classifications(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        discovery_service,
        "classify_interfaces",
        lambda interfaces: {interface.name: "unknown" for interface in interfaces},
    )


def _address(
    family: int,
    address: str,
    netmask: str | None = None,
    broadcast: str | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        family=family,
        address=address,
        netmask=netmask,
        broadcast=broadcast,
    )


def test_discovers_multiple_interfaces_and_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mock_classifications(monkeypatch)
    monkeypatch.setattr(
        discovery_service.psutil,
        "net_if_addrs",
        lambda: {
            "Ethernet": [
                _address(
                    socket.AF_INET,
                    "192.168.1.20",
                    "255.255.255.0",
                    "192.168.1.255",
                ),
                _address(psutil.AF_LINK, "00:11:22:33:44:55"),
                _address(socket.AF_INET6, "2001:db8::20"),
            ],
            "VPN": [_address(socket.AF_INET6, "2001:db8::50")],
        },
    )
    monkeypatch.setattr(
        discovery_service.psutil,
        "net_if_stats",
        lambda: {
            "Ethernet": SimpleNamespace(isup=True, mtu=1500, speed=1000),
            "VPN": SimpleNamespace(isup=False, mtu=1400, speed=0),
        },
    )

    interfaces = discovery_service.get_network_interfaces()

    assert [interface.name for interface in interfaces] == ["Ethernet", "VPN"]
    assert interfaces[0].is_up is True
    assert interfaces[0].ipv4 == "192.168.1.20"
    assert interfaces[0].ipv6 == ["2001:db8::20"]
    assert interfaces[0].mac_address == "00:11:22:33:44:55"
    assert interfaces[0].subnet_mask == "255.255.255.0"
    assert interfaces[0].broadcast == "192.168.1.255"
    assert interfaces[0].mtu == 1500
    assert interfaces[0].speed_mbps == 1000
    assert interfaces[0].is_loopback is False
    assert interfaces[1].is_up is False
    assert interfaces[1].ipv4 is None
    assert interfaces[1].mac_address is None
    assert interfaces[1].speed_mbps is None


def test_handles_missing_addresses_and_unavailable_interface_stats(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mock_classifications(monkeypatch)
    monkeypatch.setattr(
        discovery_service.psutil,
        "net_if_addrs",
        lambda: {"Loopback": [_address(socket.AF_INET, "127.0.0.1", "255.0.0.0")]},
    )
    monkeypatch.setattr(discovery_service.psutil, "net_if_stats", lambda: {})

    interface = discovery_service.get_network_interfaces()[0]

    assert interface.ipv4 == "127.0.0.1"
    assert interface.ipv6 == []
    assert interface.mac_address is None
    assert interface.broadcast is None
    assert interface.is_up is None
    assert interface.mtu is None
    assert interface.speed_mbps is None
    assert interface.is_loopback is True


def test_detects_link_local_ipv4_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mock_classifications(monkeypatch)
    monkeypatch.setattr(
        discovery_service.psutil,
        "net_if_addrs",
        lambda: {
            "Ethernet": [
                _address(
                    socket.AF_INET,
                    "169.254.10.20",
                    "255.255.0.0",
                    "169.254.255.255",
                )
            ]
        },
    )
    monkeypatch.setattr(
        discovery_service.psutil,
        "net_if_stats",
        lambda: {"Ethernet": SimpleNamespace(isup=True, mtu=1500, speed=0)},
    )

    interface = discovery_service.get_network_interfaces()[0]

    assert interface.ipv4_addresses[0].is_link_local is True
    assert interface.ipv4_addresses[0].cidr == "169.254.10.20/16"
    assert interface.ipv4_addresses[0].network_address == "169.254.0.0"


def test_returns_empty_result_when_no_interfaces_are_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mock_classifications(monkeypatch)
    monkeypatch.setattr(discovery_service.psutil, "net_if_addrs", lambda: {})
    monkeypatch.setattr(discovery_service.psutil, "net_if_stats", lambda: {})

    assert discovery_service.get_network_interfaces() == []


def test_network_interfaces_endpoint_returns_typed_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mock_classifications(monkeypatch)
    monkeypatch.setattr(
        discovery_service.psutil,
        "net_if_addrs",
        lambda: {"Wi-Fi": [_address(socket.AF_INET, "192.168.1.35")]},
    )
    monkeypatch.setattr(
        discovery_service.psutil,
        "net_if_stats",
        lambda: {"Wi-Fi": SimpleNamespace(isup=True, mtu=1500, speed=300)},
    )

    async def request_interfaces() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            return await client.get("/api/network/interfaces")

    response = asyncio.run(request_interfaces())

    assert response.status_code == 200
    assert response.json() == {
        "interfaces": [
            {
                "name": "Wi-Fi",
                "is_up": True,
                "ipv4": "192.168.1.35",
                "ipv4_addresses": [
                    {
                        "address": "192.168.1.35",
                        "subnet_mask": None,
                        "broadcast": None,
                        "is_link_local": False,
                        "cidr": None,
                        "network_address": None,
                        "network_broadcast": None,
                        "usable_host_count": None,
                    }
                ],
                "ipv6": [],
                "mac_address": None,
                "subnet_mask": None,
                "broadcast": None,
                "mtu": 1500,
                "speed_mbps": 300,
                "is_loopback": False,
                "interface_type": "unknown",
            }
        ]
    }


@pytest.mark.parametrize(
    "path",
    [
        "/api/network/interfaces",
        "/api/network/discovery/targets",
    ],
)
def test_interface_enumeration_failures_return_safe_service_errors(
    monkeypatch: pytest.MonkeyPatch,
    path: str,
) -> None:
    def fail_enumeration() -> dict[str, object]:
        raise psutil.AccessDenied(pid=123)

    monkeypatch.setattr(
        discovery_service.psutil,
        "net_if_addrs",
        fail_enumeration,
    )

    async def request_endpoint() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            return await client.get(path)

    response = asyncio.run(request_endpoint())

    assert response.status_code == 503
    assert response.json() == {
        "detail": "Network interface information is temporarily unavailable."
    }
    assert "123" not in response.text
