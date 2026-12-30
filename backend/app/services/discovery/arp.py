import ipaddress
import platform
import threading
from collections.abc import Callable
from typing import Any, NamedTuple

from app.core.config import settings
from app.services.discovery.models import ArpObservation
from app.services.discovery.targets import ScanTarget
from app.services.discovery.validation import (
    is_unicast_mac_address,
    is_usable_host_address,
)

class ActiveScanError(RuntimeError):
    pass


class ScapyUnavailableError(ActiveScanError):
    pass


class _ScapyBindings(NamedTuple):
    arp_layer: Callable[..., Any]
    ethernet_layer: Callable[..., Any]
    send_receive: Callable[..., Any]
    exception_type: type[Exception]


def _load_scapy() -> _ScapyBindings:
    try:
        from scapy.all import ARP, Ether, srp
        from scapy.error import Scapy_Exception
    except ImportError as error:
        raise ScapyUnavailableError(
            "Scapy is unavailable. Install the backend dependencies to enable "
            "active ARP discovery."
        ) from error

    return _ScapyBindings(
        arp_layer=ARP,
        ethernet_layer=Ether,
        send_receive=srp,
        exception_type=Scapy_Exception,
    )


def discover_active_arp(
    target: ScanTarget,
    cancel_event: threading.Event,
) -> list[ArpObservation]:
    if cancel_event.is_set():
        return []

    scapy = _load_scapy()
    network = target.details.address.network
    try:
        answered, _ = scapy.send_receive(
            scapy.ethernet_layer(dst="ff:ff:ff:ff:ff:ff")
            / scapy.arp_layer(pdst=str(network)),
            iface=target.interface.name,
            timeout=settings.arp_timeout_seconds,
            retry=0,
            verbose=False,
            stop_filter=lambda _packet: cancel_event.is_set(),
        )
    except PermissionError as error:
        if platform.system() == "Windows":
            message = (
                "Packet capture permission was denied. Install Npcap with "
                "WinPcap API-compatible mode enabled and run the backend as "
                "Administrator."
            )
        else:
            message = (
                "Packet capture permission was denied. Install a packet-capture "
                "provider and run the backend with elevated privileges."
            )
        raise ActiveScanError(message) from error
    except (OSError, scapy.exception_type) as error:
        raise ActiveScanError(
            "The active ARP scan failed. Verify Npcap and packet-capture "
            "permissions, then try again."
        ) from error

    observations: dict[tuple[str, str], ArpObservation] = {}
    for _, response in answered:
        if not response.haslayer(scapy.arp_layer):
            continue
        address = response[scapy.arp_layer].psrc
        mac_address = response[scapy.arp_layer].hwsrc
        try:
            parsed_address = ipaddress.IPv4Address(address)
        except ipaddress.AddressValueError:
            continue
        if (
            not is_usable_host_address(parsed_address, network)
            or parsed_address == target.details.address.ip
            or not is_unicast_mac_address(mac_address)
        ):
            continue
        observation = ArpObservation(
            ipv4=str(parsed_address),
            mac_address=mac_address,
            discovery_method="active_arp",
        )
        observations[(observation.ipv4, observation.mac_address.casefold())] = (
            observation
        )

    return sorted(
        observations.values(),
        key=lambda observation: (
            int(ipaddress.IPv4Address(observation.ipv4)),
            observation.mac_address.casefold(),
        ),
    )
