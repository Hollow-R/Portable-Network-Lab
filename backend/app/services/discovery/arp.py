import ipaddress
import platform
import threading

from scapy.all import ARP, Ether, srp
from scapy.error import Scapy_Exception

from app.services.discovery.models import ArpObservation
from app.services.discovery.targets import ScanTarget
from app.services.discovery.validation import (
    is_unicast_mac_address,
    is_usable_host_address,
)

ACTIVE_SCAN_TIMEOUT_SECONDS = 2


class ActiveScanError(RuntimeError):
    pass


def discover_active_arp(
    target: ScanTarget,
    cancel_event: threading.Event,
) -> list[ArpObservation]:
    if cancel_event.is_set():
        return []

    network = target.details.address.network
    try:
        answered, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network)),
            iface=target.interface.name,
            timeout=ACTIVE_SCAN_TIMEOUT_SECONDS,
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
    except (OSError, Scapy_Exception) as error:
        raise ActiveScanError(
            "The active ARP scan failed. Verify Npcap and packet-capture "
            "permissions, then try again."
        ) from error

    observations: dict[str, ArpObservation] = {}
    for _, response in answered:
        if not response.haslayer(ARP):
            continue
        address = response[ARP].psrc
        mac_address = response[ARP].hwsrc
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
        observations[str(parsed_address)] = ArpObservation(
            ipv4=str(parsed_address),
            mac_address=mac_address,
            discovery_method="active_arp",
        )

    return list(observations.values())
