import ipaddress
import re

_MAC_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


def is_unicast_mac_address(mac_address: str) -> bool:
    if not _MAC_PATTERN.fullmatch(mac_address):
        return False

    octets = bytes.fromhex(mac_address.replace("-", "").replace(":", ""))
    return any(octets) and octets[0] & 1 == 0


def is_usable_host_address(
    address: ipaddress.IPv4Address,
    network: ipaddress.IPv4Network,
) -> bool:
    if address not in network:
        return False
    if network.prefixlen >= 31:
        return True
    return address not in (network.network_address, network.broadcast_address)
