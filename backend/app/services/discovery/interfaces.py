import ipaddress
import logging
import socket

import psutil

from app.schemas.network import IPv4InterfaceAddress, NetworkInterface
from app.services.discovery.classification import classify_interfaces
from app.services.discovery.subnet import SubnetValidationError, calculate_subnet

logger = logging.getLogger(__name__)


class InterfaceEnumerationError(RuntimeError):
    pass


def _get_loopback_status(ip_addresses: list[str]) -> bool | None:
    if not ip_addresses:
        return None

    try:
        return all(
            ipaddress.ip_address(address.split("%", maxsplit=1)[0]).is_loopback
            for address in ip_addresses
        )
    except ValueError:
        return None


def get_network_interfaces() -> list[NetworkInterface]:
    try:
        addresses_by_interface = psutil.net_if_addrs()
        stats_by_interface = psutil.net_if_stats()
    except (psutil.Error, OSError) as error:
        logger.exception("Operating-system network interface enumeration failed.")
        raise InterfaceEnumerationError(
            "Network interface information is unavailable."
        ) from error
    interface_names = sorted(set(addresses_by_interface) | set(stats_by_interface))

    interfaces: list[NetworkInterface] = []
    for name in interface_names:
        addresses = addresses_by_interface.get(name, [])
        ipv4_addresses = [
            address
            for address in addresses
            if address.family == socket.AF_INET and address.address
        ]
        valid_ipv4_addresses = []
        ipv4_details: list[IPv4InterfaceAddress] = []
        for address in ipv4_addresses:
            try:
                ipv4_value = ipaddress.IPv4Address(address.address)
            except ipaddress.AddressValueError:
                logger.warning(
                    "Ignoring invalid IPv4 address reported for interface %s.",
                    name,
                )
                continue

            valid_ipv4_addresses.append(address)
            try:
                subnet = calculate_subnet(address.address, address.netmask)
            except SubnetValidationError:
                subnet = None

            ipv4_details.append(
                IPv4InterfaceAddress(
                    address=str(ipv4_value),
                    subnet_mask=address.netmask or None,
                    broadcast=address.broadcast or None,
                    is_link_local=ipv4_value.is_link_local,
                    cidr=subnet.cidr if subnet is not None else None,
                    network_address=(
                        subnet.network_address if subnet is not None else None
                    ),
                    network_broadcast=(
                        subnet.broadcast_address if subnet is not None else None
                    ),
                    usable_host_count=(
                        subnet.usable_host_count if subnet is not None else None
                    ),
                )
            )
        ipv6_addresses = [
            address.address
            for address in addresses
            if address.family == socket.AF_INET6 and address.address
        ]
        mac_address = next(
            (
                address.address
                for address in addresses
                if address.family == psutil.AF_LINK and address.address
            ),
            None,
        )
        primary_ipv4 = (
            valid_ipv4_addresses[0] if valid_ipv4_addresses else None
        )
        stats = stats_by_interface.get(name)

        interfaces.append(
            NetworkInterface(
                name=name,
                is_up=stats.isup if stats is not None else None,
                ipv4=primary_ipv4.address if primary_ipv4 is not None else None,
                ipv6=ipv6_addresses,
                mac_address=mac_address,
                subnet_mask=primary_ipv4.netmask if primary_ipv4 is not None else None,
                broadcast=(
                    primary_ipv4.broadcast if primary_ipv4 is not None else None
                ),
                mtu=stats.mtu if stats is not None and stats.mtu > 0 else None,
                speed_mbps=(
                    stats.speed
                    if stats is not None and stats.speed > 0
                    else None
                ),
                is_loopback=_get_loopback_status(
                    [
                        *(address.address for address in valid_ipv4_addresses),
                        *ipv6_addresses,
                    ]
                ),
                interface_type="unknown",
                ipv4_addresses=ipv4_details,
            )
        )

    classifications = classify_interfaces(interfaces)
    for interface in interfaces:
        interface.interface_type = classifications[interface.name]

    return interfaces
