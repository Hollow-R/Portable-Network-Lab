from dataclasses import dataclass

from app.schemas.network import NetworkInterface, NetworkTarget
from app.services.discovery.interfaces import get_network_interfaces
from app.services.discovery.subnet import (
    MAX_USABLE_HOSTS,
    SubnetDetails,
    SubnetTooLargeError,
    SubnetValidationError,
    calculate_subnet,
    validate_confirmed_subnet,
    validate_scan_subnet,
)


@dataclass(frozen=True)
class ScanTarget:
    interface: NetworkInterface
    details: SubnetDetails

    @property
    def response(self) -> NetworkTarget:
        return NetworkTarget(
            interface_name=self.interface.name,
            interface_type=self.interface.interface_type,
            ipv4=str(self.details.address.ip),
            subnet_mask=str(self.details.address.netmask),
            target_subnet=self.details.target_subnet,
            network_address=self.details.network_address,
            broadcast_address=self.details.broadcast_address,
            usable_host_count=self.details.usable_host_count,
            scan_allowed=self.details.usable_host_count <= MAX_USABLE_HOSTS,
            limitation=(
                f"Subnet exceeds the {MAX_USABLE_HOSTS}-host scan limit."
                if self.details.usable_host_count > MAX_USABLE_HOSTS
                else None
            ),
        )


def _candidate_target(
    interface: NetworkInterface,
    address: str,
    subnet_mask: str | None,
) -> ScanTarget | None:
    if not subnet_mask:
        return None
    try:
        details = calculate_subnet(address, subnet_mask)
    except SubnetValidationError:
        return None
    try:
        validate_scan_subnet(details)
    except SubnetTooLargeError:
        pass
    except SubnetValidationError:
        return None
    return ScanTarget(interface=interface, details=details)


def get_network_targets() -> list[NetworkTarget]:
    targets: list[NetworkTarget] = []
    for interface in get_network_interfaces():
        if (
            interface.is_up is not True
            or interface.is_loopback is True
            or interface.interface_type == "loopback"
        ):
            continue

        for address in interface.ipv4_addresses:
            if address.is_link_local or address.cidr is None:
                continue
            target = _candidate_target(
                interface,
                address.address,
                address.subnet_mask,
            )
            if target is not None:
                targets.append(target.response)

    return targets


def select_scan_target(
    interface_name: str,
    ipv4: str,
    confirmed_subnet: str,
) -> ScanTarget:
    interfaces = get_network_interfaces()
    interface = next(
        (item for item in interfaces if item.name == interface_name),
        None,
    )
    if interface is None:
        raise SubnetValidationError(
            "The selected network interface is no longer available."
        )
    if interface.is_up is not True:
        raise SubnetValidationError(
            "The selected network interface is not operationally active."
        )
    if interface.is_loopback is True or interface.interface_type == "loopback":
        raise SubnetValidationError("Loopback interfaces cannot be scan targets.")

    address = next(
        (item for item in interface.ipv4_addresses if item.address == ipv4),
        None,
    )
    if address is None or address.is_link_local:
        raise SubnetValidationError(
            "The selected IPv4 address is not eligible for local discovery."
        )

    details = calculate_subnet(address.address, address.subnet_mask)
    validate_confirmed_subnet(confirmed_subnet, details)
    validate_scan_subnet(details)

    return ScanTarget(interface=interface, details=details)
