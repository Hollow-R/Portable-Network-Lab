import ipaddress
from dataclasses import dataclass

from app.core.config import settings

MAX_USABLE_HOSTS = settings.max_scan_hosts


class SubnetValidationError(ValueError):
    pass


class SubnetTooLargeError(SubnetValidationError):
    pass


@dataclass(frozen=True)
class SubnetDetails:
    address: ipaddress.IPv4Interface
    cidr: str
    network_address: str
    broadcast_address: str
    usable_host_count: int

    @property
    def target_subnet(self) -> str:
        return str(self.address.network)


def calculate_subnet(address: str, subnet_mask: str | None) -> SubnetDetails:
    if not subnet_mask:
        raise SubnetValidationError("An IPv4 subnet mask is required.")

    try:
        interface = ipaddress.IPv4Interface(f"{address}/{subnet_mask}")
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError) as error:
        raise SubnetValidationError(
            "The interface has an invalid IPv4 address or subnet mask."
        ) from error

    network = interface.network
    host_count = network.num_addresses - (2 if network.prefixlen <= 30 else 0)

    if (
        network.prefixlen <= 30
        and interface.ip
        in (network.network_address, network.broadcast_address)
    ):
        raise SubnetValidationError(
            "The configured IPv4 address is not a usable host address."
        )

    return SubnetDetails(
        address=interface,
        cidr=f"{interface.ip}/{network.prefixlen}",
        network_address=str(network.network_address),
        broadcast_address=str(network.broadcast_address),
        usable_host_count=host_count,
    )


def validate_scan_subnet(details: SubnetDetails) -> None:
    address = details.address.ip
    if address.is_loopback:
        raise SubnetValidationError("Loopback networks cannot be scan targets.")
    if address.is_link_local:
        raise SubnetValidationError(
            "Link-local networks are not available as scan targets."
        )
    if address.is_multicast or address.is_unspecified:
        raise SubnetValidationError(
            "The configured IPv4 address cannot be used as a scan target."
        )
    if details.usable_host_count > MAX_USABLE_HOSTS:
        raise SubnetTooLargeError(
            f"The subnet has {details.usable_host_count} usable hosts; "
            f"the scan limit is {MAX_USABLE_HOSTS}."
        )


def validate_confirmed_subnet(
    confirmed_subnet: str,
    details: SubnetDetails,
) -> None:
    try:
        requested_network = ipaddress.IPv4Network(confirmed_subnet, strict=True)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError) as error:
        raise SubnetValidationError(
            "The confirmed subnet is invalid."
        ) from error

    if requested_network != details.address.network:
        raise SubnetValidationError(
            "The confirmed subnet no longer matches the selected interface."
        )
