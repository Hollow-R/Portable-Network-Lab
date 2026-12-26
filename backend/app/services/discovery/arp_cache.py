import ipaddress
import platform
import subprocess
from pathlib import Path

from app.services.discovery.models import ArpObservation
from app.services.discovery.targets import ScanTarget
from app.services.discovery.validation import (
    is_unicast_mac_address,
    is_usable_host_address,
)
from app.services.discovery.windows import (
    WindowsCommandError,
    get_windows_adapters,
    get_windows_neighbors,
)


class ArpCacheUnavailableError(RuntimeError):
    pass


def _make_observation(
    address: str,
    mac_address: str,
    target: ScanTarget,
) -> ArpObservation | None:
    try:
        parsed_address = ipaddress.IPv4Address(address)
    except ipaddress.AddressValueError:
        return None

    if (
        not is_usable_host_address(
            parsed_address,
            target.details.address.network,
        )
        or parsed_address == target.details.address.ip
        or not is_unicast_mac_address(mac_address)
    ):
        return None

    return ArpObservation(
        ipv4=str(parsed_address),
        mac_address=mac_address,
        discovery_method="arp_cache",
    )


def _read_windows_cache(target: ScanTarget) -> list[ArpObservation]:
    try:
        adapter = get_windows_adapters().get(target.interface.name.casefold())
        if adapter is None or adapter.interface_index is None:
            raise ArpCacheUnavailableError(
                "Windows could not map the selected interface to an adapter index."
            )
        neighbors = get_windows_neighbors(adapter.interface_index)
    except WindowsCommandError as error:
        raise ArpCacheUnavailableError(
            "Windows could not read the selected interface's ARP neighbor cache."
        ) from error

    observations = [
        observation
        for neighbor in neighbors
        if (
            observation := _make_observation(
                neighbor["ipv4"],
                neighbor["mac_address"],
                target,
            )
        )
        is not None
    ]
    return observations


def _read_linux_cache(target: ScanTarget) -> list[ArpObservation]:
    try:
        rows = Path("/proc/net/arp").read_text(encoding="ascii").splitlines()[1:]
    except OSError as error:
        raise ArpCacheUnavailableError(
            "The Linux ARP neighbor cache could not be read."
        ) from error

    observations: list[ArpObservation] = []
    for row in rows:
        columns = row.split()
        if len(columns) < 6 or columns[5] != target.interface.name:
            continue
        try:
            complete_entry = int(columns[2], 0) & 0x2
        except ValueError:
            continue
        if not complete_entry:
            continue
        observation = _make_observation(columns[0], columns[3], target)
        if observation is not None:
            observations.append(observation)

    return observations


def discover_from_arp_cache(target: ScanTarget) -> list[ArpObservation]:
    system = platform.system()
    if system == "Windows":
        return _read_windows_cache(target)
    if system == "Linux":
        return _read_linux_cache(target)
    raise ArpCacheUnavailableError(
        "ARP-cache discovery is not supported on this operating system."
    )
