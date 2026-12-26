import logging
import platform
from pathlib import Path

from app.schemas.network import InterfaceClassification, NetworkInterface
from app.services.discovery.windows import WindowsCommandError, get_windows_adapters

logger = logging.getLogger(__name__)


def classify_interfaces(
    interfaces: list[NetworkInterface],
) -> dict[str, InterfaceClassification]:
    system = platform.system()
    windows_adapters = {}

    if system == "Windows":
        try:
            windows_adapters = get_windows_adapters()
        except WindowsCommandError:
            logger.warning(
                "Windows adapter hardware classification is unavailable.",
                exc_info=True,
            )

    classifications: dict[str, InterfaceClassification] = {}
    for interface in interfaces:
        if interface.is_loopback is True:
            classifications[interface.name] = "loopback"
            continue

        if system == "Windows":
            adapter = windows_adapters.get(interface.name.casefold())
            if adapter is None or adapter.hardware_interface is None:
                classifications[interface.name] = "unknown"
            else:
                classifications[interface.name] = (
                    "physical" if adapter.hardware_interface else "virtual"
                )
        elif system == "Linux":
            interface_path = Path("/sys/class/net") / interface.name
            if (interface_path / "device").exists():
                classifications[interface.name] = "physical"
            elif (Path("/sys/devices/virtual/net") / interface.name).exists():
                classifications[interface.name] = "virtual"
            else:
                classifications[interface.name] = "unknown"
        else:
            classifications[interface.name] = "unknown"

    return classifications
