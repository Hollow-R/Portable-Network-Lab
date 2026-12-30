import ctypes
import importlib.util
import logging
import os
import platform
import shutil
from pathlib import Path

from app.schemas.network import ScanCapabilitiesResponse
from app.services.discovery.subnet import MAX_USABLE_HOSTS

logger = logging.getLogger(__name__)


def _npcap_is_installed() -> bool:
    import winreg

    paths = (
        r"SYSTEM\CurrentControlSet\Services\npcap",
        r"SOFTWARE\Npcap",
        r"SOFTWARE\WOW6432Node\Npcap",
    )
    for path in paths:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path):
                return True
        except FileNotFoundError:
            continue

    return False


def _is_elevated(system: str) -> bool:
    if system == "Windows":
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return False


def _arp_cache_capability(system: str) -> tuple[bool, str | None]:
    if system == "Windows":
        if shutil.which("powershell.exe"):
            return True, None
        return False, "Windows PowerShell is required to read the ARP neighbor cache."
    if system == "Linux":
        if Path("/proc/net/arp").is_file():
            return True, None
        return False, "The Linux ARP cache is unavailable at /proc/net/arp."
    return False, "ARP-cache discovery is not supported on this operating system."


def get_scan_capabilities() -> ScanCapabilitiesResponse:
    system = platform.system()
    scapy_available = importlib.util.find_spec("scapy") is not None
    npcap_installed: bool | None = None
    elevated: bool | None = None
    messages: list[str] = []

    if system == "Windows":
        try:
            npcap_installed = _npcap_is_installed()
        except (OSError, ImportError):
            logger.warning("Npcap installation could not be verified.", exc_info=True)
        elevated = _is_elevated(system)
    elif system == "Linux":
        elevated = _is_elevated(system)
    else:
        messages.append(
            f"Active ARP discovery is not supported on {system or 'this platform'}."
        )

    if not scapy_available:
        messages.append("Install the backend dependencies to enable Scapy.")
    if system == "Windows" and npcap_installed is not True:
        messages.append(
            "Install Npcap with WinPcap API-compatible mode enabled, then restart "
            "the backend."
        )
    if system in {"Windows", "Linux"} and elevated is not True:
        messages.append(
            "Run the backend from an elevated Administrator terminal or as root."
        )

    active_available = (
        system in {"Windows", "Linux"} and scapy_available and not messages
    )
    cache_available, cache_message = _arp_cache_capability(system)

    return ScanCapabilitiesResponse(
        scapy_available=scapy_available,
        npcap_installed=npcap_installed,
        elevated=elevated,
        active_arp_available=active_available,
        active_arp_message=" ".join(messages) if messages else None,
        arp_cache_available=cache_available,
        arp_cache_message=cache_message,
        host_limit=MAX_USABLE_HOSTS,
    )
