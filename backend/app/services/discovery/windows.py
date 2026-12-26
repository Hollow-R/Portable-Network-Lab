import json
import subprocess
from dataclasses import dataclass


class WindowsCommandError(RuntimeError):
    pass


@dataclass(frozen=True)
class WindowsAdapter:
    hardware_interface: bool | None
    interface_index: int | None


def run_powershell_json(script: str) -> object:
    command = (
        "$ErrorActionPreference = 'Stop'; "
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); "
        f"{script}"
    )

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command,
            ],
            capture_output=True,
            check=False,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise WindowsCommandError(
            "Windows network information could not be queried with PowerShell."
        ) from error

    if result.returncode != 0:
        detail = result.stderr.strip() or "The PowerShell query failed."
        raise WindowsCommandError(detail)

    if not result.stdout.strip():
        return None

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise WindowsCommandError(
            "Windows returned invalid network information."
        ) from error


def get_windows_adapters() -> dict[str, WindowsAdapter]:
    result = run_powershell_json(
        "Get-NetAdapter -IncludeHidden -ErrorAction Stop | "
        "Select-Object Name, HardwareInterface, ifIndex | "
        "ConvertTo-Json -Depth 2 -Compress"
    )
    rows = result if isinstance(result, list) else [result]
    adapters: dict[str, WindowsAdapter] = {}

    for row in rows:
        if not isinstance(row, dict):
            continue

        name = row.get("Name")
        if not isinstance(name, str) or not name:
            continue

        hardware_interface = row.get("HardwareInterface")
        interface_index = row.get("ifIndex")
        adapters[name.casefold()] = WindowsAdapter(
            hardware_interface=(
                hardware_interface
                if isinstance(hardware_interface, bool)
                else None
            ),
            interface_index=(
                interface_index
                if isinstance(interface_index, int)
                else None
            ),
        )

    return adapters


def get_windows_neighbors(interface_index: int) -> list[dict[str, str]]:
    result = run_powershell_json(
        f"Get-NetNeighbor -InterfaceIndex {interface_index} "
        "-AddressFamily IPv4 -ErrorAction Stop | "
        "Where-Object { $_.LinkLayerAddress -and "
        "$_.State -notin @('Unreachable', 'Incomplete') } | "
        "Select-Object IPAddress, LinkLayerAddress | "
        "ConvertTo-Json -Depth 2 -Compress"
    )
    rows = result if isinstance(result, list) else [result]
    neighbors: list[dict[str, str]] = []

    for row in rows:
        if not isinstance(row, dict):
            continue
        address = row.get("IPAddress")
        mac_address = row.get("LinkLayerAddress")
        if isinstance(address, str) and isinstance(mac_address, str):
            neighbors.append({"ipv4": address, "mac_address": mac_address})

    return neighbors
