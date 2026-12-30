import platform
import shutil

from app.schemas.diagnostics import (
    DiagnosticOperation,
    DiagnosticOperationCapability,
    DiagnosticsCapabilitiesResponse,
)


def _executable_names(system: str) -> tuple[str | None, str | None]:
    if system == "Windows":
        return "ping.exe", "tracert.exe"
    if system in {"Linux", "Darwin"}:
        return "ping", "traceroute"
    return None, None


def get_diagnostics_capabilities(
    *,
    resolver_available: bool = True,
) -> DiagnosticsCapabilitiesResponse:
    system = platform.system() or "Unknown"
    ping_name, traceroute_name = _executable_names(system)
    ping_executable_available = (
        ping_name is not None and shutil.which(ping_name) is not None
    )
    ping_implemented = system in {"Windows", "Linux", "Darwin"}
    ping_available = ping_implemented and ping_executable_available
    traceroute_available = (
        traceroute_name is not None and shutil.which(traceroute_name) is not None
    )
    not_implemented = "Not implemented in the current diagnostics stage."
    resolver_limitation = "The DNS resolver is unavailable."
    macos_ipv6_limitation = (
        "macOS IPv6 Ping targets are unsupported because ping6 cannot enforce "
        "the configured per-reply timeout."
    )

    operations = [
        DiagnosticOperationCapability(
            operation=DiagnosticOperation.DNS,
            implemented=True,
            available=resolver_available,
            limitation=None if resolver_available else resolver_limitation,
        ),
        DiagnosticOperationCapability(
            operation=DiagnosticOperation.TCP,
            implemented=True,
            available=resolver_available,
            limitation=None if resolver_available else resolver_limitation,
        ),
        DiagnosticOperationCapability(
            operation=DiagnosticOperation.PING,
            implemented=ping_implemented,
            available=ping_available,
            executable_available=ping_executable_available,
            limitation=(
                "Ping is not supported on this operating system."
                if not ping_implemented
                else (
                    f"The {ping_name or 'ping'} executable is not available."
                    if not ping_executable_available
                    else (
                        macos_ipv6_limitation
                        if system == "Darwin"
                        else (
                            "Hostname targets require the DNS resolver; IP targets "
                            "remain available."
                            if not resolver_available
                            else None
                        )
                    )
                )
            ),
        ),
        DiagnosticOperationCapability(
            operation=DiagnosticOperation.HTTP,
            implemented=False,
            available=False,
            limitation=not_implemented,
        ),
        DiagnosticOperationCapability(
            operation=DiagnosticOperation.TRACEROUTE,
            implemented=False,
            available=False,
            executable_available=traceroute_available,
            limitation=(
                not_implemented
                if traceroute_available
                else f"The {traceroute_name or 'traceroute'} executable is not available."
            ),
        ),
    ]

    limitations = ["HTTP/HTTPS and traceroute operations are not implemented."]
    if system == "Darwin":
        limitations.append(macos_ipv6_limitation)
    if not resolver_available:
        limitations.append(resolver_limitation)
    if ping_name is None or traceroute_name is None:
        limitations.append(
            f"Executable detection is not configured for {system}."
        )

    return DiagnosticsCapabilitiesResponse(
        operating_system=system,
        ping_executable_available=ping_executable_available,
        traceroute_executable_available=traceroute_available,
        supported_operations=[
            *(
                [DiagnosticOperation.DNS, DiagnosticOperation.TCP]
                if resolver_available
                else []
            ),
            *([DiagnosticOperation.PING] if ping_available else []),
        ],
        operations=operations,
        platform_limitations=limitations,
    )
