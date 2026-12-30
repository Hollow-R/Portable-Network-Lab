import locale
import logging
import platform
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Protocol

from app.schemas.diagnostics import (
    DiagnosticAddressFamily,
    DiagnosticError,
    DiagnosticErrorCategory,
    DiagnosticErrorCode,
    DiagnosticMetadata,
    DiagnosticOperation,
    DiagnosticStatus,
    DiagnosticTimingPhase,
    PingResponse,
    TimingMeasurement,
)
from app.services.diagnostics.ping_parsers import (
    PingParseResult,
    parse_linux_ping_output,
    parse_macos_ping_output,
    parse_windows_ping_output,
)
from app.services.diagnostics.resolver import (
    ResolverProcessError,
    ResolverResult,
    ResolverResultKind,
    ResolverTimeoutError,
    ResolverUnavailableError,
)
from app.services.diagnostics.validation import (
    DEFAULT_DNS_TIMEOUT_MS,
    PING_ABSOLUTE_DEADLINE_SECONDS,
    DiagnosticsValidationError,
    validate_host,
    validate_ip_address,
    validate_packet_count,
    validate_ping_timeout_ms,
)

logger = logging.getLogger(__name__)

_PROCESS_TERMINATE_GRACE_SECONDS = 0.5
_PROCESS_KILL_GRACE_SECONDS = 0.5
_SUPPORTED_SYSTEMS = {"Windows", "Linux", "Darwin"}


class PingProcessRunnerUnavailableError(RuntimeError):
    pass


class PingProcessStartError(RuntimeError):
    def __init__(self, *, executable_missing: bool) -> None:
        self.executable_missing = executable_missing
        super().__init__("The Ping process could not be started.")


class PingProcessExecutionError(RuntimeError):
    pass


class PingResolver(Protocol):
    def resolve_forward(self, host: str, timeout_ms: int) -> ResolverResult: ...


@dataclass(frozen=True)
class PingProcessResult:
    stdout: bytes
    stderr: bytes
    return_code: int
    timed_out: bool


class PingProcessRunner:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._processes: dict[int, subprocess.Popen[bytes]] = {}
        self._closed = False

    @property
    def active_process_count(self) -> int:
        with self._lock:
            return len(self._processes)

    def run(
        self,
        command: list[str],
        deadline: float,
    ) -> PingProcessResult:
        with self._lock:
            if self._closed:
                raise PingProcessRunnerUnavailableError(
                    "The Ping process manager is shutting down."
                )
            try:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=False,
                )
            except OSError as error:
                raise PingProcessStartError(
                    executable_missing=isinstance(error, FileNotFoundError),
                ) from error
            process_key = id(process)
            self._processes[process_key] = process

        timed_out = False
        try:
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    self._terminate_and_reap(process)
                    stdout, stderr = process.communicate()
                else:
                    try:
                        stdout, stderr = process.communicate(timeout=remaining)
                    except subprocess.TimeoutExpired:
                        timed_out = True
                        self._terminate_and_reap(process)
                        stdout, stderr = process.communicate()
            except OSError as error:
                raise PingProcessExecutionError(
                    "The Ping process could not be communicated with."
                ) from error

            if process.returncode is None:
                raise PingProcessExecutionError(
                    "The Ping process exited without a return code."
                )
            return PingProcessResult(
                stdout=stdout or b"",
                stderr=stderr or b"",
                return_code=process.returncode,
                timed_out=timed_out,
            )
        finally:
            if process.poll() is None:
                self._terminate_and_reap(process)
            if process.poll() is not None:
                with self._lock:
                    self._processes.pop(process_key, None)

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            processes = tuple(self._processes.values())
        for process in processes:
            self._terminate_and_reap(process)

    @staticmethod
    def _terminate_and_reap(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is None:
            try:
                process.terminate()
            except OSError:
                logger.warning("Could not terminate a managed Ping process.")

        try:
            process.wait(timeout=_PROCESS_TERMINATE_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            if process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    logger.warning("Could not kill a managed Ping process.")
        except OSError:
            logger.warning("Could not wait for a managed Ping process.")

        while process.poll() is None:
            try:
                process.wait(timeout=_PROCESS_KILL_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                continue
            except OSError:
                logger.error("Could not reap a managed Ping process.")
                time.sleep(0.05)


def ping(
    host: str,
    packet_count: int,
    timeout_ms: int,
    resolver: PingResolver,
    process_runner: PingProcessRunner,
    *,
    system: str | None = None,
) -> PingResponse:
    normalized_host = validate_host(host)
    count = validate_packet_count(packet_count)
    timeout = validate_ping_timeout_ms(timeout_ms)
    started_at = datetime.now(UTC)
    started = time.perf_counter()
    deadline = time.monotonic() + PING_ABSOLUTE_DEADLINE_SECONDS
    operating_system = system if system is not None else platform.system()

    if operating_system not in _SUPPORTED_SYSTEMS:
        return _response(
            DiagnosticStatus.UNSUPPORTED,
            host,
            started_at,
            started,
            error=DiagnosticError(
                category=DiagnosticErrorCategory.UNAVAILABLE,
                code=DiagnosticErrorCode.PING_PLATFORM_UNSUPPORTED,
                message="Ping is not supported on this operating system.",
            ),
        )

    executable_name = _ping_executable_name(operating_system)
    executable_path = shutil.which(executable_name)
    if executable_path is None:
        return _response(
            DiagnosticStatus.UNSUPPORTED,
            host,
            started_at,
            started,
            error=DiagnosticError(
                category=DiagnosticErrorCategory.UNAVAILABLE,
                code=DiagnosticErrorCode.PING_EXECUTABLE_UNAVAILABLE,
                message="The Ping executable is not available.",
            ),
        )

    resolution_ms: float | None = None
    try:
        destination = validate_ip_address(normalized_host)
    except DiagnosticsValidationError:
        resolution_started = time.perf_counter()
        remaining_ms = int((deadline - time.monotonic()) * 1000)
        if remaining_ms < 100:
            return _response(
                DiagnosticStatus.TIMEOUT,
                host,
                started_at,
                started,
                error=DiagnosticError(
                    category=DiagnosticErrorCategory.TIMEOUT,
                    code=DiagnosticErrorCode.PING_DEADLINE_EXCEEDED,
                    message="Ping exceeded its absolute operation deadline.",
                ),
            )
        try:
            result = resolver.resolve_forward(
                normalized_host,
                min(DEFAULT_DNS_TIMEOUT_MS, remaining_ms),
            )
        except ResolverTimeoutError:
            resolution_ms = _elapsed_ms(resolution_started)
            return _response(
                DiagnosticStatus.TIMEOUT,
                host,
                started_at,
                started,
                error=DiagnosticError(
                    category=DiagnosticErrorCategory.TIMEOUT,
                    code=DiagnosticErrorCode.DNS_TIMEOUT,
                    message="Hostname resolution exceeded its timeout.",
                ),
                resolution_ms=resolution_ms,
            )
        except ResolverUnavailableError:
            raise
        except ResolverProcessError:
            resolution_ms = _elapsed_ms(resolution_started)
            return _response(
                DiagnosticStatus.ERROR,
                host,
                started_at,
                started,
                error=DiagnosticError(
                    category=DiagnosticErrorCategory.EXECUTION,
                    code=DiagnosticErrorCode.RESOLVER_FAILURE,
                    message="Hostname resolution failed.",
                ),
                resolution_ms=resolution_ms,
            )

        resolution_ms = _elapsed_ms(resolution_started)
        if result.kind is not ResolverResultKind.SUCCESS or not result.addresses:
            failure_kind = (
                ResolverResultKind.NO_ADDRESSES
                if result.kind is ResolverResultKind.SUCCESS
                else result.kind
            )
            code, message = _resolver_error(failure_kind)
            return _response(
                DiagnosticStatus.ERROR,
                host,
                started_at,
                started,
                error=DiagnosticError(
                    category=DiagnosticErrorCategory.DNS,
                    code=code,
                    message=message,
                ),
                resolution_ms=resolution_ms,
            )

        try:
            addresses = [
                validate_ip_address(address) for address in result.addresses
            ]
        except DiagnosticsValidationError:
            return _response(
                DiagnosticStatus.ERROR,
                host,
                started_at,
                started,
                error=DiagnosticError(
                    category=DiagnosticErrorCategory.EXECUTION,
                    code=DiagnosticErrorCode.RESOLVER_FAILURE,
                    message="The resolver returned an invalid IP address.",
                ),
                resolution_ms=resolution_ms,
            )
        destination = next(
            (
                address
                for address in addresses
                if operating_system != "Darwin"
                or isinstance(address, IPv4Address)
            ),
            addresses[0],
        )

    if time.monotonic() >= deadline:
        return _response(
            DiagnosticStatus.TIMEOUT,
            host,
            started_at,
            started,
            resolved_ip=destination,
            resolution_ms=resolution_ms,
            error=DiagnosticError(
                category=DiagnosticErrorCategory.TIMEOUT,
                code=DiagnosticErrorCode.PING_DEADLINE_EXCEEDED,
                message="Ping exceeded its absolute operation deadline.",
            ),
        )

    if operating_system == "Darwin" and isinstance(destination, IPv6Address):
        return _response(
            DiagnosticStatus.UNSUPPORTED,
            host,
            started_at,
            started,
            resolved_ip=destination,
            resolution_ms=resolution_ms,
            error=DiagnosticError(
                category=DiagnosticErrorCategory.UNAVAILABLE,
                code=DiagnosticErrorCode.PING_ADDRESS_FAMILY_UNSUPPORTED,
                message=(
                    "macOS cannot apply the configured per-reply timeout "
                    "to IPv6 Ping targets."
                ),
            ),
        )

    command = build_ping_command(
        operating_system,
        destination,
        count,
        timeout,
        executable_path=executable_path,
    )
    probe_started = time.perf_counter()
    try:
        process_result = process_runner.run(command, deadline)
    except PingProcessRunnerUnavailableError:
        raise
    except PingProcessStartError as error:
        if error.executable_missing:
            return _response(
                DiagnosticStatus.UNSUPPORTED,
                host,
                started_at,
                started,
                resolved_ip=destination,
                resolution_ms=resolution_ms,
                probe_ms=_elapsed_ms(probe_started),
                error=DiagnosticError(
                    category=DiagnosticErrorCategory.UNAVAILABLE,
                    code=DiagnosticErrorCode.PING_EXECUTABLE_UNAVAILABLE,
                    message="The Ping executable is not available.",
                ),
            )
        return _response(
            DiagnosticStatus.ERROR,
            host,
            started_at,
            started,
            resolved_ip=destination,
            resolution_ms=resolution_ms,
            probe_ms=_elapsed_ms(probe_started),
            error=DiagnosticError(
                category=DiagnosticErrorCategory.EXECUTION,
                code=DiagnosticErrorCode.PING_PROCESS_START_FAILED,
                message="The Ping process could not be started.",
            ),
        )
    except PingProcessExecutionError:
        return _response(
            DiagnosticStatus.ERROR,
            host,
            started_at,
            started,
            resolved_ip=destination,
            resolution_ms=resolution_ms,
            probe_ms=_elapsed_ms(probe_started),
            error=DiagnosticError(
                category=DiagnosticErrorCategory.EXECUTION,
                code=DiagnosticErrorCode.PING_PROCESS_FAILED,
                message="The Ping process failed while running.",
            ),
        )

    probe_ms = _elapsed_ms(probe_started)
    parsed = _parse_output(operating_system, process_result)
    if process_result.timed_out:
        return _response(
            DiagnosticStatus.TIMEOUT,
            host,
            started_at,
            started,
            resolved_ip=destination,
            parsed=parsed if parsed.status is not DiagnosticStatus.ERROR else None,
            resolution_ms=resolution_ms,
            probe_ms=probe_ms,
            error=DiagnosticError(
                category=DiagnosticErrorCategory.TIMEOUT,
                code=DiagnosticErrorCode.PING_DEADLINE_EXCEEDED,
                message="Ping exceeded its absolute operation deadline.",
            ),
        )

    if parsed.status is DiagnosticStatus.ERROR:
        return _response(
            DiagnosticStatus.ERROR,
            host,
            started_at,
            started,
            resolved_ip=destination,
            resolution_ms=resolution_ms,
            probe_ms=probe_ms,
            error=DiagnosticError(
                category=DiagnosticErrorCategory.PARSE,
                code=DiagnosticErrorCode.PING_OUTPUT_UNPARSEABLE,
                message=parsed.error_message
                or "Ping output could not be parsed reliably.",
            ),
        )

    if parsed.packets_transmitted is not None and parsed.packets_transmitted != count:
        return _response(
            DiagnosticStatus.ERROR,
            host,
            started_at,
            started,
            resolved_ip=destination,
            parsed=parsed,
            resolution_ms=resolution_ms,
            probe_ms=probe_ms,
            error=DiagnosticError(
                category=DiagnosticErrorCategory.EXECUTION,
                code=DiagnosticErrorCode.PING_UNEXPECTED_EXIT,
                message="Ping did not transmit the requested number of packets.",
            ),
        )

    if _is_unexpected_exit(operating_system, process_result.return_code):
        return _response(
            DiagnosticStatus.ERROR,
            host,
            started_at,
            started,
            resolved_ip=destination,
            parsed=parsed,
            resolution_ms=resolution_ms,
            probe_ms=probe_ms,
            error=DiagnosticError(
                category=DiagnosticErrorCategory.EXECUTION,
                code=DiagnosticErrorCode.PING_PROCESS_FAILED,
                message="The Ping executable exited unexpectedly.",
            ),
        )

    if (
        parsed.status is DiagnosticStatus.SUCCESS
        and _is_no_reply_exit(operating_system, process_result.return_code)
    ):
        return _response(
            DiagnosticStatus.ERROR,
            host,
            started_at,
            started,
            resolved_ip=destination,
            parsed=parsed,
            resolution_ms=resolution_ms,
            probe_ms=probe_ms,
            error=DiagnosticError(
                category=DiagnosticErrorCategory.EXECUTION,
                code=DiagnosticErrorCode.PING_UNEXPECTED_EXIT,
                message="Ping output conflicts with the executable exit status.",
            ),
        )

    return _response(
        parsed.status,
        host,
        started_at,
        started,
        resolved_ip=destination,
        parsed=parsed,
        resolution_ms=resolution_ms,
        probe_ms=probe_ms,
        error=(
            DiagnosticError(
                category=DiagnosticErrorCategory.CONNECTION,
                code=DiagnosticErrorCode.NETWORK_UNREACHABLE,
                message="The destination or its network is unreachable.",
            )
            if parsed.status is DiagnosticStatus.UNREACHABLE
            else (
                DiagnosticError(
                    category=DiagnosticErrorCategory.TIMEOUT,
                    code=DiagnosticErrorCode.CONNECTION_TIMEOUT,
                    message="No Ping replies were received within the configured limits.",
                )
                if parsed.status is DiagnosticStatus.TIMEOUT
                else None
            )
        ),
    )


def build_ping_command(
    system: str,
    destination: str | IPv4Address | IPv6Address,
    packet_count: int,
    timeout_ms: int,
    *,
    executable_path: str | None = None,
) -> list[str]:
    if system not in _SUPPORTED_SYSTEMS:
        raise DiagnosticsValidationError("Ping is not supported on this operating system.")
    address = validate_ip_address(str(destination))
    count = validate_packet_count(packet_count)
    timeout = validate_ping_timeout_ms(timeout_ms)
    if system == "Darwin" and isinstance(address, IPv6Address):
        raise DiagnosticsValidationError(
            "macOS cannot apply the configured per-reply timeout to IPv6 Ping targets."
        )

    executable = executable_path or _ping_executable_name(system)
    address_text = str(address)
    if system == "Windows":
        return [
            executable,
            "-n",
            str(count),
            "-w",
            str(timeout),
            address_text,
        ]
    if system == "Linux":
        seconds = f"{timeout / 1000:.3f}".rstrip("0").rstrip(".")
        return [
            executable,
            "-n",
            "-c",
            str(count),
            "-W",
            seconds,
            address_text,
        ]
    return [
        executable,
        "-n",
        "-c",
        str(count),
        "-W",
        str(timeout),
        address_text,
    ]


def _response(
    status: DiagnosticStatus,
    target: str,
    started_at: datetime,
    started: float,
    *,
    resolved_ip: IPv4Address | IPv6Address | None = None,
    parsed: PingParseResult | None = None,
    resolution_ms: float | None = None,
    probe_ms: float | None = None,
    error: DiagnosticError | None = None,
) -> PingResponse:
    elapsed = _elapsed_ms(started)
    timings: list[TimingMeasurement] = []
    if resolution_ms is not None:
        timings.append(
            TimingMeasurement(
                phase=DiagnosticTimingPhase.RESOLUTION,
                duration_ms=resolution_ms,
            )
        )
    if probe_ms is not None:
        timings.append(
            TimingMeasurement(
                phase=DiagnosticTimingPhase.PROBE,
                duration_ms=probe_ms,
            )
        )
    timings.append(
        TimingMeasurement(
            phase=DiagnosticTimingPhase.TOTAL,
            duration_ms=elapsed,
        )
    )
    return PingResponse(
        metadata=DiagnosticMetadata(
            operation=DiagnosticOperation.PING,
            target=target,
            started_at=started_at,
            completed_at=datetime.now(UTC),
            duration_ms=elapsed,
        ),
        status=status,
        target=target,
        resolved_ip=resolved_ip,
        address_family=_address_family(resolved_ip),
        packets_transmitted=parsed.packets_transmitted if parsed else None,
        packets_received=parsed.packets_received if parsed else None,
        packet_loss_percentage=parsed.packet_loss_percentage if parsed else None,
        minimum_latency_ms=parsed.minimum_latency_ms if parsed else None,
        average_latency_ms=parsed.average_latency_ms if parsed else None,
        maximum_latency_ms=parsed.maximum_latency_ms if parsed else None,
        elapsed_ms=elapsed,
        error=error,
        timings=timings,
    )


def _address_family(
    address: IPv4Address | IPv6Address | None,
) -> DiagnosticAddressFamily | None:
    if isinstance(address, IPv4Address):
        return DiagnosticAddressFamily.IPV4
    if isinstance(address, IPv6Address):
        return DiagnosticAddressFamily.IPV6
    return None


def _parse_output(system: str, result: PingProcessResult) -> PingParseResult:
    encoding = locale.getpreferredencoding(False) or "utf-8"
    output = (result.stdout + b"\n" + result.stderr).decode(
        encoding,
        errors="replace",
    )
    if system == "Windows":
        return parse_windows_ping_output(output)
    if system == "Linux":
        return parse_linux_ping_output(output)
    return parse_macos_ping_output(output)


def _resolver_error(
    kind: ResolverResultKind,
) -> tuple[DiagnosticErrorCode, str]:
    if kind is ResolverResultKind.NAME_NOT_FOUND:
        return DiagnosticErrorCode.NAME_NOT_FOUND, "The hostname was not found."
    if kind is ResolverResultKind.NO_ADDRESSES:
        return DiagnosticErrorCode.NO_ADDRESSES, "The hostname has no usable IP addresses."
    if kind is ResolverResultKind.TEMPORARY_FAILURE:
        return (
            DiagnosticErrorCode.TEMPORARY_RESOLVER_FAILURE,
            "The resolver reported a temporary failure.",
        )
    return DiagnosticErrorCode.RESOLVER_FAILURE, "Hostname resolution failed."


def _ping_executable_name(system: str) -> str:
    if system == "Windows":
        return "ping.exe"
    return "ping"


def _is_unexpected_exit(system: str, return_code: int) -> bool:
    if system in {"Windows", "Linux"}:
        return return_code not in {0, 1}
    return return_code not in {0, 2}


def _is_no_reply_exit(system: str, return_code: int) -> bool:
    if system in {"Windows", "Linux"}:
        return return_code == 1
    return return_code == 2


def _elapsed_ms(started: float) -> float:
    return max(0.0, (time.perf_counter() - started) * 1000)
