import asyncio
import subprocess
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError

from app import main
from app.main import app
from app.schemas.diagnostics import (
    DiagnosticErrorCode,
    DiagnosticStatus,
    PingRequest,
)
from app.services.diagnostics import capabilities, ping as ping_module
from app.services.diagnostics.admission import (
    DiagnosticsAdmission,
)
from app.services.diagnostics.ping import (
    PingProcessResult,
    PingProcessExecutionError,
    PingProcessRunner,
    PingProcessStartError,
    build_ping_command,
    ping,
)
from app.services.diagnostics.ping_parsers import (
    parse_linux_ping_output,
    parse_macos_ping_output,
    parse_windows_ping_output,
)
from app.services.diagnostics.resolver import (
    ResolverResult,
    ResolverResultKind,
    ResolverTimeoutError,
)


class FakeResolver:
    available = True

    def __init__(
        self,
        result: ResolverResult | Exception | None = None,
    ) -> None:
        self.result = result or ResolverResult(
            ResolverResultKind.SUCCESS,
            addresses=("192.0.2.8", "2001:db8::8"),
        )
        self.forward_calls: list[tuple[str, int]] = []

    def resolve_forward(self, host: str, timeout_ms: int) -> ResolverResult:
        self.forward_calls.append((host, timeout_ms))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FakeRunner:
    def __init__(self, result: PingProcessResult | Exception) -> None:
        self.result = result
        self.commands: list[tuple[list[str], float]] = []

    def run(self, command: list[str], deadline: float) -> PingProcessResult:
        self.commands.append((command, deadline))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _ping_result(
    output: bytes,
    *,
    return_code: int = 0,
    timed_out: bool = False,
) -> PingProcessResult:
    return PingProcessResult(
        stdout=output,
        stderr=b"",
        return_code=return_code,
        timed_out=timed_out,
    )


@pytest.mark.parametrize(
    ("system", "expected"),
    [
        (
            "Windows",
            ["ping.exe", "-n", "4", "-w", "750", "192.0.2.8"],
        ),
        (
            "Linux",
            ["ping", "-n", "-c", "4", "-W", "0.75", "192.0.2.8"],
        ),
        (
            "Darwin",
            ["ping", "-n", "-c", "4", "-W", "750", "192.0.2.8"],
        ),
    ],
)
def test_build_ping_command_uses_platform_arguments_and_numeric_target(
    system: str,
    expected: list[str],
) -> None:
    assert build_ping_command(system, "192.0.2.8", 4, 750) == expected


def test_build_ping_command_validates_target_and_limits() -> None:
    with pytest.raises(ValueError):
        build_ping_command("Linux", "example.test", 1, 1000)
    with pytest.raises(ValueError):
        build_ping_command("Linux", "192.0.2.8", 11, 1000)
    with pytest.raises(ValueError):
        build_ping_command("Linux", "192.0.2.8", 1, 99)
    with pytest.raises(ValueError):
        build_ping_command("FreeBSD", "192.0.2.8", 1, 1000)
    with pytest.raises(ValueError):
        build_ping_command("Darwin", "2001:db8::8", 1, 1000)


@pytest.mark.parametrize(
    ("body", "status", "transmitted", "received", "loss", "latencies"),
    [
        (
            """Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Minimum = 1ms, Maximum = 3ms, Average = 2ms""",
            DiagnosticStatus.SUCCESS,
            4,
            4,
            0,
            (1, 2, 3),
        ),
        (
            """Packets: Sent = 4, Received = 0, Lost = 4 (100% loss),""",
            DiagnosticStatus.TIMEOUT,
            4,
            0,
            100,
            (None, None, None),
        ),
        (
            """Packets: Sent = 4, Received = 3, Lost = 1 (25% loss),
Minimum = 1ms, Maximum = 4ms, Average = 2ms""",
            DiagnosticStatus.PARTIAL,
            4,
            3,
            25,
            (1, 2, 4),
        ),
    ],
)
def test_windows_parser_extracts_packet_and_latency_statistics(
    body: str,
    status: DiagnosticStatus,
    transmitted: int,
    received: int,
    loss: float,
    latencies: tuple[float | None, float | None, float | None],
) -> None:
    result = parse_windows_ping_output(body)

    assert result.status is status
    assert result.packets_transmitted == transmitted
    assert result.packets_received == received
    assert result.packet_loss_percentage == loss
    assert (
        result.minimum_latency_ms,
        result.average_latency_ms,
        result.maximum_latency_ms,
    ) == latencies


@pytest.mark.parametrize(
    ("parser", "body", "status", "received"),
    [
        (
            parse_windows_ping_output,
            "Reply from 192.0.2.1: Destination host unreachable.",
            DiagnosticStatus.UNREACHABLE,
            None,
        ),
        (
            parse_linux_ping_output,
            """From 192.0.2.1 icmp_seq=1 Destination Host Unreachable
2 packets transmitted, 0 received, +2 errors, 100% packet loss""",
            DiagnosticStatus.UNREACHABLE,
            0,
        ),
        (
            parse_macos_ping_output,
            "ping: sendto: No route to host",
            DiagnosticStatus.UNREACHABLE,
            None,
        ),
    ],
)
def test_platform_parsers_recognize_unreachable_output(
    parser: Callable[[str], Any],
    body: str,
    status: DiagnosticStatus,
    received: int | None,
) -> None:
    result = parser(body)
    assert result.status is status
    assert result.packets_received == received
    if status is DiagnosticStatus.UNREACHABLE and "packets transmitted" in body:
        assert result.packets_transmitted == 2
        assert result.packet_loss_percentage == 100


@pytest.mark.parametrize(
    ("parser", "body"),
    [
        (
            parse_windows_ping_output,
            """Sent = 2, Received = 2, Lost = 0 (0% loss)
Minimum = 0.100ms, Maximum = 0.300ms, Average = 0.200ms""",
        ),
        (
            parse_linux_ping_output,
            """2 packets transmitted, 2 received, 0% packet loss
rtt min/avg/max/mdev = 0.100/0.200/0.300/0.010 ms""",
        ),
        (
            parse_macos_ping_output,
            """2 packets transmitted, 2 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 0.100/0.200/0.300/0.010 ms""",
        ),
    ],
)
def test_platform_parsers_accept_statistics_with_numeric_structure(
    parser: Callable[[str], Any],
    body: str,
) -> None:
    result = parser(body)
    assert result.status is DiagnosticStatus.SUCCESS
    assert result.packets_transmitted == 2
    assert result.packets_received == 2
    assert result.packet_loss_percentage == 0
    assert result.minimum_latency_ms == 0.1
    assert result.average_latency_ms == 0.2
    assert result.maximum_latency_ms == 0.3


@pytest.mark.parametrize(
    "parser",
    [
        parse_windows_ping_output,
        parse_linux_ping_output,
        parse_macos_ping_output,
    ],
)
def test_parsers_do_not_invent_measurements_for_incomplete_or_malformed_output(
    parser: Callable[[str], Any],
) -> None:
    incomplete = parser("Reply from 192.0.2.1: time=1ms")
    malformed = parser("Packets: Sent = 2, Received = 3 (0% loss)")

    assert incomplete.status is DiagnosticStatus.ERROR
    assert incomplete.packets_transmitted is None
    assert incomplete.minimum_latency_ms is None
    assert malformed.status is DiagnosticStatus.ERROR
    assert malformed.packets_received is None


@pytest.mark.parametrize(
    ("parser", "partial_output", "loss_output"),
    [
        (
            parse_linux_ping_output,
            "3 packets transmitted, 2 received, 33.3% packet loss",
            "3 packets transmitted, 0 received, 100% packet loss",
        ),
        (
            parse_macos_ping_output,
            "3 packets transmitted, 2 packets received, 33.3% packet loss",
            "3 packets transmitted, 0 packets received, 100.0% packet loss",
        ),
    ],
)
def test_unix_parsers_classify_partial_and_complete_packet_loss(
    parser: Callable[[str], Any],
    partial_output: str,
    loss_output: str,
) -> None:
    partial = parser(partial_output)
    loss = parser(loss_output)

    assert partial.status is DiagnosticStatus.PARTIAL
    assert partial.packets_transmitted == 3
    assert partial.packets_received == 2
    assert partial.packet_loss_percentage == pytest.approx(100 / 3)
    assert loss.status is DiagnosticStatus.TIMEOUT
    assert loss.packets_transmitted == 3
    assert loss.packets_received == 0
    assert loss.packet_loss_percentage == 100
    assert loss.average_latency_ms is None


@pytest.mark.parametrize(
    ("parser", "body"),
    [
        (
            parse_windows_ping_output,
            "Pakete: Gesendet = 2, Empfangen = 2, Verloren = 0 (0% Verlust)",
        ),
        (
            parse_linux_ping_output,
            "2 Pakete gesendet, 2 empfangen, 0% Paketverlust",
        ),
        (
            parse_macos_ping_output,
            "2 Pakete gesendet, 2 Pakete empfangen, 0,0% Paketverlust",
        ),
    ],
)
def test_parsers_read_localized_statistics_from_numeric_structure(
    parser: Callable[[str], Any],
    body: str,
) -> None:
    result = parser(body)
    assert result.status is DiagnosticStatus.SUCCESS
    assert result.packets_transmitted == 2
    assert result.packets_received == 2
    assert result.packet_loss_percentage == 0


@pytest.mark.parametrize(
    ("parser", "body"),
    [
        (
            parse_windows_ping_output,
            "Sent = 2, Received = 2, Lost = 0 (50% loss)",
        ),
        (
            parse_linux_ping_output,
            "2 packets transmitted, 2 received, 50% packet loss",
        ),
        (
            parse_macos_ping_output,
            "2 packets transmitted, 2 packets received, 50% packet loss",
        ),
    ],
)
def test_parsers_reject_conflicting_packet_loss_statistics(
    parser: Callable[[str], Any],
    body: str,
) -> None:
    result = parser(body)
    assert result.status is DiagnosticStatus.ERROR
    assert result.packets_transmitted is None


def test_ping_request_validates_host_and_numeric_bounds() -> None:
    assert PingRequest(
        host="192.0.2.8",
        packet_count=1,
        timeout_ms=100,
    ).host == "192.0.2.8"
    assert PingRequest(
        host="EXAMPLE.test.",
        packet_count=10,
        timeout_ms=5000,
    ).host == "EXAMPLE.test."

    for request in (
        {"host": "bad host", "packet_count": 1, "timeout_ms": 100},
        {"host": "example.test", "packet_count": 0, "timeout_ms": 100},
        {"host": "example.test", "packet_count": 11, "timeout_ms": 100},
        {"host": "example.test", "packet_count": 1, "timeout_ms": 99},
        {"host": "example.test", "packet_count": 1, "timeout_ms": 5001},
    ):
        with pytest.raises(ValidationError):
            PingRequest(**request)


def test_ping_uses_numeric_addresses_and_skips_dns_for_ip_literals(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")
    resolver = FakeResolver()
    runner = FakeRunner(
        _ping_result(
            b"2 packets transmitted, 2 received, 0% packet loss\n"
            b"rtt min/avg/max/mdev = 0.100/0.200/0.300/0.010 ms"
        )
    )

    result = ping("192.0.2.8", 2, 500, resolver, runner, system="Linux")

    assert result.status is DiagnosticStatus.SUCCESS
    assert result.target == "192.0.2.8"
    assert str(result.resolved_ip) == "192.0.2.8"
    assert result.address_family.value == "ipv4"
    assert resolver.forward_calls == []
    assert runner.commands[0][0][-1] == "192.0.2.8"
    assert result.average_latency_ms == 0.2


def test_ping_resolves_hostname_and_reports_original_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")
    resolver = FakeResolver()
    runner = FakeRunner(
        _ping_result(
            b"1 packets transmitted, 1 received, 0% packet loss\n"
            b"rtt min/avg/max/mdev = 0.100/0.100/0.100/0.000 ms"
        )
    )

    result = ping("Router.Example.test", 1, 1000, resolver, runner, system="Linux")

    assert result.status is DiagnosticStatus.SUCCESS
    assert result.target == "Router.Example.test"
    assert resolver.forward_calls[0][0] == "router.example.test"
    assert runner.commands[0][0][-1] == "192.0.2.8"
    assert any(item.phase.value == "resolution" for item in result.timings)


def test_ping_returns_dns_failure_without_starting_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")
    resolver = FakeResolver(ResolverResult(ResolverResultKind.NAME_NOT_FOUND))
    runner = FakeRunner(_ping_result(b""))

    result = ping("missing.example.test", 1, 500, resolver, runner, system="Linux")

    assert result.status is DiagnosticStatus.ERROR
    assert result.error.code is DiagnosticErrorCode.NAME_NOT_FOUND
    assert runner.commands == []


def test_ping_classifies_absolute_deadline_and_preserves_known_measurements(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")
    runner = FakeRunner(
        _ping_result(
            b"2 packets transmitted, 1 received, 50% packet loss\n"
            b"rtt min/avg/max/mdev = 0.100/0.100/0.100/0.000 ms",
            timed_out=True,
        )
    )

    result = ping(
        "192.0.2.8",
        2,
        500,
        FakeResolver(),
        runner,
        system="Linux",
    )

    assert result.status is DiagnosticStatus.TIMEOUT
    assert result.error.code is DiagnosticErrorCode.PING_DEADLINE_EXCEEDED
    assert result.packets_transmitted == 2
    assert result.packets_received == 1


def test_ping_rejects_statistics_for_fewer_packets_than_requested(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")
    runner = FakeRunner(
        _ping_result(
            b"1 packets transmitted, 1 received, 0% packet loss\n"
            b"rtt min/avg/max/mdev = 0.100/0.100/0.100/0.000 ms"
        )
    )

    result = ping("192.0.2.8", 2, 500, FakeResolver(), runner, system="Linux")

    assert result.status is DiagnosticStatus.ERROR
    assert result.error.code is DiagnosticErrorCode.PING_UNEXPECTED_EXIT
    assert result.packets_transmitted == 1


@pytest.mark.parametrize(
    ("output", "return_code", "expected_status", "expected_error"),
    [
        (
            b"2 packets transmitted, 1 received, 50% packet loss",
            1,
            DiagnosticStatus.PARTIAL,
            None,
        ),
        (
            b"1 packets transmitted, 1 received, 0% packet loss",
            2,
            DiagnosticStatus.ERROR,
            DiagnosticErrorCode.PING_PROCESS_FAILED,
        ),
    ],
)
def test_ping_uses_both_parsed_output_and_exit_status(
    monkeypatch: pytest.MonkeyPatch,
    output: bytes,
    return_code: int,
    expected_status: DiagnosticStatus,
    expected_error: DiagnosticErrorCode | None,
) -> None:
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")
    runner = FakeRunner(_ping_result(output, return_code=return_code))

    packet_count = 2 if return_code == 1 else 1
    result = ping(
        "192.0.2.8",
        packet_count,
        500,
        FakeResolver(),
        runner,
        system="Linux",
    )

    assert result.status is expected_status
    assert (result.error.code if result.error else None) is expected_error


def test_ping_maps_process_start_failure_to_safe_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")
    runner = FakeRunner(PingProcessStartError(executable_missing=False))

    result = ping("192.0.2.8", 1, 500, FakeResolver(), runner, system="Linux")

    assert result.status is DiagnosticStatus.ERROR
    assert result.error.code is DiagnosticErrorCode.PING_PROCESS_START_FAILED


def test_ping_rejects_unavailable_executable_before_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: None)
    resolver = FakeResolver()
    result = ping("router.example.test", 1, 500, resolver, FakeRunner(_ping_result(b"")), system="Linux")

    assert result.status is DiagnosticStatus.UNSUPPORTED
    assert result.error.code is DiagnosticErrorCode.PING_EXECUTABLE_UNAVAILABLE
    assert resolver.forward_calls == []


def test_macos_ipv6_ping_is_unsupported_when_timeout_cannot_be_enforced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/sbin/ping")
    resolver = FakeResolver(
        ResolverResult(
            ResolverResultKind.SUCCESS,
            addresses=("2001:db8::8",),
        )
    )
    runner = FakeRunner(_ping_result(b""))

    result = ping("ipv6.example.test", 1, 500, resolver, runner, system="Darwin")

    assert result.status is DiagnosticStatus.UNSUPPORTED
    assert result.error.code is DiagnosticErrorCode.PING_ADDRESS_FAMILY_UNSUPPORTED
    assert runner.commands == []


def test_macos_ping_prefers_available_ipv4_address_for_dual_stack_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/sbin/ping")
    resolver = FakeResolver(
        ResolverResult(
            ResolverResultKind.SUCCESS,
            addresses=("2001:db8::8", "192.0.2.8"),
        )
    )
    runner = FakeRunner(
        _ping_result(
            b"1 packets transmitted, 1 packets received, 0% packet loss\n"
            b"round-trip min/avg/max/stddev = 0.100/0.100/0.100/0.000 ms"
        )
    )

    result = ping("dual.example.test", 1, 500, resolver, runner, system="Darwin")

    assert result.status is DiagnosticStatus.SUCCESS
    assert str(result.resolved_ip) == "192.0.2.8"
    assert runner.commands[0][0][-1] == "192.0.2.8"


class ImmediateProcess:
    def __init__(self) -> None:
        self.returncode = 0
        self.terminated = False
        self.killed = False
        self.waited = False

    def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
        del timeout
        return b"result", b""

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = -15

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        self.waited = True
        return self.returncode


def test_process_runner_completes_and_uses_shell_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = ImmediateProcess()
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_popen(command: list[str], **kwargs: Any) -> ImmediateProcess:
        calls.append((command, kwargs))
        return fake

    monkeypatch.setattr(ping_module.subprocess, "Popen", fake_popen)
    runner = PingProcessRunner()

    result = runner.run(["ping", "192.0.2.8"], time.monotonic() + 1)

    assert result.stdout == b"result"
    assert result.return_code == 0
    assert not result.timed_out
    assert calls[0][1]["shell"] is False
    assert runner.active_process_count == 0


def test_process_runner_handles_start_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_popen(*_args: object, **_kwargs: object) -> None:
        raise FileNotFoundError("ping")

    monkeypatch.setattr(ping_module.subprocess, "Popen", fake_popen)

    with pytest.raises(PingProcessStartError) as error:
        PingProcessRunner().run(["ping"], time.monotonic() + 1)

    assert error.value.executable_missing


class TimeoutProcess(ImmediateProcess):
    def __init__(self) -> None:
        super().__init__()
        self.returncode = None
        self.communicate_count = 0

    def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
        self.communicate_count += 1
        if self.communicate_count == 1:
            raise subprocess.TimeoutExpired("ping", timeout)
        return b"terminated", b""

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout: float | None = None) -> int:
        self.waited = True
        if self.returncode is None:
            raise subprocess.TimeoutExpired("ping", timeout)
        return self.returncode


def test_process_runner_terminates_kills_and_reaps_after_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = TimeoutProcess()
    monkeypatch.setattr(ping_module.subprocess, "Popen", lambda *_args, **_kwargs: fake)
    runner = PingProcessRunner()

    result = runner.run(["ping"], time.monotonic() + 0.01)

    assert result.timed_out
    assert result.stdout == b"terminated"
    assert fake.terminated
    assert fake.killed
    assert fake.waited
    assert runner.active_process_count == 0


def test_process_runner_marks_expired_deadline_as_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = ImmediateProcess()
    monkeypatch.setattr(ping_module.subprocess, "Popen", lambda *_args, **_kwargs: fake)

    result = PingProcessRunner().run(["ping"], time.monotonic() - 1)

    assert result.timed_out
    assert result.stdout == b"result"


class BlockingProcess(ImmediateProcess):
    def __init__(self) -> None:
        super().__init__()
        self.returncode = None
        self.started = threading.Event()

    def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
        del timeout
        self.started.set()
        while self.returncode is None:
            time.sleep(0.005)
        return b"", b""

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = -15


class CancellableRequestProcess(ImmediateProcess):
    def __init__(self) -> None:
        super().__init__()
        self.returncode = None
        self.started = threading.Event()
        self.finish = threading.Event()

    def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
        self.started.set()
        if not self.finish.wait(timeout):
            raise subprocess.TimeoutExpired("ping", timeout)
        return (
            b"1 packets transmitted, 1 received, 0% packet loss\n"
            b"rtt min/avg/max/mdev = 0.100/0.100/0.100/0.000 ms",
            b"",
        )

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        self.waited = True
        return self.returncode


def test_process_runner_shutdown_terminates_managed_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = BlockingProcess()
    monkeypatch.setattr(ping_module.subprocess, "Popen", lambda *_args, **_kwargs: fake)
    runner = PingProcessRunner()
    results: list[PingProcessResult] = []
    thread = threading.Thread(
        target=lambda: results.append(
            runner.run(["ping"], time.monotonic() + 10)
        )
    )
    thread.start()
    assert fake.started.wait(1)
    runner.shutdown()
    thread.join(1)

    assert not thread.is_alive()
    assert fake.terminated
    assert runner.active_process_count == 0
    with pytest.raises(RuntimeError):
        runner.run(["ping"], time.monotonic() + 1)


def test_client_cancellation_does_not_release_ping_lease_while_process_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admission = DiagnosticsAdmission()
    process = CancellableRequestProcess()
    monkeypatch.setattr(
        ping_module.subprocess,
        "Popen",
        lambda *_args, **_kwargs: process,
    )
    monkeypatch.setattr(app.state, "diagnostics_admission", admission, raising=False)
    monkeypatch.setattr(app.state, "dns_resolver", FakeResolver(), raising=False)
    monkeypatch.setattr(
        app.state,
        "ping_process_runner",
        PingProcessRunner(),
        raising=False,
    )
    monkeypatch.setattr(ping_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")

    async def request_then_cancel() -> int:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            task = asyncio.create_task(
                client.post(
                    "/api/diagnostics/ping",
                    json={
                        "host": "192.0.2.8",
                        "packet_count": 1,
                        "timeout_ms": 500,
                    },
                )
            )
            assert await asyncio.to_thread(process.started.wait, 1)
            task.cancel()
            await asyncio.sleep(0.02)
            active_during_cancel = admission.snapshot.diagnostics
            process.returncode = 0
            process.finish.set()
            try:
                await task
            except asyncio.CancelledError:
                pass
            return active_during_cancel

    active_during_cancel = asyncio.run(request_then_cancel())

    assert active_during_cancel == 1
    assert admission.snapshot.diagnostics == 0
    assert process.finish.is_set()


def test_ping_capability_requires_supported_os_and_executable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(capabilities.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        capabilities.shutil,
        "which",
        lambda name: "/usr/bin/ping" if name == "ping" else None,
    )

    response = capabilities.get_diagnostics_capabilities()
    ping_capability = next(
        item for item in response.operations if item.operation.value == "ping"
    )

    assert ping_capability.implemented
    assert ping_capability.available
    assert ping_capability.executable_available
    assert "ping" in [item.value for item in response.supported_operations]

    monkeypatch.setattr(capabilities.platform, "system", lambda: "FreeBSD")
    unsupported = capabilities.get_diagnostics_capabilities()
    unsupported_ping = next(
        item for item in unsupported.operations if item.operation.value == "ping"
    )
    assert not unsupported_ping.implemented
    assert not unsupported_ping.available


def test_app_lifespan_manages_ping_process_runner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shutdown_calls: list[str] = []

    class FakeScanManager:
        def __init__(self, _retention: int) -> None:
            pass

        def shutdown(self) -> None:
            shutdown_calls.append("scan")

    class FakeResolverManager:
        def __init__(self, _admission: DiagnosticsAdmission) -> None:
            self.available = True

        def shutdown(self) -> None:
            shutdown_calls.append("resolver")

    class FakePingRunner:
        def shutdown(self) -> None:
            shutdown_calls.append("ping")

    monkeypatch.setattr(main, "ScanManager", FakeScanManager)
    monkeypatch.setattr(main, "DnsResolver", FakeResolverManager)
    monkeypatch.setattr(main, "PingProcessRunner", FakePingRunner)
    application = FastAPI()

    async def exercise() -> None:
        async with main.lifespan(application):
            assert isinstance(application.state.ping_process_runner, FakePingRunner)

    asyncio.run(exercise())
    assert shutdown_calls == ["ping", "resolver", "scan"]


def test_ping_api_returns_typed_success_and_releases_admission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admission = DiagnosticsAdmission()
    resolver = FakeResolver()
    output = (
        b"1 packets transmitted, 1 received, 0% packet loss\n"
        b"rtt min/avg/max/mdev = 0.100/0.100/0.100/0.000 ms"
    )
    runner = FakeRunner(_ping_result(output))
    monkeypatch.setattr(app.state, "diagnostics_admission", admission, raising=False)
    monkeypatch.setattr(app.state, "dns_resolver", resolver, raising=False)
    monkeypatch.setattr(app.state, "ping_process_runner", runner, raising=False)
    monkeypatch.setattr(ping_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")

    async def request_ping() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/ping",
                json={
                    "host": "192.0.2.8",
                    "packet_count": 1,
                    "timeout_ms": 500,
                },
            )

    response = asyncio.run(request_ping())

    assert response.status_code == 200
    assert response.json()["status"] == "success"
    assert response.json()["target"] == "192.0.2.8"
    assert response.json()["resolved_ip"] == "192.0.2.8"
    assert response.json()["packets_received"] == 1
    assert response.json()["average_latency_ms"] == 0.1
    assert admission.snapshot.diagnostics == 0


@pytest.mark.parametrize(
    "body",
    [
        {"host": "bad host", "packet_count": 1, "timeout_ms": 500},
        {"host": "router.local", "packet_count": 0, "timeout_ms": 500},
        {"host": "router.local", "packet_count": 1, "timeout_ms": 50},
    ],
)
def test_ping_api_rejects_invalid_request_before_resolver_or_process_use(
    monkeypatch: pytest.MonkeyPatch,
    body: dict[str, object],
) -> None:
    resolver = FakeResolver()
    runner = FakeRunner(_ping_result(b""))
    monkeypatch.setattr(
        app.state,
        "diagnostics_admission",
        DiagnosticsAdmission(),
        raising=False,
    )
    monkeypatch.setattr(app.state, "dns_resolver", resolver, raising=False)
    monkeypatch.setattr(app.state, "ping_process_runner", runner, raising=False)

    async def request_ping() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post("/api/diagnostics/ping", json=body)

    response = asyncio.run(request_ping())
    assert response.status_code == 422
    assert resolver.forward_calls == []
    assert runner.commands == []


def test_ping_api_reports_dns_failure_and_releases_admission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admission = DiagnosticsAdmission()
    resolver = FakeResolver(ResolverTimeoutError())
    runner = FakeRunner(_ping_result(b""))
    monkeypatch.setattr(app.state, "diagnostics_admission", admission, raising=False)
    monkeypatch.setattr(app.state, "dns_resolver", resolver, raising=False)
    monkeypatch.setattr(app.state, "ping_process_runner", runner, raising=False)
    monkeypatch.setattr(ping_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")

    async def request_ping() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/ping",
                json={
                    "host": "router.example.test",
                    "packet_count": 1,
                    "timeout_ms": 500,
                },
            )

    response = asyncio.run(request_ping())
    assert response.status_code == 200
    assert response.json()["status"] == "timeout"
    assert response.json()["error"]["code"] == "dns_timeout"
    assert admission.snapshot.diagnostics == 0
    assert runner.commands == []


def test_ping_api_returns_unsupported_when_executable_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admission = DiagnosticsAdmission()
    runner = FakeRunner(_ping_result(b""))
    monkeypatch.setattr(app.state, "diagnostics_admission", admission, raising=False)
    monkeypatch.setattr(app.state, "dns_resolver", FakeResolver(), raising=False)
    monkeypatch.setattr(app.state, "ping_process_runner", runner, raising=False)
    monkeypatch.setattr(ping_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: None)

    async def request_ping() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/ping",
                json={
                    "host": "192.0.2.8",
                    "packet_count": 1,
                    "timeout_ms": 500,
                },
            )

    response = asyncio.run(request_ping())
    assert response.status_code == 200
    assert response.json()["status"] == "unsupported"
    assert response.json()["error"]["code"] == "ping_executable_unavailable"
    assert admission.snapshot.diagnostics == 0
    assert runner.commands == []


def test_ping_api_returns_absolute_timeout_after_process_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admission = DiagnosticsAdmission()
    process = TimeoutProcess()
    monkeypatch.setattr(
        ping_module.subprocess,
        "Popen",
        lambda *_args, **_kwargs: process,
    )
    runner = PingProcessRunner()
    monkeypatch.setattr(app.state, "diagnostics_admission", admission, raising=False)
    monkeypatch.setattr(app.state, "dns_resolver", FakeResolver(), raising=False)
    monkeypatch.setattr(app.state, "ping_process_runner", runner, raising=False)
    monkeypatch.setattr(ping_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")

    async def request_ping() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/ping",
                json={
                    "host": "192.0.2.8",
                    "packet_count": 1,
                    "timeout_ms": 500,
                },
            )

    response = asyncio.run(request_ping())

    assert response.status_code == 200
    assert response.json()["status"] == "timeout"
    assert response.json()["error"]["code"] == "ping_deadline_exceeded"
    assert process.terminated
    assert process.killed
    assert process.waited
    assert runner.active_process_count == 0
    assert admission.snapshot.diagnostics == 0


def test_ping_api_releases_admission_after_process_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admission = DiagnosticsAdmission()
    monkeypatch.setattr(app.state, "diagnostics_admission", admission, raising=False)
    monkeypatch.setattr(app.state, "dns_resolver", FakeResolver(), raising=False)
    monkeypatch.setattr(
        app.state,
        "ping_process_runner",
        FakeRunner(PingProcessExecutionError("failed")),
        raising=False,
    )
    monkeypatch.setattr(ping_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ping_module.shutil, "which", lambda _name: "/usr/bin/ping")

    async def request_ping() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/ping",
                json={
                    "host": "192.0.2.8",
                    "packet_count": 1,
                    "timeout_ms": 500,
                },
            )

    response = asyncio.run(request_ping())
    assert response.status_code == 200
    assert response.json()["status"] == "error"
    assert response.json()["error"]["code"] == "ping_process_failed"
    assert admission.snapshot.diagnostics == 0


def test_ping_api_rejects_when_global_admission_is_full(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admission = DiagnosticsAdmission()
    leases = [admission.acquire_operation() for _ in range(4)]
    monkeypatch.setattr(app.state, "diagnostics_admission", admission, raising=False)
    monkeypatch.setattr(app.state, "dns_resolver", FakeResolver(), raising=False)
    monkeypatch.setattr(
        app.state,
        "ping_process_runner",
        FakeRunner(_ping_result(b"")),
        raising=False,
    )

    async def request_ping() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/ping",
                json={
                    "host": "192.0.2.8",
                    "packet_count": 1,
                    "timeout_ms": 500,
                },
            )

    response = asyncio.run(request_ping())
    for lease in leases:
        lease.release()

    assert response.status_code == 429
    assert response.json()["detail"]["resource"] == "diagnostics"
    assert admission.snapshot.diagnostics == 0


def test_ping_api_reports_missing_runner_as_service_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        app.state,
        "diagnostics_admission",
        DiagnosticsAdmission(),
        raising=False,
    )
    monkeypatch.setattr(app.state, "dns_resolver", FakeResolver(), raising=False)
    if hasattr(app.state, "ping_process_runner"):
        delattr(app.state, "ping_process_runner")

    async def request_ping() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/ping",
                json={
                    "host": "192.0.2.8",
                    "packet_count": 1,
                    "timeout_ms": 500,
                },
            )

    response = asyncio.run(request_ping())
    assert response.status_code == 503
