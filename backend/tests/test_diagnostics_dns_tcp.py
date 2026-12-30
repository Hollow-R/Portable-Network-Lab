import errno
import ipaddress
import queue
import socket
import time
from collections.abc import Callable
from threading import Event, Thread
from typing import Any

import pytest

from app.schemas.diagnostics import (
    DiagnosticErrorCode,
    DiagnosticStatus,
    DiagnosticTimingPhase,
)
from app.services.diagnostics import resolver as resolver_module
from app.services.diagnostics import tcp
from app.services.diagnostics.admission import DiagnosticsAdmission
from app.services.diagnostics.dns import resolve_dns, resolve_reverse_dns
from app.services.diagnostics.resolver import (
    DnsResolver,
    ResolverResult,
    ResolverResultKind,
    ResolverTimeoutError,
)
from app.services.diagnostics.validation import MAX_TCP_ADDRESS_ATTEMPTS


class StubResolver:
    def __init__(
        self,
        forward_result: ResolverResult | Exception | None = None,
        reverse_result: ResolverResult | Exception | None = None,
    ) -> None:
        self.forward_result = forward_result or ResolverResult(
            ResolverResultKind.SUCCESS,
            addresses=("192.0.2.10", "2001:db8::10"),
        )
        self.reverse_result = reverse_result or ResolverResult(
            ResolverResultKind.NAME_NOT_FOUND
        )
        self.forward_calls: list[tuple[str, int]] = []
        self.reverse_calls: list[tuple[str, int]] = []

    def resolve_forward(self, host: str, timeout_ms: int) -> ResolverResult:
        self.forward_calls.append((host, timeout_ms))
        if isinstance(self.forward_result, Exception):
            raise self.forward_result
        return self.forward_result

    def resolve_reverse(self, address: str, timeout_ms: int) -> ResolverResult:
        self.reverse_calls.append((address, timeout_ms))
        if isinstance(self.reverse_result, Exception):
            raise self.reverse_result
        return self.reverse_result


class FakeConnection:
    def __init__(self, messages: queue.Queue[object]) -> None:
        self.messages = messages

    def send(self, message: object) -> None:
        self.messages.put(message)

    def poll(self) -> bool:
        return not self.messages.empty()

    def recv(self) -> object:
        try:
            return self.messages.get_nowait()
        except queue.Empty:
            raise EOFError from None

    def close(self) -> None:
        return


class FakeProcess:
    _next_pid = 1000

    def __init__(
        self,
        target: Callable[..., object],
        args: tuple[object, ...],
        terminated: Event,
    ) -> None:
        self.target = target
        self.args = args
        self.terminated = terminated
        self.pid: int | None = None
        self.exitcode: int | None = None
        self._thread: Thread | None = None

    def start(self) -> None:
        self.pid = FakeProcess._next_pid
        FakeProcess._next_pid += 1

        def run_target() -> None:
            try:
                self.target(*self.args)
            except BaseException:
                self.exitcode = 1
            else:
                self.exitcode = 0

        self._thread = Thread(target=run_target)
        self._thread.start()

    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def join(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def terminate(self) -> None:
        self.terminated.set()

    def kill(self) -> None:
        self.terminated.set()

    def close(self) -> None:
        assert not self.is_alive()


class FakeContext:
    def __init__(self) -> None:
        self.terminated = Event()

    def Pipe(self, *, duplex: bool) -> tuple[FakeConnection, FakeConnection]:
        assert not duplex
        messages: queue.Queue[object] = queue.Queue()
        return FakeConnection(messages), FakeConnection(messages)

    def Process(
        self,
        *,
        target: Callable[..., object],
        args: tuple[object, ...],
        daemon: bool,
    ) -> FakeProcess:
        assert daemon is False
        return FakeProcess(target, args, self.terminated)


class UnreapableContext(FakeContext):
    def Process(
        self,
        *,
        target: Callable[..., object],
        args: tuple[object, ...],
        daemon: bool,
    ) -> FakeProcess:
        process = super().Process(target=target, args=args, daemon=daemon)
        process.start = lambda: setattr(process, "pid", 2000)
        process.is_alive = lambda: True
        process.join = lambda _timeout=None: None
        process.terminate = lambda: None
        process.kill = lambda: None
        return process


@pytest.fixture
def fake_resolver_context(monkeypatch: pytest.MonkeyPatch) -> FakeContext:
    context = FakeContext()
    monkeypatch.setattr(
        resolver_module.multiprocessing,
        "get_context",
        lambda _method: context,
    )
    return context


def test_forward_dns_returns_normalized_addresses_and_timings() -> None:
    resolver = StubResolver()

    response = resolve_dns("EXAMPLE.test.", 800, resolver)

    assert response.status is DiagnosticStatus.SUCCESS
    assert response.ipv4_addresses == [ipaddress.IPv4Address("192.0.2.10")]
    assert response.ipv6_addresses == [ipaddress.IPv6Address("2001:db8::10")]
    assert resolver.forward_calls == [("example.test", 800)]
    assert {
        measurement.phase for measurement in response.timings
    } == {DiagnosticTimingPhase.RESOLUTION, DiagnosticTimingPhase.TOTAL}
    assert response.metadata.duration_ms is not None


def test_dns_literal_bypasses_resolver_and_leaves_resolution_unknown() -> None:
    resolver = StubResolver()

    response = resolve_dns("::ffff:192.0.2.20", None, resolver)

    assert response.status is DiagnosticStatus.SUCCESS
    assert response.ipv4_addresses == [ipaddress.IPv4Address("192.0.2.20")]
    assert resolver.forward_calls == []
    assert all(
        measurement.phase is not DiagnosticTimingPhase.RESOLUTION
        for measurement in response.timings
    )


def test_dns_timeout_is_reported_without_exposing_resolver_details() -> None:
    resolver = StubResolver(forward_result=ResolverTimeoutError("internal detail"))

    response = resolve_dns("example.test", 100, resolver)

    assert response.status is DiagnosticStatus.TIMEOUT
    assert response.error is not None
    assert response.error.code is DiagnosticErrorCode.DNS_TIMEOUT
    assert "internal detail" not in response.error.message


def test_reverse_dns_distinguishes_missing_ptr_from_resolver_failure() -> None:
    no_ptr = resolve_reverse_dns(
        "192.0.2.9",
        300,
        StubResolver(reverse_result=ResolverResult(ResolverResultKind.NAME_NOT_FOUND)),
    )
    found = resolve_reverse_dns(
        "2001:db8::9",
        300,
        StubResolver(
            reverse_result=ResolverResult(
                ResolverResultKind.SUCCESS,
                hostname="Router.Example.test.",
            )
        ),
    )

    assert no_ptr.status is DiagnosticStatus.SUCCESS
    assert no_ptr.ptr_record_found is False
    assert no_ptr.hostname is None
    assert found.status is DiagnosticStatus.SUCCESS
    assert found.ptr_record_found is True
    assert found.hostname == "router.example.test"


class FakeSocket:
    def __init__(
        self,
        connect: Callable[[tuple[object, ...]], None],
    ) -> None:
        self._connect = connect
        self.timeout: float | None = None
        self.address: tuple[object, ...] | None = None

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def connect(self, address: tuple[object, ...]) -> None:
        self.address = address
        self._connect(address)

    def __enter__(self) -> "FakeSocket":
        return self

    def __exit__(self, *_args: object) -> None:
        return


def test_tcp_connect_uses_numeric_ip_and_reports_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sockets: list[FakeSocket] = []

    def create_socket(*_args: object) -> FakeSocket:
        result = FakeSocket(lambda _address: None)
        sockets.append(result)
        return result

    monkeypatch.setattr(tcp.socket, "socket", create_socket)
    resolver = StubResolver()

    response = tcp.check_tcp_connection(
        "192.0.2.45",
        443,
        500,
        resolver,
    )

    assert response.status is DiagnosticStatus.SUCCESS
    assert response.selected_remote_ip == ipaddress.IPv4Address("192.0.2.45")
    assert response.attempts[0].address == ipaddress.IPv4Address("192.0.2.45")
    assert sockets[0].address == ("192.0.2.45", 443)
    assert sockets[0].timeout is not None and sockets[0].timeout <= 0.5
    assert resolver.forward_calls == []


def test_tcp_hostname_resolves_and_reports_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tcp.socket,
        "socket",
        lambda *_args: FakeSocket(
            lambda _address: (_ for _ in ()).throw(
                OSError(errno.ECONNREFUSED, "private system detail")
            )
        ),
    )
    resolver = StubResolver(
        forward_result=ResolverResult(
            ResolverResultKind.SUCCESS,
            addresses=("192.0.2.50",),
        )
    )

    response = tcp.check_tcp_connection(
        "router.example.test",
        443,
        500,
        resolver,
    )

    assert response.status is DiagnosticStatus.REFUSED
    assert response.error is not None
    assert response.error.code is DiagnosticErrorCode.CONNECTION_REFUSED
    assert "private system detail" not in response.error.message
    assert resolver.forward_calls[0][0] == "router.example.test"
    assert any(
        measurement.phase is DiagnosticTimingPhase.RESOLUTION
        for measurement in response.timings
    )


def test_tcp_deadline_includes_hostname_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tcp.socket,
        "socket",
        lambda *_args: pytest.fail("A connection must not start after the deadline."),
    )

    class SlowResolver(StubResolver):
        def resolve_forward(self, host: str, timeout_ms: int) -> ResolverResult:
            self.forward_calls.append((host, timeout_ms))
            time.sleep(0.12)
            return ResolverResult(
                ResolverResultKind.SUCCESS,
                addresses=("192.0.2.60",),
            )

    response = tcp.check_tcp_connection(
        "slow.example.test",
        443,
        100,
        SlowResolver(),
    )

    assert response.status is DiagnosticStatus.TIMEOUT
    assert response.error is not None
    assert response.error.code is DiagnosticErrorCode.CONNECTION_TIMEOUT
    assert response.attempts == []


def test_tcp_connection_attempts_are_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tcp.socket,
        "socket",
        lambda *_args: FakeSocket(
            lambda _address: (_ for _ in ()).throw(
                OSError(errno.ECONNREFUSED, "refused")
            )
        ),
    )
    addresses = tuple(f"192.0.2.{address}" for address in range(1, 18))
    resolver = StubResolver(
        forward_result=ResolverResult(
            ResolverResultKind.SUCCESS,
            addresses=addresses,
        )
    )

    response = tcp.check_tcp_connection(
        "many.example.test",
        443,
        5000,
        resolver,
    )

    assert response.status is DiagnosticStatus.PARTIAL
    assert response.error is not None
    assert response.error.code is DiagnosticErrorCode.ADDRESS_ATTEMPT_LIMIT
    assert len(response.attempts) == MAX_TCP_ADDRESS_ATTEMPTS


def test_spawned_resolver_child_is_reaped_after_success(
    fake_resolver_context: FakeContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del fake_resolver_context
    records = [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.3", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.3", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::3", 0, 0, 0)),
    ]
    monkeypatch.setattr(resolver_module.socket, "getaddrinfo", lambda *_args, **_kwargs: records)
    admission = DiagnosticsAdmission()
    resolver = DnsResolver(admission)

    result = resolver.resolve_forward("example.test", 1000)

    assert result.kind is ResolverResultKind.SUCCESS
    assert result.addresses == ("192.0.2.3", "2001:db8::3")
    assert resolver.active_process_count == 0
    assert admission.snapshot.resolver_process == 0
    resolver.shutdown()


def test_spawned_resolver_timeout_terminates_child_and_releases_slot(
    fake_resolver_context: FakeContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def blocked_worker(sender: Any, _operation: str, _value: str) -> None:
        fake_resolver_context.terminated.wait()
        sender.close()

    monkeypatch.setattr(resolver_module, "_resolver_worker", blocked_worker)
    admission = DiagnosticsAdmission()
    resolver = DnsResolver(admission)

    with pytest.raises(ResolverTimeoutError):
        resolver.resolve_forward("example.test", 100)

    assert resolver.active_process_count == 0
    assert admission.snapshot.resolver_process == 0
    assert resolver.available
    resolver.shutdown()


def test_unreaped_resolver_child_keeps_slot_and_disables_resolver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context = UnreapableContext()
    monkeypatch.setattr(
        resolver_module.multiprocessing,
        "get_context",
        lambda _method: context,
    )
    admission = DiagnosticsAdmission()
    resolver = DnsResolver(admission)

    with pytest.raises(resolver_module.ResolverUnavailableError):
        resolver.resolve_forward("example.test", 100)

    assert not resolver.available
    assert resolver.active_process_count == 1
    assert admission.snapshot.resolver_process == 1


def test_resolver_shutdown_terminates_active_child(
    fake_resolver_context: FakeContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started = Event()

    def blocked_worker(sender: Any, _operation: str, _value: str) -> None:
        started.set()
        fake_resolver_context.terminated.wait()
        sender.close()

    monkeypatch.setattr(resolver_module, "_resolver_worker", blocked_worker)
    admission = DiagnosticsAdmission()
    resolver = DnsResolver(admission)
    failures: list[Exception] = []

    def resolve() -> None:
        try:
            resolver.resolve_forward("example.test", 5000)
        except Exception as error:
            failures.append(error)

    request_thread = Thread(target=resolve)
    request_thread.start()
    assert started.wait(timeout=1)
    resolver.shutdown()
    request_thread.join(timeout=2)

    assert not request_thread.is_alive()
    assert resolver.active_process_count == 0
    assert admission.snapshot.resolver_process == 0
    assert not resolver.available
    assert len(failures) == 1


def test_mapped_resolver_addresses_are_normalized() -> None:
    result = DnsResolver._parse_message(
        resolver_module._ChildMessage(
            kind="addresses",
            addresses=("::ffff:192.0.2.1", "2001:db8::1"),
        )
    )

    assert result.addresses == ("192.0.2.1", "2001:db8::1")


