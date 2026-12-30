import ipaddress
import logging
import multiprocessing
import socket
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from multiprocessing.connection import Connection
from multiprocessing.process import BaseProcess
from typing import Literal, Protocol

from app.services.diagnostics.admission import (
    AdmissionLease,
    AdmissionRejectedError,
    DiagnosticsAdmission,
)
from app.services.diagnostics.validation import (
    validate_host,
    validate_ip_address,
    validate_resolver_timeout_ms,
)

logger = logging.getLogger(__name__)

_POLL_INTERVAL_SECONDS = 0.025
_TERMINATE_GRACE_SECONDS = 0.25
_KILL_GRACE_SECONDS = 0.5
_NOT_FOUND_ERROR_NUMBERS = {
    value
    for value in (
        getattr(socket, "EAI_NONAME", None),
        getattr(socket, "EAI_NODATA", None),
        11001,
        11004,
    )
    if value is not None
}
_TEMPORARY_ERROR_NUMBERS = {
    value
    for value in (
        getattr(socket, "EAI_AGAIN", None),
        11002,
    )
    if value is not None
}


class ResolverResultKind(str, Enum):
    SUCCESS = "success"
    NO_ADDRESSES = "no_addresses"
    NAME_NOT_FOUND = "name_not_found"
    TEMPORARY_FAILURE = "temporary_failure"
    ERROR = "error"


@dataclass(frozen=True)
class ResolverResult:
    kind: ResolverResultKind
    addresses: tuple[str, ...] = ()
    hostname: str | None = None


class DnsResolverOperations(Protocol):
    def resolve_forward(self, host: str, timeout_ms: int) -> ResolverResult: ...

    def resolve_reverse(self, address: str, timeout_ms: int) -> ResolverResult: ...


class ResolverTimeoutError(TimeoutError):
    pass


class ResolverUnavailableError(RuntimeError):
    pass


class ResolverProcessError(RuntimeError):
    pass


class ResolverShutdownError(RuntimeError):
    pass


@dataclass(frozen=True)
class _ChildMessage:
    kind: Literal["addresses", "hostname", "gaierror", "internal_error"]
    addresses: tuple[str, ...] = ()
    hostname: str | None = None
    error_number: int | None = None
    failure_type: str | None = None


def _resolver_worker(
    sender: Connection,
    operation: str,
    value: str,
) -> None:
    try:
        if operation == "forward":
            records = socket.getaddrinfo(
                value,
                None,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
            message = _ChildMessage(
                kind="addresses",
                addresses=tuple(
                    str(record[4][0])
                    for record in records
                    if record[4] and isinstance(record[4][0], str)
                ),
            )
        elif operation == "reverse":
            address = ipaddress.ip_address(value)
            if isinstance(address, ipaddress.IPv4Address):
                sockaddr: tuple[object, ...] = (str(address), 0)
            else:
                sockaddr = (str(address), 0, 0, 0)
            hostname = socket.getnameinfo(sockaddr, socket.NI_NAMEREQD)[0]
            message = _ChildMessage(kind="hostname", hostname=hostname)
        else:
            message = _ChildMessage(
                kind="internal_error",
                failure_type="InvalidResolverOperation",
            )
    except socket.gaierror as error:
        message = _ChildMessage(kind="gaierror", error_number=error.errno)
    except Exception as error:
        message = _ChildMessage(
            kind="internal_error",
            failure_type=type(error).__name__,
        )

    try:
        sender.send(message)
    except (BrokenPipeError, EOFError, OSError):
        return
    finally:
        sender.close()


@dataclass
class _ResolverChild:
    process: BaseProcess
    receiver: Connection
    lease: AdmissionLease
    stop_event: threading.Event = field(default_factory=threading.Event)
    cleanup_lock: threading.Lock = field(default_factory=threading.Lock)
    startup_error: BaseException | None = None
    reaped: bool = False


class DnsResolver:
    def __init__(self, admission: DiagnosticsAdmission) -> None:
        self._admission = admission
        self._context = multiprocessing.get_context("spawn")
        self._lock = threading.Lock()
        self._children: dict[int, _ResolverChild] = {}
        self._closed = False
        self._available = True

    @property
    def available(self) -> bool:
        with self._lock:
            return (
                self._available
                and not self._closed
                and not self._admission.snapshot.closed
            )

    @property
    def active_process_count(self) -> int:
        with self._lock:
            return len(self._children)

    def resolve_forward(self, host: str, timeout_ms: int) -> ResolverResult:
        normalized_host = validate_host(host)
        timeout = validate_resolver_timeout_ms(timeout_ms)
        try:
            address = validate_ip_address(normalized_host)
        except ValueError:
            pass
        else:
            return ResolverResult(
                kind=ResolverResultKind.SUCCESS,
                addresses=(str(address),),
            )
        return self._run("forward", normalized_host, timeout)

    def resolve_reverse(self, address: str, timeout_ms: int) -> ResolverResult:
        normalized_address = str(validate_ip_address(address))
        timeout = validate_resolver_timeout_ms(timeout_ms)
        return self._run("reverse", normalized_address, timeout)

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            children = tuple(self._children.values())

        for child in children:
            child.stop_event.set()
        for child in children:
            if not self._cleanup(child, force=True):
                logger.error(
                    "DNS resolver child could not be reaped during shutdown "
                    "(pid=%s).",
                    child.process.pid,
                )

    def _run(self, operation: str, value: str, timeout_ms: int) -> ResolverResult:
        deadline = time.monotonic() + timeout_ms / 1000
        with self._lock:
            if self._closed or not self._available:
                raise ResolverUnavailableError("The DNS resolver is unavailable.")

        try:
            lease = self._admission.acquire_resolver_process()
        except AdmissionRejectedError:
            raise
        except RuntimeError as error:
            raise ResolverUnavailableError(
                "The DNS resolver is shutting down."
            ) from error

        child: _ResolverChild | None = None
        try:
            child = self._start_child(operation, value, lease)
            if child.startup_error is not None:
                if not isinstance(child.startup_error, Exception):
                    raise child.startup_error
                raise ResolverProcessError(
                    "The DNS resolver process failed to start."
                ) from child.startup_error
            message = self._wait_for_result(child, deadline)
        except BaseException as error:
            if child is None:
                lease.release()
            elif not self._cleanup(child, force=True):
                raise ResolverUnavailableError(
                    "The DNS resolver child could not be reaped."
                ) from error

            if isinstance(error, ResolverTimeoutError):
                raise
            if isinstance(error, ResolverShutdownError):
                raise ResolverUnavailableError(
                    "The DNS resolver is shutting down."
                ) from error
            if isinstance(
                error,
                (ResolverProcessError, ResolverUnavailableError, AdmissionRejectedError),
            ):
                raise
            if not isinstance(error, Exception):
                raise
            raise ResolverProcessError(
                "The DNS resolver process failed."
            ) from error

        if not self._cleanup(child, force=False):
            raise ResolverUnavailableError(
                "The DNS resolver child could not be reaped."
            )
        return self._parse_message(message)

    def _start_child(
        self,
        operation: str,
        value: str,
        lease: AdmissionLease,
    ) -> _ResolverChild:
        receiver, sender = self._context.Pipe(duplex=False)
        try:
            process = self._context.Process(
                target=_resolver_worker,
                args=(sender, operation, value),
                daemon=False,
            )
        except BaseException as error:
            receiver.close()
            sender.close()
            if not isinstance(error, Exception):
                raise
            raise ResolverProcessError(
                "The DNS resolver process could not be created."
            ) from error
        startup_error: BaseException | None = None

        with self._lock:
            if self._closed or not self._available:
                receiver.close()
                sender.close()
                raise ResolverUnavailableError("The DNS resolver is unavailable.")
            try:
                process.start()
            except BaseException as error:
                if process.pid is None:
                    receiver.close()
                    sender.close()
                    if not isinstance(error, Exception):
                        raise
                    raise ResolverProcessError(
                        "The DNS resolver process could not be started."
                    ) from error
                startup_error = error

            child = _ResolverChild(process=process, receiver=receiver, lease=lease)
            self._children[id(child)] = child
            child.startup_error = startup_error
            if process.pid is None:
                child.startup_error = child.startup_error or RuntimeError(
                    "The DNS resolver process did not provide a process ID."
                )
            try:
                sender.close()
            except BaseException as error:
                child.startup_error = child.startup_error or error

        return child

    def _wait_for_result(
        self,
        child: _ResolverChild,
        deadline: float,
    ) -> _ChildMessage:
        message: _ChildMessage | None = None
        while True:
            if child.stop_event.is_set():
                raise ResolverShutdownError("Resolver shutdown was requested.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ResolverTimeoutError("The DNS resolver timed out.")

            try:
                if message is None and child.receiver.poll():
                    received = child.receiver.recv()
                    if not isinstance(received, _ChildMessage):
                        raise ResolverProcessError(
                            "The DNS resolver returned an invalid message."
                        )
                    message = received
            except (EOFError, OSError) as error:
                raise ResolverProcessError(
                    "The DNS resolver process exited without a result."
                ) from error

            if not child.process.is_alive():
                child.process.join(timeout=0)
                if message is None and child.receiver.poll():
                    try:
                        received = child.receiver.recv()
                    except (EOFError, OSError) as error:
                        raise ResolverProcessError(
                            "The DNS resolver process exited without a result."
                        ) from error
                    if isinstance(received, _ChildMessage):
                        message = received
                if child.process.exitcode != 0 or message is None:
                    raise ResolverProcessError(
                        "The DNS resolver process exited unexpectedly."
                    )
                return message

            child.stop_event.wait(min(_POLL_INTERVAL_SECONDS, remaining))

    def _cleanup(self, child: _ResolverChild, *, force: bool) -> bool:
        with child.cleanup_lock:
            if child.reaped:
                return True

            process = child.process
            process_id = process.pid
            try:
                if process.is_alive() and force:
                    try:
                        process.terminate()
                    except OSError:
                        if process.is_alive():
                            raise
                process.join(timeout=_TERMINATE_GRACE_SECONDS)
                if process.is_alive():
                    try:
                        process.kill()
                    except OSError:
                        if process.is_alive():
                            raise
                    process.join(timeout=_KILL_GRACE_SECONDS)
                if process.is_alive():
                    self._mark_unavailable(process_id)
                    return False

                process.join(timeout=0)
                try:
                    child.receiver.close()
                except OSError as error:
                    logger.warning(
                        "Could not close DNS resolver pipe (pid=%s, error=%s).",
                        process_id,
                        type(error).__name__,
                    )
                process.close()
                child.lease.release()
                child.reaped = True
                with self._lock:
                    self._children.pop(id(child), None)
                return True
            except Exception as error:
                self._mark_unavailable(process_id)
                logger.error(
                    "DNS resolver cleanup failed (pid=%s, error=%s).",
                    process_id,
                    type(error).__name__,
                )
                return False

    def _mark_unavailable(self, process_id: int | None) -> None:
        with self._lock:
            self._available = False
        logger.error(
            "DNS resolver is unavailable because child cleanup failed (pid=%s).",
            process_id,
        )

    @staticmethod
    def _parse_message(message: _ChildMessage) -> ResolverResult:
        if message.kind == "addresses":
            normalized: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
            for candidate in message.addresses:
                try:
                    address = ipaddress.ip_address(candidate)
                except ValueError:
                    continue
                if isinstance(address, ipaddress.IPv6Address):
                    if "%" in candidate:
                        continue
                    if address.ipv4_mapped is not None:
                        address = address.ipv4_mapped
                normalized.add(address)

            ordered = tuple(
                str(address)
                for address in sorted(
                    normalized,
                    key=lambda item: (item.version, int(item)),
                )
            )
            if not ordered:
                return ResolverResult(ResolverResultKind.NO_ADDRESSES)
            return ResolverResult(
                kind=ResolverResultKind.SUCCESS,
                addresses=ordered,
            )
        if message.kind == "hostname" and message.hostname:
            return ResolverResult(
                kind=ResolverResultKind.SUCCESS,
                hostname=message.hostname,
            )
        if message.kind == "gaierror":
            if message.error_number in _NOT_FOUND_ERROR_NUMBERS:
                return ResolverResult(ResolverResultKind.NAME_NOT_FOUND)
            if message.error_number in _TEMPORARY_ERROR_NUMBERS:
                return ResolverResult(ResolverResultKind.TEMPORARY_FAILURE)
            return ResolverResult(ResolverResultKind.ERROR)
        logger.warning(
            "DNS resolver child returned an internal failure (%s).",
            message.failure_type or "unknown",
        )
        return ResolverResult(ResolverResultKind.ERROR)
