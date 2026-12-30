import queue
import socket
import threading
import time

from app.core.config import settings

_lookup_slot = threading.BoundedSemaphore(1)


def resolve_hostname(
    ipv4: str,
    timeout_seconds: float | None = None,
    cancel_event: threading.Event | None = None,
) -> str | None:
    timeout = (
        settings.hostname_resolution_timeout_seconds
        if timeout_seconds is None
        else timeout_seconds
    )
    if timeout <= 0:
        raise ValueError("Hostname resolution timeout must be positive.")
    if cancel_event is not None and cancel_event.is_set():
        return None
    if not _lookup_slot.acquire(blocking=False):
        return None

    result_queue: queue.Queue[tuple[str | None, Exception | None]] = queue.Queue(
        maxsize=1
    )

    def lookup() -> None:
        result: tuple[str | None, Exception | None]
        try:
            hostname, _, _ = socket.gethostbyaddr(ipv4)
            result = (hostname or None, None)
        except Exception as error:
            result = (None, error)
        finally:
            _lookup_slot.release()
        result_queue.put(result)

    worker = threading.Thread(
        target=lookup,
        name="reverse-dns-lookup",
        daemon=True,
    )
    try:
        worker.start()
    except RuntimeError:
        _lookup_slot.release()
        raise

    deadline = time.monotonic() + timeout
    while True:
        if cancel_event is not None and cancel_event.is_set():
            return None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            hostname, error = result_queue.get(timeout=min(remaining, 0.05))
        except queue.Empty:
            continue
        if isinstance(error, OSError):
            return None
        if error is not None:
            raise error
        return hostname
