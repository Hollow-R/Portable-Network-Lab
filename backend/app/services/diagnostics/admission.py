from dataclasses import dataclass
from threading import Lock
from typing import Literal

from app.services.diagnostics.validation import (
    MAX_DIAGNOSTICS_CONCURRENCY,
    MAX_DNS_RESOLVER_CONCURRENCY,
    MAX_TRACEROUTE_CONCURRENCY,
)

AdmissionResource = Literal["diagnostics", "traceroute", "resolver_process"]

_RESOURCE_LIMITS: dict[AdmissionResource, int] = {
    "diagnostics": MAX_DIAGNOSTICS_CONCURRENCY,
    "traceroute": MAX_TRACEROUTE_CONCURRENCY,
    "resolver_process": MAX_DNS_RESOLVER_CONCURRENCY,
}


class AdmissionRejectedError(RuntimeError):
    def __init__(self, resource: AdmissionResource) -> None:
        self.resource = resource
        super().__init__(f"The {resource.replace('_', ' ')} capacity is full.")


@dataclass(frozen=True)
class AdmissionSnapshot:
    diagnostics: int
    traceroute: int
    resolver_process: int
    closed: bool


class AdmissionLease:
    def __init__(
        self,
        admission: "DiagnosticsAdmission",
        resources: tuple[AdmissionResource, ...],
    ) -> None:
        self._admission = admission
        self._resources = resources
        self._released = False
        self._lock = Lock()

    def release(self) -> None:
        with self._lock:
            if self._released:
                raise RuntimeError("Admission lease has already been released.")
            self._admission._release(self._resources)
            self._released = True

    def __enter__(self) -> "AdmissionLease":
        return self

    def __exit__(
        self,
        _exc_type: object,
        _exc: object,
        _traceback: object,
    ) -> None:
        del _exc_type, _exc, _traceback
        self.release()


class DiagnosticsAdmission:
    def __init__(self) -> None:
        self._lock = Lock()
        self._active: dict[AdmissionResource, int] = {
            resource: 0 for resource in _RESOURCE_LIMITS
        }
        self._closed = False

    def acquire_operation(self, *, traceroute: bool = False) -> AdmissionLease:
        resources: tuple[AdmissionResource, ...] = (
            ("diagnostics", "traceroute") if traceroute else ("diagnostics",)
        )
        with self._lock:
            self._ensure_open()
            for resource in resources:
                if self._active[resource] >= _RESOURCE_LIMITS[resource]:
                    raise AdmissionRejectedError(resource)
            for resource in resources:
                self._active[resource] += 1
        return AdmissionLease(self, resources)

    def acquire_resolver_process(self) -> AdmissionLease:
        resources: tuple[AdmissionResource, ...] = ("resolver_process",)
        with self._lock:
            self._ensure_open()
            resource = resources[0]
            if self._active[resource] >= _RESOURCE_LIMITS[resource]:
                raise AdmissionRejectedError(resource)
            self._active[resource] += 1
        return AdmissionLease(self, resources)

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True

    @property
    def snapshot(self) -> AdmissionSnapshot:
        with self._lock:
            return AdmissionSnapshot(
                diagnostics=self._active["diagnostics"],
                traceroute=self._active["traceroute"],
                resolver_process=self._active["resolver_process"],
                closed=self._closed,
            )

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("Diagnostics admission is shutting down.")

    def _release(self, resources: tuple[AdmissionResource, ...]) -> None:
        with self._lock:
            for resource in resources:
                if self._active[resource] <= 0:
                    raise RuntimeError(f"Admission counter underflow for {resource}.")
            for resource in resources:
                self._active[resource] -= 1
