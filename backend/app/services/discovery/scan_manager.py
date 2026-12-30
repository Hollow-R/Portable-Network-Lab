import ipaddress
import logging
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.core.config import settings
from app.schemas.network import (
    DiscoveryMethod,
    NetworkDevice,
    NetworkScanResponse,
    ScanStatus,
)
from app.services.discovery.arp import ActiveScanError, discover_active_arp
from app.services.discovery.arp_cache import (
    ArpCacheUnavailableError,
    discover_from_arp_cache,
)
from app.services.discovery.hostnames import resolve_hostname
from app.services.discovery.models import ArpObservation
from app.services.discovery.targets import ScanTarget

logger = logging.getLogger(__name__)

_ACTIVE_STATUSES = {"queued", "scanning", "cancelling"}
_ALLOWED_TRANSITIONS: dict[ScanStatus, set[ScanStatus]] = {
    "queued": {"scanning", "cancelling", "cancelled", "failed"},
    "scanning": {"cancelling", "completed", "failed", "cancelled"},
    "cancelling": {"cancelled", "failed"},
    "completed": set(),
    "failed": set(),
    "cancelled": set(),
}


@dataclass
class _ScanJob:
    scan_id: str
    target: ScanTarget
    method: DiscoveryMethod
    started_at: datetime
    status: ScanStatus = "queued"
    progress: int = 0
    progress_message: str = "Queued"
    completed_at: datetime | None = None
    devices: list[NetworkDevice] = field(default_factory=list)
    error: str | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    future: Future[None] | None = None


class ScanAlreadyRunningError(RuntimeError):
    pass


class ScanManagerClosedError(RuntimeError):
    pass


class ScanManager:
    def __init__(self, retention_limit: int | None = None) -> None:
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="local-network-scan",
        )
        self._retention_limit = (
            settings.scan_job_retention
            if retention_limit is None
            else retention_limit
        )
        if self._retention_limit < 1:
            raise ValueError("The scan retention limit must be at least one.")
        self._jobs: dict[str, _ScanJob] = {}
        self._closed = False

    def start(
        self,
        target: ScanTarget,
        method: DiscoveryMethod,
    ) -> NetworkScanResponse:
        with self._lock:
            if self._closed:
                raise ScanManagerClosedError("The scan manager is shutting down.")
            if any(job.status in _ACTIVE_STATUSES for job in self._jobs.values()):
                raise ScanAlreadyRunningError(
                    "A local network scan is already running."
                )

            job = _ScanJob(
                scan_id=uuid.uuid4().hex,
                target=target,
                method=method,
                started_at=datetime.now(UTC),
            )
            self._jobs[job.scan_id] = job
            self._prune_completed_jobs()
            try:
                job.future = self._executor.submit(self._run, job)
            except RuntimeError as error:
                self._jobs.pop(job.scan_id, None)
                raise ScanManagerClosedError(
                    "The scan manager is shutting down."
                ) from error
            return self._snapshot(job)

    def get(self, scan_id: str) -> NetworkScanResponse | None:
        with self._lock:
            job = self._jobs.get(scan_id)
            return self._snapshot(job) if job is not None else None

    def cancel(self, scan_id: str) -> NetworkScanResponse | None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return None
            if job.status not in _ACTIVE_STATUSES:
                return self._snapshot(job)

            job.cancel_event.set()
            if job.status == "queued" and job.future is not None:
                if job.future.cancel():
                    self._transition(job, "cancelled")
                    job.progress_message = "Scan cancelled."
                    job.completed_at = datetime.now(UTC)
                    return self._snapshot(job)

            if job.status != "cancelling":
                self._transition(job, "cancelling")
            job.progress_message = "Cancellation requested."
            return self._snapshot(job)

    def shutdown(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            active_jobs = [
                job for job in self._jobs.values() if job.status in _ACTIVE_STATUSES
            ]
            for job in active_jobs:
                job.cancel_event.set()
                if job.status == "queued" and job.future is not None:
                    if job.future.cancel():
                        self._transition(job, "cancelled")
                        job.progress_message = "Scan cancelled during shutdown."
                        job.completed_at = datetime.now(UTC)
                        continue
                if job.status != "cancelling":
                    self._transition(job, "cancelling")
                job.progress_message = "Cancelling scan during shutdown."

        self._executor.shutdown(wait=True, cancel_futures=True)

        with self._lock:
            for job in active_jobs:
                if job.status in _ACTIVE_STATUSES:
                    self._transition(job, "cancelled")
                    job.progress_message = "Scan cancelled during shutdown."
                    job.completed_at = datetime.now(UTC)

    def _transition(self, job: _ScanJob, status: ScanStatus) -> None:
        if status == job.status:
            return
        if status not in _ALLOWED_TRANSITIONS[job.status]:
            raise RuntimeError(
                f"Invalid scan state transition: {job.status} -> {status}."
            )
        job.status = status

    def _prune_completed_jobs(self) -> None:
        completed_ids = [
            scan_id
            for scan_id, job in self._jobs.items()
            if job.status not in _ACTIVE_STATUSES
        ]
        while len(self._jobs) > self._retention_limit:
            if not completed_ids:
                return
            old_id = completed_ids.pop(0)
            self._jobs.pop(old_id, None)

    def _snapshot(self, job: _ScanJob) -> NetworkScanResponse:
        return NetworkScanResponse(
            scan_id=job.scan_id,
            interface_name=job.target.interface.name,
            ipv4=str(job.target.details.address.ip),
            target_subnet=job.target.details.target_subnet,
            method=job.method,
            status=job.status,
            progress=job.progress,
            progress_message=job.progress_message,
            started_at=job.started_at,
            completed_at=job.completed_at,
            devices=list(job.devices),
            error=job.error,
        )

    def _set_progress(
        self,
        job: _ScanJob,
        progress: int,
        message: str,
    ) -> None:
        with self._lock:
            if job.status in _ACTIVE_STATUSES:
                job.progress = progress
                job.progress_message = message

    def _finish_cancelled(self, job: _ScanJob) -> None:
        with self._lock:
            if job.status in _ACTIVE_STATUSES:
                self._transition(job, "cancelled")
            job.progress_message = "Scan cancelled; partial results are shown."
            job.completed_at = datetime.now(UTC)

    def _run(self, job: _ScanJob) -> None:
        with self._lock:
            if job.cancel_event.is_set():
                self._transition(job, "cancelled")
                job.progress_message = "Scan cancelled."
                job.completed_at = datetime.now(UTC)
                return
            self._transition(job, "scanning")
            job.progress = 5
            job.progress_message = "Preparing local network discovery."

        try:
            if job.cancel_event.is_set():
                self._finish_cancelled(job)
                return

            self._set_progress(job, 10, "Discovering devices; waiting for results.")
            if job.method == "active_arp":
                observations = discover_active_arp(job.target, job.cancel_event)
            else:
                observations = discover_from_arp_cache(job.target)

            if not job.cancel_event.is_set():
                self._set_progress(job, 70, "Resolving hostnames.")
            self._add_devices(job, observations)

            if job.cancel_event.is_set():
                self._finish_cancelled(job)
                return

            self._set_progress(job, 95, "Finalizing results.")
            with self._lock:
                if job.cancel_event.is_set():
                    self._transition(job, "cancelled")
                    job.progress_message = (
                        "Scan cancelled; partial results are shown."
                    )
                else:
                    self._transition(job, "completed")
                    job.progress = 100
                    job.progress_message = "Discovery complete."
                job.completed_at = datetime.now(UTC)
        except (ActiveScanError, ArpCacheUnavailableError) as error:
            self._mark_failed(job, str(error))
        except Exception:
            logger.exception(
                "Unexpected local network scan failure (scan_id=%s).",
                job.scan_id,
            )
            self._mark_failed(
                job,
                "An unexpected error occurred during local network discovery.",
            )

    def _mark_failed(self, job: _ScanJob, message: str) -> None:
        with self._lock:
            if job.status in _ACTIVE_STATUSES:
                self._transition(job, "failed")
            job.error = message
            job.progress_message = "Discovery failed."
            job.completed_at = datetime.now(UTC)

    def _add_devices(
        self,
        job: _ScanJob,
        observations: list[ArpObservation],
    ) -> None:
        unique_observations = {
            (observation.ipv4, observation.mac_address.casefold()): observation
            for observation in observations
        }
        ordered_observations = sorted(
            unique_observations.values(),
            key=lambda observation: (
                int(ipaddress.IPv4Address(observation.ipv4)),
                observation.mac_address.casefold(),
            ),
        )
        observation_time = datetime.now(UTC)
        total = len(ordered_observations)
        if total == 0:
            self._set_progress(job, 90, "No devices were observed.")
            return

        for index, observation in enumerate(ordered_observations, start=1):
            hostname = None
            if not job.cancel_event.is_set():
                hostname = resolve_hostname(
                    observation.ipv4,
                    timeout_seconds=settings.hostname_resolution_timeout_seconds,
                    cancel_event=job.cancel_event,
                )

            timestamp_available = observation.discovery_method == "active_arp"
            with self._lock:
                job.devices.append(
                    NetworkDevice(
                        ipv4=observation.ipv4,
                        mac_address=observation.mac_address,
                        hostname=hostname,
                        discovery_method=observation.discovery_method,
                        first_discovered_at=(
                            observation_time if timestamp_available else None
                        ),
                        last_seen_at=(
                            observation_time if timestamp_available else None
                        ),
                    )
                )
            progress = 70 + int(20 * index / max(total, 1))
            self._set_progress(
                job,
                progress,
                (
                    f"Recording partial results ({index}/{total})."
                    if job.cancel_event.is_set()
                    else f"Checking hostname data ({index}/{total})."
                ),
            )
