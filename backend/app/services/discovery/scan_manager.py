import logging
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime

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
_MAX_RETAINED_SCANS = 20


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


class ScanManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="local-network-scan",
        )
        self._jobs: dict[str, _ScanJob] = {}

    def start(
        self,
        target: ScanTarget,
        method: DiscoveryMethod,
    ) -> NetworkScanResponse:
        with self._lock:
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
            job.future = self._executor.submit(self._run, job)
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
                    job.status = "cancelled"
                    job.progress_message = "Scan cancelled."
                    job.completed_at = datetime.now(UTC)
                    return self._snapshot(job)

            job.status = "cancelling"
            job.progress_message = "Cancelling scan…"
            return self._snapshot(job)

    def _prune_completed_jobs(self) -> None:
        completed_ids = [
            scan_id
            for scan_id, job in self._jobs.items()
            if job.status not in _ACTIVE_STATUSES
        ]
        while len(self._jobs) > _MAX_RETAINED_SCANS:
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
            job.progress = progress
            job.progress_message = message

    def _run(self, job: _ScanJob) -> None:
        with self._lock:
            if job.cancel_event.is_set():
                job.status = "cancelled"
                job.progress_message = "Scan cancelled."
                job.completed_at = datetime.now(UTC)
                return
            job.status = "scanning"
            job.progress = 5
            job.progress_message = "Preparing local network discovery…"

        try:
            if job.method == "active_arp":
                self._set_progress(job, 15, "Sending ARP requests…")
                observations = discover_active_arp(job.target, job.cancel_event)
            else:
                self._set_progress(job, 15, "Reading the existing ARP cache…")
                observations = discover_from_arp_cache(job.target)

            self._add_devices(job, observations)
            with self._lock:
                job.status = (
                    "cancelled" if job.cancel_event.is_set() else "completed"
                )
                job.progress = 100
                job.progress_message = (
                    "Scan cancelled; partial results are shown."
                    if job.cancel_event.is_set()
                    else "Discovery complete."
                )
                job.completed_at = datetime.now(UTC)
        except (ActiveScanError, ArpCacheUnavailableError) as error:
            with self._lock:
                job.status = "failed"
                job.error = str(error)
                job.progress_message = "Discovery failed."
                job.completed_at = datetime.now(UTC)
        except Exception:
            logger.exception("Unexpected local network scan failure.")
            with self._lock:
                job.status = "failed"
                job.error = "An unexpected error occurred during discovery."
                job.progress_message = "Discovery failed."
                job.completed_at = datetime.now(UTC)

    def _add_devices(
        self,
        job: _ScanJob,
        observations: list[ArpObservation],
    ) -> None:
        observation_time = datetime.now(UTC)
        total = len(observations)

        for index, observation in enumerate(observations, start=1):
            if job.cancel_event.is_set():
                break
            self._set_progress(
                job,
                15 + int(85 * index / max(total, 1)),
                f"Resolving hostnames ({index}/{total})…",
            )
            hostname = resolve_hostname(observation.ipv4)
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


scan_manager = ScanManager()
