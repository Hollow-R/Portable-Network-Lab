import asyncio
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from app.services.diagnostics.admission import (
    AdmissionLease,
    AdmissionRejectedError,
    DiagnosticsAdmission,
)
from app.services.diagnostics.validation import (
    MAX_DIAGNOSTICS_CONCURRENCY,
    MAX_DNS_RESOLVER_CONCURRENCY,
    MAX_TRACEROUTE_CONCURRENCY,
)


def test_global_admission_rejects_excess_without_waiting() -> None:
    admission = DiagnosticsAdmission()
    leases = [
        admission.acquire_operation()
        for _ in range(MAX_DIAGNOSTICS_CONCURRENCY)
    ]

    with pytest.raises(AdmissionRejectedError) as error:
        admission.acquire_operation()

    assert error.value.resource == "diagnostics"
    assert admission.snapshot.diagnostics == MAX_DIAGNOSTICS_CONCURRENCY
    for lease in leases:
        lease.release()
    assert admission.snapshot.diagnostics == 0


def test_traceroute_limit_is_independent_and_counts_global_capacity() -> None:
    admission = DiagnosticsAdmission()
    traceroute = admission.acquire_operation(traceroute=True)

    with pytest.raises(AdmissionRejectedError) as error:
        admission.acquire_operation(traceroute=True)
    assert error.value.resource == "traceroute"

    ordinary = [
        admission.acquire_operation()
        for _ in range(MAX_DIAGNOSTICS_CONCURRENCY - 1)
    ]
    assert admission.snapshot.traceroute == 1
    assert admission.snapshot.diagnostics == MAX_DIAGNOSTICS_CONCURRENCY

    traceroute.release()
    for lease in ordinary:
        lease.release()
    assert admission.snapshot.traceroute == 0
    assert admission.snapshot.diagnostics == 0


def test_resolver_capacity_does_not_consume_global_operation_slots() -> None:
    admission = DiagnosticsAdmission()
    resolver_leases = [
        admission.acquire_resolver_process()
        for _ in range(MAX_DNS_RESOLVER_CONCURRENCY)
    ]

    with pytest.raises(AdmissionRejectedError) as error:
        admission.acquire_resolver_process()
    assert error.value.resource == "resolver_process"
    assert admission.snapshot.diagnostics == 0
    assert admission.snapshot.resolver_process == MAX_DNS_RESOLVER_CONCURRENCY

    operation = admission.acquire_operation()
    assert admission.snapshot.diagnostics == 1
    operation.release()
    for lease in resolver_leases:
        lease.release()


def test_admission_slots_release_after_success_and_exceptions() -> None:
    admission = DiagnosticsAdmission()

    with admission.acquire_operation():
        assert admission.snapshot.diagnostics == 1
    assert admission.snapshot.diagnostics == 0

    with pytest.raises(RuntimeError, match="operation failed"):
        with admission.acquire_operation():
            raise RuntimeError("operation failed")
    assert admission.snapshot.diagnostics == 0


def test_admission_slot_releases_after_cancellation() -> None:
    admission = DiagnosticsAdmission()

    with pytest.raises(asyncio.CancelledError):
        with admission.acquire_operation():
            raise asyncio.CancelledError()

    assert admission.snapshot.diagnostics == 0


def test_double_release_is_rejected_without_corrupting_counters() -> None:
    admission = DiagnosticsAdmission()
    lease = admission.acquire_operation()
    lease.release()

    with pytest.raises(RuntimeError, match="already been released"):
        lease.release()

    assert admission.snapshot.diagnostics == 0


def test_shutdown_rejects_new_operations_but_allows_existing_release() -> None:
    admission = DiagnosticsAdmission()
    lease = admission.acquire_operation()
    admission.shutdown()
    admission.shutdown()

    with pytest.raises(RuntimeError, match="shutting down"):
        admission.acquire_operation()
    lease.release()
    assert admission.snapshot.diagnostics == 0
    assert admission.snapshot.closed


def test_concurrent_acquisitions_never_exceed_global_limit() -> None:
    admission = DiagnosticsAdmission()
    barrier = Barrier(MAX_DIAGNOSTICS_CONCURRENCY + 2)

    def acquire_and_hold() -> AdmissionLease | None:
        barrier.wait()
        try:
            return admission.acquire_operation()
        except AdmissionRejectedError:
            return None

    with ThreadPoolExecutor(
        max_workers=MAX_DIAGNOSTICS_CONCURRENCY + 1
    ) as executor:
        futures = [
            executor.submit(acquire_and_hold)
            for _ in range(MAX_DIAGNOSTICS_CONCURRENCY + 1)
        ]
        barrier.wait()
        results = [future.result() for future in futures]

    leases = [result for result in results if result is not None]
    assert len(leases) == MAX_DIAGNOSTICS_CONCURRENCY
    assert admission.snapshot.diagnostics == MAX_DIAGNOSTICS_CONCURRENCY
    for lease in leases:
        lease.release()
    assert admission.snapshot.diagnostics == 0
