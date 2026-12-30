from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from app.schemas.diagnostics import (
    DiagnosticError,
    DiagnosticErrorCategory,
    DiagnosticMetadata,
    DiagnosticOperation,
    DiagnosticOperationCapability,
    DiagnosticResult,
    DiagnosticStatus,
    DiagnosticTimingPhase,
    DnsResolveRequest,
    DnsResolveResponse,
    DiagnosticsCapabilitiesResponse,
    PingResponse,
    ReverseDnsRequest,
    ReverseDnsResponse,
    TcpConnectRequest,
    TimingMeasurement,
)


@pytest.mark.parametrize("status", list(DiagnosticStatus))
def test_diagnostic_status_accepts_each_supported_value(
    status: DiagnosticStatus,
) -> None:
    assert DiagnosticStatus(status.value) is status


def test_diagnostic_status_rejects_unknown_values() -> None:
    with pytest.raises(ValidationError):
        DiagnosticResult(
            status="cancelled",
            metadata={
                "operation": "dns",
                "target": "example.test",
            },
        )


def test_shared_measurement_fields_default_to_unknown() -> None:
    metadata = DiagnosticMetadata(
        operation=DiagnosticOperation.PING,
        target="router.local",
    )
    timing = TimingMeasurement(phase=DiagnosticTimingPhase.RESOLUTION)

    assert metadata.started_at is None
    assert metadata.completed_at is None
    assert metadata.duration_ms is None
    assert timing.duration_ms is None
    result = DiagnosticResult(
        status=DiagnosticStatus.SUCCESS,
        metadata=metadata,
    )
    assert result.error is None
    assert result.timings == []


def test_shared_models_validate_errors_and_measurement_bounds() -> None:
    error = DiagnosticError(
        category=DiagnosticErrorCategory.TIMEOUT,
        message="Operation timed out.",
    )
    assert error.category is DiagnosticErrorCategory.TIMEOUT

    with pytest.raises(ValidationError):
        DiagnosticError(category="timeout", message="")
    with pytest.raises(ValidationError):
        TimingMeasurement(phase="response", duration_ms=-1)
    with pytest.raises(ValidationError):
        TimingMeasurement(phase="response", duration_ms=float("inf"))


def test_metadata_rejects_completion_before_start() -> None:
    started_at = datetime.now(UTC)
    with pytest.raises(ValidationError):
        DiagnosticMetadata(
            operation=DiagnosticOperation.DNS,
            target="example.test",
            started_at=started_at,
            completed_at=started_at - timedelta(seconds=1),
        )


def test_capabilities_require_supported_operations_to_be_available() -> None:
    with pytest.raises(ValidationError):
        DiagnosticsCapabilitiesResponse(
            operating_system="Windows",
            ping_executable_available=True,
            traceroute_executable_available=True,
            supported_operations=[DiagnosticOperation.PING],
            operations=[
                DiagnosticOperationCapability(
                    operation=DiagnosticOperation.PING,
                    implemented=False,
                    available=False,
                    executable_available=True,
                )
            ],
        )


def test_dns_and_tcp_requests_validate_hosts_ports_and_timeout_bounds() -> None:
    assert DnsResolveRequest(host="EXAMPLE.test.").host == "example.test"
    assert ReverseDnsRequest(ip="::ffff:192.0.2.5").ip.compressed == "192.0.2.5"
    assert TcpConnectRequest(host="router.local", port=65535).port == 65535

    with pytest.raises(ValidationError):
        DnsResolveRequest(host="bad host")
    with pytest.raises(ValidationError):
        DnsResolveRequest(host="example.test", timeout_ms=99)
    with pytest.raises(ValidationError):
        TcpConnectRequest(host="router.local", port=0)
    with pytest.raises(ValidationError):
        TcpConnectRequest(host="router.local", port=True)


def test_operation_responses_reject_inconsistent_measurements() -> None:
    metadata = DiagnosticMetadata(
        operation=DiagnosticOperation.DNS,
        target="example.test",
    )
    with pytest.raises(ValidationError):
        DnsResolveResponse(metadata=metadata, status=DiagnosticStatus.SUCCESS)
    with pytest.raises(ValidationError):
        DnsResolveResponse(metadata=metadata, status=DiagnosticStatus.ERROR)

    with pytest.raises(ValidationError):
        ReverseDnsResponse(
            metadata=metadata,
            status=DiagnosticStatus.SUCCESS,
            ip="192.0.2.1",
            hostname="router.example.test",
            ptr_record_found=False,
        )


def test_ping_response_keeps_unknown_measurements_null_and_validates_status() -> None:
    metadata = DiagnosticMetadata(
        operation=DiagnosticOperation.PING,
        target="router.local",
    )
    response = PingResponse(
        metadata=metadata,
        status=DiagnosticStatus.TIMEOUT,
        target="router.local",
        elapsed_ms=1000,
        error={
            "category": "timeout",
            "code": "connection_timeout",
            "message": "No replies were received.",
        },
    )
    assert response.packets_transmitted is None
    assert response.packets_received is None
    assert response.packet_loss_percentage is None
    assert response.average_latency_ms is None

    with pytest.raises(ValidationError):
        PingResponse(
            metadata=metadata,
            status="cancelled",
            target="router.local",
            elapsed_ms=1000,
        )
    with pytest.raises(ValidationError):
        PingResponse(
            metadata=metadata,
            status=DiagnosticStatus.SUCCESS,
            target="router.local",
            elapsed_ms=1000,
            packets_received=0,
            average_latency_ms=1,
        )
