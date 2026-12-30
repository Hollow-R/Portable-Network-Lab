from datetime import datetime
from enum import Enum
from ipaddress import IPv4Address, IPv6Address

from pydantic import BaseModel, Field, field_validator, model_validator

from app.services.diagnostics.validation import (
    MAX_DNS_TIMEOUT_MS,
    MAX_TCP_TIMEOUT_MS,
    MIN_DNS_TIMEOUT_MS,
    MIN_TCP_TIMEOUT_MS,
    validate_host,
    validate_ip_address,
    validate_port,
)


class DiagnosticStatus(str, Enum):
    SUCCESS = "success"
    TIMEOUT = "timeout"
    UNREACHABLE = "unreachable"
    REFUSED = "refused"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    ERROR = "error"


class DiagnosticOperation(str, Enum):
    DNS = "dns"
    TCP = "tcp"
    PING = "ping"
    HTTP = "http"
    TRACEROUTE = "traceroute"


class DiagnosticErrorCategory(str, Enum):
    VALIDATION = "validation"
    DNS = "dns"
    CONNECTION = "connection"
    TLS = "tls"
    HTTP = "http"
    TIMEOUT = "timeout"
    EXECUTION = "execution"
    PARSE = "parse"
    UNAVAILABLE = "unavailable"


class DiagnosticErrorCode(str, Enum):
    NAME_NOT_FOUND = "name_not_found"
    NO_ADDRESSES = "no_addresses"
    TEMPORARY_RESOLVER_FAILURE = "temporary_resolver_failure"
    RESOLVER_FAILURE = "resolver_failure"
    DNS_TIMEOUT = "dns_timeout"
    RESOLVER_UNAVAILABLE = "resolver_unavailable"
    CONNECTION_REFUSED = "connection_refused"
    CONNECTION_TIMEOUT = "connection_timeout"
    NETWORK_UNREACHABLE = "network_unreachable"
    CONNECTION_ERROR = "connection_error"
    MULTIPLE_ADDRESS_FAILURES = "multiple_address_failures"
    ADDRESS_ATTEMPT_LIMIT = "address_attempt_limit"
    PING_PLATFORM_UNSUPPORTED = "ping_platform_unsupported"
    PING_ADDRESS_FAMILY_UNSUPPORTED = "ping_address_family_unsupported"
    PING_EXECUTABLE_UNAVAILABLE = "ping_executable_unavailable"
    PING_PROCESS_START_FAILED = "ping_process_start_failed"
    PING_PROCESS_FAILED = "ping_process_failed"
    PING_OUTPUT_UNPARSEABLE = "ping_output_unparseable"
    PING_DEADLINE_EXCEEDED = "ping_deadline_exceeded"
    PING_UNEXPECTED_EXIT = "ping_unexpected_exit"


class DiagnosticTimingPhase(str, Enum):
    RESOLUTION = "resolution"
    CONNECTION = "connection"
    TLS = "tls"
    RESPONSE = "response"
    PROBE = "probe"
    TOTAL = "total"


class DiagnosticAddressFamily(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"


class DiagnosticError(BaseModel):
    category: DiagnosticErrorCategory
    code: DiagnosticErrorCode | None = None
    message: str = Field(min_length=1, max_length=500)


class DiagnosticMetadata(BaseModel):
    operation: DiagnosticOperation
    target: str = Field(min_length=1, max_length=2048)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_ms: float | None = Field(default=None, ge=0, allow_inf_nan=False)

    @model_validator(mode="after")
    def completion_must_not_precede_start(self) -> "DiagnosticMetadata":
        timestamps = (self.started_at, self.completed_at)
        if any(
            timestamp is not None
            and (timestamp.tzinfo is None or timestamp.utcoffset() is None)
            for timestamp in timestamps
        ):
            raise ValueError("Diagnostic timestamps must include a timezone.")
        if (
            self.started_at is not None
            and self.completed_at is not None
            and self.completed_at < self.started_at
        ):
            raise ValueError("completed_at must not precede started_at.")
        return self


class TimingMeasurement(BaseModel):
    phase: DiagnosticTimingPhase
    duration_ms: float | None = Field(default=None, ge=0, allow_inf_nan=False)


class DiagnosticResult(BaseModel):
    status: DiagnosticStatus
    metadata: DiagnosticMetadata
    error: DiagnosticError | None = None
    timings: list[TimingMeasurement] = Field(default_factory=list)


class DiagnosticOperationCapability(BaseModel):
    operation: DiagnosticOperation
    implemented: bool
    available: bool
    executable_available: bool | None = None
    limitation: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def available_operation_must_be_implemented(self) -> "DiagnosticOperationCapability":
        if self.available and not self.implemented:
            raise ValueError("An available operation must be implemented.")
        return self


class DiagnosticsCapabilitiesResponse(BaseModel):
    operating_system: str = Field(min_length=1, max_length=64)
    ping_executable_available: bool
    traceroute_executable_available: bool
    supported_operations: list[DiagnosticOperation] = Field(default_factory=list)
    operations: list[DiagnosticOperationCapability]
    platform_limitations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def supported_operations_must_be_available(self) -> "DiagnosticsCapabilitiesResponse":
        capabilities = {
            capability.operation: capability for capability in self.operations
        }
        if set(capabilities) != set(DiagnosticOperation):
            raise ValueError("Exactly one capability entry is required per operation.")
        if len(capabilities) != len(self.operations):
            raise ValueError("Operation capability entries must be unique.")

        available_operations = {
            capability.operation
            for capability in self.operations
            if capability.implemented and capability.available
        }
        if (
            len(self.supported_operations) != len(set(self.supported_operations))
            or set(self.supported_operations) != available_operations
        ):
            raise ValueError(
                "supported_operations must match implemented available operations."
            )
        if (
            capabilities[DiagnosticOperation.PING].executable_available
            != self.ping_executable_available
            or capabilities[DiagnosticOperation.TRACEROUTE].executable_available
            != self.traceroute_executable_available
        ):
            raise ValueError(
                "Executable availability must match the operation capability entries."
            )
        return self


class DnsResolveRequest(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    timeout_ms: int | None = Field(
        default=None,
        ge=MIN_DNS_TIMEOUT_MS,
        le=MAX_DNS_TIMEOUT_MS,
        strict=True,
    )

    @field_validator("host")
    @classmethod
    def host_must_be_valid(cls, value: str) -> str:
        return validate_host(value)


class DnsResolveResponse(BaseModel):
    metadata: DiagnosticMetadata
    status: DiagnosticStatus
    ipv4_addresses: list[IPv4Address] = Field(default_factory=list)
    ipv6_addresses: list[IPv6Address] = Field(default_factory=list)
    error: DiagnosticError | None = None
    timings: list[TimingMeasurement] = Field(default_factory=list)

    @model_validator(mode="after")
    def successful_resolution_must_have_addresses(self) -> "DnsResolveResponse":
        if self.status is DiagnosticStatus.SUCCESS and not (
            self.ipv4_addresses or self.ipv6_addresses
        ):
            raise ValueError("A successful DNS result must contain an address.")
        if self.status is DiagnosticStatus.SUCCESS and self.error is not None:
            raise ValueError("A successful DNS result must not contain an error.")
        if self.status is not DiagnosticStatus.SUCCESS and (
            self.ipv4_addresses or self.ipv6_addresses
        ):
            raise ValueError("A failed DNS result must not contain addresses.")
        if self.status is not DiagnosticStatus.SUCCESS and self.error is None:
            raise ValueError("A failed DNS result must contain an error.")
        return self


class ReverseDnsRequest(BaseModel):
    ip: IPv4Address | IPv6Address
    timeout_ms: int | None = Field(
        default=None,
        ge=MIN_DNS_TIMEOUT_MS,
        le=MAX_DNS_TIMEOUT_MS,
        strict=True,
    )

    @field_validator("ip", mode="before")
    @classmethod
    def normalize_ip(cls, value: object) -> IPv4Address | IPv6Address:
        return validate_ip_address(str(value))


class ReverseDnsResponse(BaseModel):
    metadata: DiagnosticMetadata
    status: DiagnosticStatus
    ip: IPv4Address | IPv6Address
    hostname: str | None = None
    ptr_record_found: bool
    error: DiagnosticError | None = None
    timings: list[TimingMeasurement] = Field(default_factory=list)

    @model_validator(mode="after")
    def ptr_result_must_be_consistent(self) -> "ReverseDnsResponse":
        if self.ptr_record_found != (self.hostname is not None):
            raise ValueError("PTR record state must match the hostname value.")
        if self.status is DiagnosticStatus.SUCCESS and self.error is not None:
            raise ValueError("A successful reverse DNS result must not contain an error.")
        if self.status is not DiagnosticStatus.SUCCESS and self.error is None:
            raise ValueError("A failed reverse DNS result must contain an error.")
        return self


class TcpConnectRequest(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535, strict=True)
    timeout_ms: int | None = Field(
        default=None,
        ge=MIN_TCP_TIMEOUT_MS,
        le=MAX_TCP_TIMEOUT_MS,
        strict=True,
    )

    @field_validator("host")
    @classmethod
    def host_must_be_valid(cls, value: str) -> str:
        return validate_host(value)

    @field_validator("port")
    @classmethod
    def port_must_be_valid(cls, value: int) -> int:
        return validate_port(value)


class TcpAddressAttempt(BaseModel):
    address: IPv4Address | IPv6Address
    status: DiagnosticStatus
    elapsed_ms: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    error: DiagnosticError | None = None


class TcpConnectResponse(BaseModel):
    metadata: DiagnosticMetadata
    status: DiagnosticStatus
    port: int = Field(ge=1, le=65535)
    resolved_addresses: list[IPv4Address | IPv6Address] = Field(default_factory=list)
    selected_remote_ip: IPv4Address | IPv6Address | None = None
    attempts: list[TcpAddressAttempt] = Field(default_factory=list)
    error: DiagnosticError | None = None
    timings: list[TimingMeasurement] = Field(default_factory=list)

    @model_validator(mode="after")
    def successful_connection_must_select_an_address(self) -> "TcpConnectResponse":
        if self.status is DiagnosticStatus.SUCCESS:
            if self.selected_remote_ip is None or not any(
                attempt.address == self.selected_remote_ip
                and attempt.status is DiagnosticStatus.SUCCESS
                for attempt in self.attempts
            ):
                raise ValueError(
                    "A successful TCP result must identify its successful address."
                )
            if self.error is not None:
                raise ValueError("A successful TCP result must not contain an error.")
        elif self.selected_remote_ip is not None:
            raise ValueError("A failed TCP result cannot select a remote address.")
        elif self.error is None:
            raise ValueError("A failed TCP result must contain an error.")
        return self


class PingRequest(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    packet_count: int = Field(ge=1, le=10, strict=True)
    timeout_ms: int = Field(ge=100, le=5000, strict=True)

    @field_validator("host")
    @classmethod
    def host_must_be_valid(cls, value: str) -> str:
        validate_host(value)
        return value


class PingResponse(BaseModel):
    metadata: DiagnosticMetadata
    status: DiagnosticStatus
    target: str = Field(min_length=1, max_length=253)
    resolved_ip: IPv4Address | IPv6Address | None = None
    address_family: DiagnosticAddressFamily | None = None
    packets_transmitted: int | None = Field(default=None, ge=0, strict=True)
    packets_received: int | None = Field(default=None, ge=0, strict=True)
    packet_loss_percentage: float | None = Field(
        default=None,
        ge=0,
        le=100,
        allow_inf_nan=False,
    )
    minimum_latency_ms: float | None = Field(
        default=None,
        ge=0,
        allow_inf_nan=False,
    )
    average_latency_ms: float | None = Field(
        default=None,
        ge=0,
        allow_inf_nan=False,
    )
    maximum_latency_ms: float | None = Field(
        default=None,
        ge=0,
        allow_inf_nan=False,
    )
    elapsed_ms: float = Field(ge=0, allow_inf_nan=False)
    error: DiagnosticError | None = None
    timings: list[TimingMeasurement] = Field(default_factory=list)

    @model_validator(mode="after")
    def measurements_must_be_consistent(self) -> "PingResponse":
        if self.resolved_ip is None:
            if self.address_family is not None:
                raise ValueError("Address family requires a resolved IP.")
        elif (
            self.address_family is DiagnosticAddressFamily.IPV4
            and not isinstance(self.resolved_ip, IPv4Address)
        ) or (
            self.address_family is DiagnosticAddressFamily.IPV6
            and not isinstance(self.resolved_ip, IPv6Address)
        ):
            raise ValueError("Address family must match the resolved IP.")

        if (
            self.packets_transmitted is not None
            and self.packets_received is not None
            and self.packets_received > self.packets_transmitted
        ):
            raise ValueError("Received packet count cannot exceed transmitted count.")
        if self.packets_received == 0 and any(
            value is not None
            for value in (
                self.minimum_latency_ms,
                self.average_latency_ms,
                self.maximum_latency_ms,
            )
        ):
            raise ValueError("Latency measurements require a received packet.")

        if self.status is DiagnosticStatus.SUCCESS and self.error is not None:
            raise ValueError("A successful Ping result must not contain an error.")
        if self.status in {
            DiagnosticStatus.TIMEOUT,
            DiagnosticStatus.UNREACHABLE,
            DiagnosticStatus.UNSUPPORTED,
            DiagnosticStatus.ERROR,
        } and self.error is None:
            raise ValueError("A failed Ping result must contain an error.")
        return self
