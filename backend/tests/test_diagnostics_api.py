import asyncio

import httpx
import pytest
from fastapi import FastAPI

from app import main
from app.main import app
from app.schemas.diagnostics import DiagnosticOperation
from app.services.diagnostics.admission import (
    AdmissionRejectedError,
    DiagnosticsAdmission,
)
from app.services.diagnostics import capabilities
from app.services.diagnostics import tcp as tcp_service
from app.services.diagnostics.resolver import ResolverResult, ResolverResultKind


def test_capabilities_endpoint_reports_dns_tcp_and_real_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(capabilities.platform, "system", lambda: "Windows")
    detected: list[str] = []

    def fake_which(name: str) -> str:
        detected.append(name)
        return f"C:\\Windows\\System32\\{name}"

    monkeypatch.setattr(capabilities.shutil, "which", fake_which)
    monkeypatch.setattr(
        app.state,
        "dns_resolver",
        FakeResolver(),
        raising=False,
    )

    async def request_capabilities() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.get("/api/diagnostics/capabilities")

    response = asyncio.run(request_capabilities())
    body = response.json()

    assert response.status_code == 200
    assert body["operating_system"] == "Windows"
    assert body["ping_executable_available"] is True
    assert body["traceroute_executable_available"] is True
    assert body["supported_operations"] == ["dns", "tcp", "ping"]
    assert {item["operation"] for item in body["operations"]} == {
        operation.value for operation in DiagnosticOperation
    }
    implemented = {
        item["operation"]: item["implemented"] for item in body["operations"]
    }
    available = {
        item["operation"]: item["available"] for item in body["operations"]
    }
    assert implemented == {
        "dns": True,
        "tcp": True,
        "ping": True,
        "http": False,
        "traceroute": False,
    }
    assert available == implemented
    assert [item["operation"] for item in body["operations"] if item["executable_available"]] == [
        "ping",
        "traceroute",
    ]
    assert detected == ["ping.exe", "tracert.exe"]


def test_capabilities_endpoint_reports_missing_executables_and_unsupported_platform(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(capabilities.platform, "system", lambda: "FreeBSD")
    monkeypatch.setattr(
        capabilities.shutil,
        "which",
        lambda _name: pytest.fail("No executable lookup expected on unsupported OS."),
    )

    response = capabilities.get_diagnostics_capabilities()

    assert response.operating_system == "FreeBSD"
    assert not response.ping_executable_available
    assert not response.traceroute_executable_available
    assert response.supported_operations == [
        DiagnosticOperation.DNS,
        DiagnosticOperation.TCP,
    ]
    assert any("not configured" in item for item in response.platform_limitations)
    assert all(
        operation.available
        for operation in response.operations
        if operation.operation in {DiagnosticOperation.DNS, DiagnosticOperation.TCP}
    )
    assert all(
        not operation.available
        for operation in response.operations
        if operation.operation not in {DiagnosticOperation.DNS, DiagnosticOperation.TCP}
    )


def test_capabilities_endpoint_reports_missing_windows_executables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(capabilities.platform, "system", lambda: "Windows")
    detected: list[str] = []

    def fake_which(name: str) -> str | None:
        detected.append(name)
        return None

    monkeypatch.setattr(capabilities.shutil, "which", fake_which)
    response = capabilities.get_diagnostics_capabilities()

    assert not response.ping_executable_available
    assert not response.traceroute_executable_available
    assert detected == ["ping.exe", "tracert.exe"]
    assert all(
        operation.available
        for operation in response.operations
        if operation.operation in {DiagnosticOperation.DNS, DiagnosticOperation.TCP}
    )
    assert all(
        not operation.available
        for operation in response.operations
        if operation.operation not in {DiagnosticOperation.DNS, DiagnosticOperation.TCP}
    )


def test_capabilities_disable_dns_and_tcp_when_resolver_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(capabilities.platform, "system", lambda: "FreeBSD")
    response = capabilities.get_diagnostics_capabilities(
        resolver_available=False,
    )

    assert response.supported_operations == []
    for operation in response.operations:
        if operation.operation in {DiagnosticOperation.DNS, DiagnosticOperation.TCP}:
            assert operation.implemented
            assert not operation.available
            assert operation.limitation is not None


def test_diagnostics_admission_is_initialized_and_shutdown_with_app_lifespan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shutdown_calls: list[bool] = []

    class FakeScanManager:
        def __init__(self, _retention: int) -> None:
            pass

        def shutdown(self) -> None:
            shutdown_calls.append(True)

    monkeypatch.setattr(main, "ScanManager", FakeScanManager)
    class FakeResolverManager:
        def __init__(self, _admission: DiagnosticsAdmission) -> None:
            self.shutdown_called = False

        def shutdown(self) -> None:
            self.shutdown_called = True

        @property
        def available(self) -> bool:
            return True

    resolver_managers: list[FakeResolverManager] = []

    def create_resolver(admission: DiagnosticsAdmission) -> FakeResolverManager:
        resolver = FakeResolverManager(admission)
        resolver_managers.append(resolver)
        return resolver

    monkeypatch.setattr(main, "DnsResolver", create_resolver)
    application = FastAPI()

    async def exercise_lifespan() -> None:
        async with main.lifespan(application):
            admission = application.state.diagnostics_admission
            assert not admission.snapshot.closed
            assert application.state.dns_resolver.available
            lease = admission.acquire_operation()
            lease.release()

        assert application.state.diagnostics_admission.snapshot.closed

    asyncio.run(exercise_lifespan())
    assert shutdown_calls == [True]
    assert resolver_managers[0].shutdown_called


class FakeResolver:
    available = True

    def __init__(self) -> None:
        self.forward_calls: list[tuple[str, int]] = []

    def resolve_forward(self, _host: str, _timeout_ms: int) -> ResolverResult:
        self.forward_calls.append((_host, _timeout_ms))
        return ResolverResult(
            ResolverResultKind.SUCCESS,
            addresses=("192.0.2.8",),
        )

    def resolve_reverse(self, _address: str, _timeout_ms: int) -> ResolverResult:
        return ResolverResult(
            ResolverResultKind.SUCCESS,
            hostname="router.example.test",
        )


def test_dns_endpoint_returns_typed_measurements_and_releases_admission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admission = DiagnosticsAdmission()
    monkeypatch.setattr(app.state, "diagnostics_admission", admission, raising=False)
    monkeypatch.setattr(app.state, "dns_resolver", FakeResolver(), raising=False)

    async def request_dns() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/dns/resolve",
                json={"host": "example.test", "timeout_ms": 500},
            )

    response = asyncio.run(request_dns())

    assert response.status_code == 200
    assert response.json()["status"] == "success"
    assert response.json()["ipv4_addresses"] == ["192.0.2.8"]
    assert admission.snapshot.diagnostics == 0


def test_reverse_dns_and_tcp_endpoints_return_typed_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        app.state,
        "diagnostics_admission",
        DiagnosticsAdmission(),
        raising=False,
    )
    monkeypatch.setattr(app.state, "dns_resolver", FakeResolver(), raising=False)
    monkeypatch.setattr(tcp_service, "_connect", lambda *_args: None)

    async def request_endpoints() -> tuple[httpx.Response, httpx.Response]:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            reverse = await client.post(
                "/api/diagnostics/dns/reverse",
                json={"ip": "192.0.2.8"},
            )
            tcp = await client.post(
                "/api/diagnostics/tcp/connect",
                json={"host": "example.test", "port": 443},
            )
            return reverse, tcp

    reverse_response, tcp_response = asyncio.run(request_endpoints())

    assert reverse_response.status_code == 200
    assert reverse_response.json()["ptr_record_found"] is True
    assert reverse_response.json()["hostname"] == "router.example.test"
    assert tcp_response.status_code == 200
    assert tcp_response.json()["status"] == "success"
    assert tcp_response.json()["selected_remote_ip"] == "192.0.2.8"


def test_dns_endpoint_rejects_invalid_input_before_resolver_use(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = FakeResolver()
    monkeypatch.setattr(
        app.state,
        "diagnostics_admission",
        DiagnosticsAdmission(),
        raising=False,
    )
    monkeypatch.setattr(app.state, "dns_resolver", resolver, raising=False)

    async def request_dns() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/dns/resolve",
                json={"host": "invalid host"},
            )

    response = asyncio.run(request_dns())

    assert response.status_code == 422
    assert resolver.forward_calls == []


def test_dns_endpoint_rejects_when_global_capacity_is_full(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admission = DiagnosticsAdmission()
    leases = [admission.acquire_operation() for _ in range(4)]
    monkeypatch.setattr(app.state, "diagnostics_admission", admission, raising=False)
    monkeypatch.setattr(app.state, "dns_resolver", FakeResolver(), raising=False)

    async def request_dns() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/dns/resolve",
                json={"host": "example.test"},
            )

    response = asyncio.run(request_dns())
    for lease in leases:
        lease.release()

    assert response.status_code == 429
    assert response.json()["detail"]["resource"] == "diagnostics"
    assert admission.snapshot.diagnostics == 0


def test_resolver_capacity_rejection_is_reported_as_http_429(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class BusyResolver(FakeResolver):
        def resolve_forward(self, _host: str, _timeout_ms: int) -> ResolverResult:
            raise AdmissionRejectedError("resolver_process")

    monkeypatch.setattr(
        app.state,
        "diagnostics_admission",
        DiagnosticsAdmission(),
        raising=False,
    )
    monkeypatch.setattr(app.state, "dns_resolver", BusyResolver(), raising=False)

    async def request_dns() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/api/diagnostics/dns/resolve",
                json={"host": "example.test"},
            )

    response = asyncio.run(request_dns())

    assert response.status_code == 429
    assert response.json()["detail"]["resource"] == "resolver_process"
