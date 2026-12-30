import asyncio

import httpx
import pytest

from app.api import routes
from app.main import app


def test_health_endpoint_returns_ok() -> None:
    async def request_health() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            return await client.get("/api/health")

    response = asyncio.run(request_health())

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_unexpected_api_errors_return_safe_internal_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_with_sensitive_detail() -> None:
        raise RuntimeError("private network details")

    monkeypatch.setattr(routes, "get_network_interfaces", fail_with_sensitive_detail)

    async def request_interfaces() -> httpx.Response:
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            return await client.get("/api/network/interfaces")

    response = asyncio.run(request_interfaces())

    assert response.status_code == 500
    assert response.json() == {"detail": "An unexpected internal error occurred."}
    assert "private network details" not in response.text
