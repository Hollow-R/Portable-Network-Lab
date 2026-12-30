import asyncio

import httpx

from app.main import app


def _preflight(origin: str) -> httpx.Response:
    async def send_request() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            return await client.options(
                "/api/network/discovery/scans",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type",
                },
            )

    return asyncio.run(send_request())


def test_cors_allows_explicit_frontend_origin_and_post_json() -> None:
    response = _preflight("http://localhost:5173")

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "POST" in response.headers["access-control-allow-methods"]
    allowed_headers = {
        header.strip().lower()
        for header in response.headers["access-control-allow-headers"].split(",")
    }
    assert {"accept", "content-type"} <= allowed_headers
    assert "authorization" not in allowed_headers


def test_cors_rejects_unconfigured_origin() -> None:
    response = _preflight("https://untrusted.example")

    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers
