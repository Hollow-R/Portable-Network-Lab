import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.diagnostics import router as diagnostics_router
from app.api.routes import router
from app.core.config import settings
from app.services.discovery.interfaces import InterfaceEnumerationError
from app.services.discovery.scan_manager import ScanManager
from app.services.diagnostics.admission import DiagnosticsAdmission
from app.services.diagnostics.ping import PingProcessRunner
from app.services.diagnostics.resolver import DnsResolver

logger = logging.getLogger(__name__)

logging.basicConfig(
    level=settings.log_level,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    application.state.scan_manager = ScanManager(settings.scan_job_retention)
    application.state.diagnostics_admission = DiagnosticsAdmission()
    application.state.dns_resolver = DnsResolver(
        application.state.diagnostics_admission
    )
    application.state.ping_process_runner = PingProcessRunner()
    try:
        yield
    finally:
        application.state.diagnostics_admission.shutdown()
        application.state.ping_process_runner.shutdown()
        application.state.dns_resolver.shutdown()
        application.state.scan_manager.shutdown()


app = FastAPI(
    title="Portable Network Lab API",
    version="0.1.0",
    description="Backend API for the Portable Network Lab desktop application.",
    lifespan=lifespan,
)


@app.exception_handler(InterfaceEnumerationError)
async def handle_interface_enumeration_error(
    _request: Request,
    _error: InterfaceEnumerationError,
) -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={
            "detail": "Network interface information is temporarily unavailable."
        },
    )


@app.exception_handler(Exception)
async def handle_unexpected_error(
    request: Request,
    error: Exception,
) -> JSONResponse:
    logger.error(
        "Unhandled API error for %s %s.",
        request.method,
        request.url.path,
        exc_info=(type(error), error, error.__traceback__),
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected internal error occurred."},
    )


app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.frontend_origins),
    allow_methods=["GET", "POST"],
    allow_headers=["Accept", "Content-Type"],
)

app.include_router(router, prefix="/api")
app.include_router(diagnostics_router, prefix="/api")
