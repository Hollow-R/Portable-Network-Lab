import math
import os
from dataclasses import dataclass
from typing import Mapping
from urllib.parse import urlsplit


_DEFAULT_FRONTEND_ORIGINS = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)
_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


def _read_int(
    environ: Mapping[str, str],
    name: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    value = environ.get(name)
    if value is None:
        return default
    try:
        parsed = int(value)
    except ValueError as error:
        raise ValueError(f"{name} must be an integer.") from error
    if not minimum <= parsed <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}.")
    return parsed


def _read_float(
    environ: Mapping[str, str],
    name: str,
    default: float,
    minimum: float,
    maximum: float,
) -> float:
    value = environ.get(name)
    if value is None:
        return default
    try:
        parsed = float(value)
    except ValueError as error:
        raise ValueError(f"{name} must be a number.") from error
    if not math.isfinite(parsed) or not minimum <= parsed <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}.")
    return parsed


def _read_origins(environ: Mapping[str, str]) -> tuple[str, ...]:
    configured = environ.get("FRONTEND_ORIGINS")
    if configured is None:
        legacy_origin = environ.get("FRONTEND_ORIGIN")
        if legacy_origin is not None:
            configured = legacy_origin

    if configured is None:
        return _DEFAULT_FRONTEND_ORIGINS

    origins = tuple(origin.strip() for origin in configured.split(",") if origin.strip())
    if not origins:
        raise ValueError("FRONTEND_ORIGINS must contain at least one origin.")

    validated: list[str] = []
    for origin in origins:
        parsed = urlsplit(origin)
        if (
            origin == "*"
            or parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or parsed.username
            or parsed.password
        ):
            raise ValueError(
                "FRONTEND_ORIGINS must contain explicit HTTP(S) origins without "
                "paths, credentials, queries, or wildcard values."
            )
        validated.append(f"{parsed.scheme}://{parsed.netloc}")
    return tuple(dict.fromkeys(validated))


@dataclass(frozen=True)
class Settings:
    backend_host: str
    backend_port: int
    frontend_origins: tuple[str, ...]
    log_level: str
    max_scan_hosts: int
    arp_timeout_seconds: float
    hostname_resolution_timeout_seconds: float
    scan_job_retention: int


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    source = os.environ if environ is None else environ
    backend_host = source.get("BACKEND_HOST", "127.0.0.1").strip()
    if not backend_host:
        raise ValueError("BACKEND_HOST cannot be empty.")

    log_level = source.get("LOG_LEVEL", "INFO").strip().upper()
    if log_level not in _LOG_LEVELS:
        raise ValueError(f"LOG_LEVEL must be one of {', '.join(sorted(_LOG_LEVELS))}.")

    return Settings(
        backend_host=backend_host,
        backend_port=_read_int(source, "BACKEND_PORT", 8000, 1, 65535),
        frontend_origins=_read_origins(source),
        log_level=log_level,
        max_scan_hosts=_read_int(source, "MAX_SCAN_HOSTS", 256, 1, 256),
        arp_timeout_seconds=_read_float(
            source,
            "ARP_TIMEOUT_SECONDS",
            2.0,
            0.1,
            30.0,
        ),
        hostname_resolution_timeout_seconds=_read_float(
            source,
            "HOSTNAME_RESOLUTION_TIMEOUT_SECONDS",
            1.0,
            0.1,
            10.0,
        ),
        scan_job_retention=_read_int(source, "SCAN_JOB_RETENTION", 20, 1, 1000),
    )


settings = load_settings()
