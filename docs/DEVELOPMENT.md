# Development Guide

## Prerequisites

- Python 3.12 or later
- Node.js 20 or later and npm
- On Windows, Npcap in WinPcap API-compatible mode for active ARP discovery

## Install and run

From the repository root, create the backend environment and install its
dependencies once:

```powershell
py -3.12 -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

Install frontend dependencies once, or after changing frontend dependencies:

```powershell
Set-Location frontend
npm install
```

Run the following `Set-Location` commands from PowerShell terminals opened at
the repository root.

In Terminal 1, start the backend and leave it running:

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m app.run
```

Verify the health endpoint from another PowerShell terminal:

```powershell
Invoke-RestMethod "http://127.0.0.1:8000/api/health"
```

It should return `status : ok`. In Terminal 2, start the frontend:

```powershell
Set-Location frontend
npm run dev
```

The default frontend uses Vite's `/api` proxy at `http://127.0.0.1:8000`;
the backend binds to `127.0.0.1:8000`. The backend is intentionally not
exposed on the local network by default. Open the URL printed by Vite,
normally `http://localhost:5173`. Both terminals must remain running.

If the Dashboard reports a request timeout, request the health endpoint
directly. If it also times out, stop and restart the backend, then inspect the
backend terminal for startup or request errors. The default health-check
request timeout is 10 seconds; a different frontend port does not resolve a
backend that accepts connections but does not answer requests.

For a custom backend port, set `BACKEND_PORT` in the backend process
environment and set `API_PROXY_TARGET` to that same host and port in
`frontend\.env.local`. Restart both processes after changing either setting.
When using the Vite proxy, leave `VITE_API_BASE_URL` empty.

For example, to use port `8001`, start the backend from the repository root
with:

```powershell
$env:BACKEND_PORT = "8001"
Set-Location backend
.\.venv\Scripts\python.exe -m app.run
```

Set `API_PROXY_TARGET=http://127.0.0.1:8001` in `frontend\.env.local` before
starting Vite.

## Configuration

The backend reads these variables from its process environment when the app
starts. It does not load `.env` files. The root `.env.example` lists backend
settings for reference; it is not loaded automatically.

| Variable | Default | Purpose |
| --- | --- | --- |
| `BACKEND_HOST` | `127.0.0.1` | Uvicorn bind address. Keep loopback-only unless there is a deliberate deployment plan. |
| `BACKEND_PORT` | `8000` | Uvicorn port. |
| `FRONTEND_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated explicit browser origins. No wildcard, credentials, paths, or query strings. |
| `FRONTEND_ORIGIN` | unset | Legacy single-origin fallback, used only when `FRONTEND_ORIGINS` is unset. |
| `LOG_LEVEL` | `INFO` | Python logging level. |
| `MAX_SCAN_HOSTS` | `256` | Maximum usable IPv4 hosts per scan; validated to the range 1–256. |
| `ARP_TIMEOUT_SECONDS` | `2.0` | Active ARP capture timeout. |
| `HOSTNAME_RESOLUTION_TIMEOUT_SECONDS` | `1.0` | Maximum wait for one reverse DNS lookup. |
| `SCAN_JOB_RETENTION` | `20` | Number of completed in-memory scan jobs retained. |

Vite loads `frontend\.env.local` automatically. Start by copying
`frontend\.env.example` to that file. `API_PROXY_TARGET` is read by the Vite
config only; the other settings are embedded in the frontend:

| Variable | Default | Purpose |
| --- | --- | --- |
| `API_PROXY_TARGET` | `http://127.0.0.1:8000` | HTTP(S) origin Vite proxies `/api` to. Use this when changing the backend host or port while keeping same-origin browser requests. |
| `VITE_API_BASE_URL` | empty | Empty uses the Vite `/api` proxy. Otherwise set an absolute HTTP(S) origin only; configure the matching backend CORS origin. |
| `VITE_API_TIMEOUT_MS` | `10000` | Request timeout, validated from 1,000 to 120,000 ms. |
| `VITE_SCAN_POLL_INTERVAL_MS` | `750` | Scan status polling interval, validated from 100 to 10,000 ms. |

Do not put secrets in `VITE_` variables: Vite embeds them in browser-delivered
assets.

## Checks

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m pytest tests
.\.venv\Scripts\python.exe -m compileall -q app tests

Set-Location ..\frontend
npm test
npm run build
npm audit
```

Backend network operations are mocked in unit tests; the test suite does not
scan the developer's network. `npm audit` reports dependency advisories for
both production and development packages.

## Diagnostics

The diagnostics module currently provides shared Pydantic contracts,
centralized validation, non-blocking admission control, forward/reverse DNS,
single-host/single-port TCP checks, Ping, and
`GET /api/diagnostics/capabilities`. HTTP/HTTPS and traceroute are not
implemented.

The fixed limits are centralized in
`backend/app/services/diagnostics/validation.py`:

| Resource/input | Limit |
| --- | --- |
| Ports | 1–65535 |
| Ping packet count | 1–10 |
| Ping per-packet timeout | 100–5,000 ms |
| Ping absolute deadline, including hostname resolution | 20 seconds |
| DNS timeout | 100–5,000 ms (default 3,000 ms) |
| TCP overall timeout | 100–5,000 ms (default 3,000 ms) |
| TCP sequential address attempts | At most 16 |
| Traceroute maximum hops | 30 |
| Traceroute per-hop timeout | 100–5,000 ms |
| Traceroute absolute deadline | 35 seconds |
| Concurrent diagnostics | 4 |
| Concurrent traceroutes | 1 |
| DNS resolver processes | 2 |

Admission is non-blocking: work exceeding a resource limit is rejected rather
than placed in an unbounded queue. The diagnostics admission controller is
created and closed by the FastAPI lifespan independently of the existing
Network Discovery `ScanManager`. At most four diagnostic requests can be
active, with at most two spawned DNS resolver children. Resolver children
receive only a hostname or IP address and use the system resolver. This process
isolation enforces DNS deadlines even if an OS resolver call blocks; timed-out
children are terminated, then killed if necessary, and reaped before the
resolver slot is released. If reaping fails, the resolver is disabled and its
slot remains held.

DNS timeout measures the operation from before process startup, with up to
750 ms additional bounded cleanup time after timeout. Process startup is
included in the measured duration; because the operating system's synchronous
process-creation call cannot itself be preempted, an exceptional startup stall
can exceed the requested deadline. TCP's overall deadline includes DNS and
sequential connection attempts. Hostnames
are resolved once through the controlled resolver; TCP connects to the
resulting numeric addresses directly. A client-side abort does not cancel the
backend operation: synchronous work finishes or reaches its deadline, and
resolver child cleanup still runs. No diagnostic results are persisted.

`GET /api/diagnostics/capabilities` reports DNS/TCP as implemented and
available only while the resolver manager is healthy. Ping is reported
implemented only on Windows, Linux, and macOS when the platform's Ping
executable is available. Ping to an IP literal does not require the resolver;
hostname targets do.

`POST /api/diagnostics/ping` accepts one hostname or IP literal, a packet count,
and a per-reply timeout. It resolves hostnames using the existing spawned
resolver and passes only a numeric destination to the OS utility. Windows
uses `ping.exe -n` with `-w` milliseconds, Linux uses `ping -n -c` with
`-W` fractional seconds, and macOS uses `ping -n -c` with `-W` milliseconds.
macOS IPv6 Ping is unsupported because its `ping6` utility does not expose a
compatible per-reply timeout.

The Ping service runs synchronously in FastAPI's worker pool. Its endpoint
holds the shared global diagnostic admission lease inside the worker through
operation completion, so a client-side abort does not release capacity while
the backend thread is still running. The lifespan-managed Ping process owner
tracks subprocesses, terminates and then kills on the absolute deadline, and
reaps before returning or releasing the lease. Shutdown cleans up any managed
Ping subprocesses. Process creation itself cannot be preempted by the
application, and required termination/reaping may extend the response beyond
the 20-second operation deadline.

The Windows, Linux, and macOS parsers extract numeric packet-statistic and
latency structures separately. Unavailable measurements remain `null`;
unrecognized output returns an explicit parsing error. Since unreachable
message text varies by OS locale, an unrecognized localized error is not
reclassified as unreachable.

Network measurement routes and response fields are documented in
[API.md](API.md). Admission saturation is rejected immediately with HTTP
`429`; malformed requests return `422`, and unavailable resolver or process
services return `503`.

## Windows active-scan prerequisites

The capability endpoint reports whether active ARP is available. On Windows,
active discovery requires Scapy, Npcap installed with WinPcap API-compatible
mode, and an elevated Administrator backend process. Missing prerequisites
disable active scanning with an explanation; the UI does not treat that state
as a successful empty scan. ARP-cache mode reads existing neighbor entries and
does not send packets.

Scan jobs, cancellation state, and results are held in memory. They are lost
when the backend restarts and old completed jobs can expire when retention is
exceeded. Cancellation is cooperative; packet capture and a bounded hostname
lookup may take until their configured timeout to finish.
