# Portable Network Lab

A modular desktop-first network engineering and cybersecurity application. The
current milestone supports local interface inspection, explicitly confirmed
IPv4 subnet discovery, and bounded one-shot DNS/TCP/Ping diagnostics; additional
network features will be added as independently testable modules.

## Requirements

- Python 3.12+
- Node.js 20+
- npm
- On Windows, Npcap with WinPcap API-compatible mode for active ARP scans
  (optional; required only for active ARP discovery)

## Run locally

### First-time setup

Run once from the project root to create the backend environment and install
its dependencies:

```powershell
py -3.12 -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

Install frontend dependencies once, or again after frontend dependencies
change:

```powershell
Set-Location frontend
npm install
```

### Start the application

Keep both terminals open while using the application.
Start each PowerShell terminal from the repository root.

In **Terminal 1**, start the backend:

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m app.run
```

Verify the backend from another PowerShell terminal before starting the
frontend:

```powershell
Invoke-RestMethod "http://127.0.0.1:8000/api/health"
```

The expected response is `status : ok`. By default, the backend listens on
`127.0.0.1:8000`.

In **Terminal 2**, start Vite:

```powershell
Set-Location frontend
npm run dev
```

Open the URL printed by Vite (normally `http://localhost:5173`). Vite proxies
`/api` requests to `http://127.0.0.1:8000`, so both terminals must remain
running. If the Dashboard reports a timeout, check the health URL directly
first. If that request also times out, stop the backend with `Ctrl+C`, restart
it in Terminal 1, and inspect its terminal output; changing the frontend port
will not fix an unresponsive backend.

For a custom backend port, configure `BACKEND_PORT` for the backend process
and set the same host and port in `API_PROXY_TARGET` in
`frontend\.env.local`, then restart both processes. Keep `VITE_API_BASE_URL`
empty when using the Vite proxy. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)
for a PowerShell example and configuration details.

On Windows, active ARP discovery additionally requires Npcap installed in
WinPcap API-compatible mode and the backend started from an Administrator
terminal. The Dashboard health check and interface inspection do not require
Administrator privileges. ARP-cache discovery is a separate fallback and does
not send packets.

### Tests

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest tests

Set-Location ..\frontend
npm test
npm run build
```

## Architecture

- `backend/app/api` contains HTTP route definitions.
- `backend/app/schemas` contains typed API response models.
- `backend/app/core` contains application configuration.
- `frontend/src/services` isolates HTTP communication from presentation.
- `frontend/src/pages` contains page-level UI.

The health endpoint and local network interface discovery are implemented.
Interface information is read from the operating system with `psutil` and is
available at `GET /api/network/interfaces`. Windows interface classification
uses the `HardwareInterface` property reported by `Get-NetAdapter`; unavailable
classifications are returned as `unknown`. Linux uses the operating system's
network sysfs information where available. The Network Discovery page shows
interface status and classification, distinguishes loopback and link-local
information, and provides expandable interface details.

Local network discovery is available through:

- `GET /api/network/discovery/targets` — eligible interface/subnet options and
  the maximum scan size.
- `GET /api/network/discovery/capabilities` — active ARP and ARP-cache
  availability, including Windows prerequisites.
- `POST /api/network/discovery/scans` — starts a scan after the client confirms
  authorization and sends the selected interface, IPv4 address, and displayed
  subnet. The backend recalculates and validates the subnet before scanning.
- `GET /api/network/discovery/scans/{scan_id}` — reads scan progress/results.
- `POST /api/network/discovery/scans/{scan_id}/cancel` — requests cancellation.

Active discovery uses Scapy ARP requests, limited to 256 usable hosts, with a
short packet-capture timeout and at most one scan running at a time. On Windows,
install Npcap with WinPcap API-compatible mode enabled and run the backend from
an elevated Administrator terminal. Without those prerequisites, active scans
are reported as unavailable rather than treated as empty results. The optional
ARP-cache mode reads existing operating-system neighbor entries without
sending packets; those results are marked `arp_cache` and do not establish
that a device is currently online. Linux `/proc/net/arp` and Windows
`Get-NetNeighbor` are supported for the cache mode. Scan progress,
cancellation, capability reporting, and discovery results are presented
separately; no sample devices are shown.

Scan jobs and results are kept in memory only (up to 20 completed jobs); no
database history is written. ARP-cache entries do not provide reliable
first/last-seen times, so those fields are `null`. Hostnames are best-effort
reverse lookups; manufacturer and device-type identification are not inferred.

Interface status and addresses are reported as the operating system provides
them; unavailable values are `null` or empty arrays. Other navigation pages
remain placeholders and do not display simulated network data. Phase 2
currently provides one-shot forward/reverse DNS, single-host/single-port TCP
checks, and bounded Ping diagnostics, with shared typed contracts,
controlled admission, and a capability endpoint
(`GET /api/diagnostics/capabilities`). Ping supports Windows, Linux, and macOS
executables; macOS IPv6 Ping is unsupported because its utility cannot enforce
the required per-reply timeout. HTTP/HTTPS, traceroute, diagnostic history,
and SQLite persistence are not implemented.

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for environment configuration
and local setup, [docs/API.md](docs/API.md) for endpoint contracts, and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for module responsibilities and
data flow. Use [docs/ROADMAP.md](docs/ROADMAP.md) to track completed milestones,
current verification gaps, and planned phases.
