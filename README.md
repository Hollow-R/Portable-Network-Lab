# Portable Network Lab

A modular desktop-first network engineering and cybersecurity application. The
current milestone establishes the FastAPI and React foundations; future network
features will be added as independently testable modules.

## Requirements

- Python 3.12+
- Node.js 20+
- npm
- On Windows, Npcap with WinPcap API-compatible mode for active ARP scans

## Run locally

### Backend

From the project root, create and activate a virtual environment, then install
the backend dependencies:

```powershell
py -3.12 -m venv backend\.venv
backend\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
python -m uvicorn app.main:app --app-dir backend --reload
```

The API is available at `http://localhost:8000`; its health endpoint is
`http://localhost:8000/api/health`.

### Frontend

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open the URL printed by Vite (normally `http://localhost:5173`). Vite proxies
`/api` requests to the backend. Set `VITE_API_BASE_URL` only when the API is
served from a different origin.

### Tests

```powershell
py -3.12 -m pip install -r backend\requirements-dev.txt
py -3.12 -m pytest backend\tests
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
network sysfs information where available.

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
`Get-NetNeighbor` are supported for the cache mode.

Scan jobs and results are kept in memory only (up to 20 completed jobs); no
database history is written. ARP-cache entries do not provide reliable
first/last-seen times, so those fields are `null`. Hostnames are best-effort
reverse lookups; manufacturer and device-type identification are not inferred.

Interface status and addresses are reported as the operating system provides
them; unavailable values are `null` or empty arrays. Other navigation pages
remain placeholders and do not display simulated network data. SQLite and
network diagnostics are planned for later Phase 1 increments.
