# Portable Network Lab Roadmap

**Last updated:** 2026-12-28

**Current position:** Phase 2 shared diagnostics foundation, one-shot DNS/TCP,
and Ping are implemented. HTTP/HTTPS and traceroute remain; controlled
Windows active-ARP verification also remains open.

This document is the progress checklist. “Implemented” means the feature has
code and automated coverage; it does not mean every operating system,
permission level, or live network path has been verified.

## At a glance

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Desktop foundation | Complete |
| 1 | Network interfaces and local IPv4 device discovery | Implemented; Windows active ARP still needs live verification |
| 1.5 | Configuration, lifecycle, errors, frontend state, tests, and developer documentation | Implemented |
| 2 | Network diagnostics and measurement history | Foundation, DNS/TCP, and Ping implemented; HTTP/HTTPS and traceroute remain |
| 3 | Wireless intelligence | Planned |
| 4 | Local network context and topology | Planned |
| 5 | Security Lab | Planned; authorized, non-disruptive workflows only |
| 6 | Analytics and reporting | Planned |
| 7 | Optional hardware integration | Future; not part of the desktop milestones |

## Phase 0 — Desktop foundation

**Status: Complete**

- [x] Establish the FastAPI backend and React/TypeScript/Vite frontend.
- [x] Provide a dark desktop-oriented shell, sidebar, Dashboard, and module
  placeholders.
- [x] Add frontend/backend communication and `GET /api/health`.
- [x] Keep API routes, services, schemas, and UI responsibilities separated.
- [x] Provide local development, configuration, architecture, and API
  documentation.

The current shell and backend entry points are in [App.tsx](../frontend/src/App.tsx),
[main.py](../backend/app/main.py), and [run.py](../backend/app/run.py).

## Phase 1 — Network Discovery

**Status: Implemented; some Windows live behavior remains environment-dependent**

### Interface inspection

- [x] Read interface addresses and operational status from psutil.
- [x] Include inactive adapters, virtual adapters, VPNs, and interfaces without
  IPv4 rather than hiding them.
- [x] Report IPv4/IPv6, MAC, mask, broadcast, MTU, and speed where available.
- [x] Classify physical/virtual/loopback only where OS metadata supports it;
  otherwise report `unknown`.
- [x] Detect 169.254.0.0/16 IPv4 addresses and label them informationally.
- [x] Show interface summary metrics, a table, and expandable details.

Implementation: [interfaces.py](../backend/app/services/discovery/interfaces.py),
[classification.py](../backend/app/services/discovery/classification.py), and
the [discovery components](../frontend/src/components/discovery/).

### Explicit local IPv4 discovery

- [x] Offer only operational, non-loopback interfaces with valid,
  non-link-local IPv4 configuration as scan targets.
- [x] Calculate and validate network, CIDR, broadcast, and usable host count
  with Python's `ipaddress` module.
- [x] Limit scans to 256 usable hosts.
- [x] Require the user to select and confirm the exact target subnet before
  starting a scan.
- [x] Support active Scapy ARP observations and a separate OS ARP-cache
  fallback.
- [x] Distinguish active results from cache entries; do not report cache data
  as proof that a device is online.
- [x] Return IP, MAC, best-effort hostname, discovery method, and timestamps
  where their meaning is reliable.
- [x] Provide progress, cancellation, rescan, capability information, and
  empty/error states.
- [x] Reject invalid targets and avoid scanning when a required capability is
  unavailable.

Implementation: [subnet.py](../backend/app/services/discovery/subnet.py),
[targets.py](../backend/app/services/discovery/targets.py),
[arp.py](../backend/app/services/discovery/arp.py),
[arp_cache.py](../backend/app/services/discovery/arp_cache.py), and
[scan_manager.py](../backend/app/services/discovery/scan_manager.py).

### Phase 1 completion gate

- [ ] On a Windows machine with Npcap installed in WinPcap-compatible mode,
  run the backend elevated and verify one small, explicitly authorized local
  subnet using active ARP.
- [x] Keep active ARP visibly unavailable when its prerequisites are absent;
  do not present that condition as an empty successful scan.
- [x] Verify the frontend can display actual API interface data without
  embedding example devices in production UI.

The active scan has not been run in the current environment because the
required Windows capture/privilege prerequisites were unavailable. Unit tests
mock packet and OS operations. ARP-cache mode and API behavior have test
coverage. See [DEVELOPMENT.md](DEVELOPMENT.md) for the Windows setup.

## Phase 1.5 — Stabilization

**Status: Implemented**

- [x] Validate backend environment configuration and keep the default bind
  address local.
- [x] Restrict CORS to explicit configured origins.
- [x] Make scan-manager creation and shutdown part of FastAPI lifespan.
- [x] Load Scapy only when active ARP is requested and report missing Windows
  prerequisites clearly.
- [x] Bound scan concurrency, retention, packet waits, and hostname lookup
  behavior.
- [x] Map expected failures to safe HTTP responses and log unexpected server
  failures.
- [x] Add typed frontend API errors, response validation, timeouts, and abort
  handling.
- [x] Keep scan polling/results when navigating between pages and treat
  expired in-memory scan history separately from transient polling failures.
- [x] Split the Network Discovery view into focused presentation components
  without changing the approved design.
- [x] Make the Vite API proxy target configurable.
- [x] Add tests and document setup, API contracts, architecture, and this
  roadmap.
- [x] Verify backend tests, frontend tests/build, dependency audit, and the
  configurable proxy path.

Scan jobs are intentionally in memory only. A backend restart loses them;
there is no database-backed scan history yet.

## Phase 2 — Network Diagnostics

**Status: Foundation, DNS/TCP, and Ping implemented; HTTP/HTTPS and traceroute remain**

### Stage 1 — Shared foundation

- [x] Add common typed diagnostic status, metadata, error, timing, and
  capability schemas.
- [x] Add standard-library validation for hostnames, IP addresses, ports, and
  bounded operation parameters.
- [x] Centralize operation bounds and implement non-blocking global,
  traceroute, and resolver admission limits.
- [x] Add lifespan-managed diagnostics admission independent of discovery
  scan management.
- [x] Add `GET /api/diagnostics/capabilities`, checking executable presence
  without running commands and reporting operation implementation accurately.

At the end of Stage 1, no diagnostic operations were implemented. Stage 2
added DNS and TCP; Stage 3 below adds Ping.

### Stage 2 — DNS and TCP

- [x] Add forward A/AAAA system-resolver lookup and reverse DNS lookup.
- [x] Isolate resolver calls in spawned processes so blocking OS resolver calls
  can be terminated at a deadline; reap children before releasing resolver
  capacity.
- [x] Add a one-host/one-port TCP connection check using numeric resolved
  addresses, with a bounded total deadline and at most 16 sequential attempts.
- [x] Return typed results and explicit resolver, connection, timeout,
  refusal, unreachable, and partial-attempt-cap states.
- [x] Add deterministic DNS/TCP service, API, schema, and resolver-lifecycle
  tests without public-network access.
- [x] Document routes, bounds, process cleanup, and cancellation behavior.

These are synchronous one-shot results and are not persisted. Aborting the
client request does not cancel work on the server; backend deadlines and
resolver-child cleanup remain in effect.

### Stage 3 — Ping

- [x] Add one-shot Ping with bounded packet count, per-reply timeout, and
  absolute operation deadline.
- [x] Resolve hostnames through the isolated resolver and pass only a numeric
  destination to the platform utility.
- [x] Add separate Windows, Linux, and macOS command construction and output
  parsers; report unsupported platform/address-family behavior explicitly.
- [x] Manage Ping subprocess termination, forced kill, reaping, application
  shutdown, and admission lease lifetime.
- [x] Add deterministic parser, command, process-lifecycle, API, and
  cancellation tests without public-network access.
- [x] Run one real Windows localhost Ping; Linux and macOS remain verified by
  deterministic command/parser tests only.
- [x] Document the endpoint, limits, platform behavior, and parser limitations.

macOS IPv6 Ping is unsupported because the system `ping6` utility does not
provide the required per-reply timeout option. Windows live localhost Ping
verification supplements, but does not replace, the mocked cross-platform
tests.

### Stage 4 — HTTP/HTTPS and traceroute

- [ ] Add HTTP/HTTPS connection checks with safe redirects, destination
  validation, and distinct DNS/TCP/TLS/HTTP failures.
- [ ] Add traceroute only where supported by the operating system and report
  unavailable permissions/tools honestly.
- [ ] Use explicit timeouts, bounded packet/sample counts, and input
  validation. Do not build shell commands from untrusted strings.
- [ ] Define typed request/response schemas for HTTP/HTTPS and traceroute and
  map timeout, invalid input, unavailable system utility, and unexpected
  errors to distinct safe responses.
- [ ] Add a Diagnostics page with target input, loading/error/empty states,
  and measured result values.
- [ ] Keep frontend requests in the existing API service layer and business
  logic out of route handlers.
- [ ] Mock OS/network calls in backend tests; do not make the test suite depend
  on internet access or the developer's current network.

### Later increment: measurement history foundation

- [ ] Before adding persistence, agree on which diagnostic fields are useful
  and which may expose sensitive host or network information.
- [ ] Use the planned SQLite and SQLAlchemy stack for intentionally retained
  measurements; do not persist raw network data by default.
- [ ] Define retention, deletion, and schema-evolution behavior before
  presenting history as durable.
- [ ] Add tests for persistence, retention, and failure behavior.

### Phase 2 acceptance

- Each diagnostic reports a real measurement or a specific unavailable/error
  state; no demo values.
- Timeouts and cancellation do not leave unbounded child processes or tasks.
- Unit tests remain independent of public networks.
- The user can understand the target, method, duration, and limits of each
  operation.

## Phase 3 — Wireless Intelligence

**Status: Planned**

- [ ] Inventory Windows-supported wireless APIs and choose a reliable
  operating-system data source before implementing discovery.
- [ ] Show nearby access points only when the OS supplies the data: SSID,
  BSSID, signal strength, channel, and reported security configuration.
- [ ] Distinguish missing/hidden SSIDs and unavailable security metadata from
  empty values.
- [ ] Add signal-strength and channel-distribution visualizations using
  measured data.
- [ ] Add Bluetooth discovery only after confirming OS permissions and the
  source of each reported field.
- [ ] Add mocked adapter/service tests and a Windows manual verification
  checklist.

No Wi-Fi passwords, credential attacks, packet injection, or disruptive
wireless actions are in scope.

## Phase 4 — Local network context and topology

**Status: Planned**

- [ ] Detect the local gateway, route/subnet details, and DNS configuration
  through documented OS interfaces.
- [ ] Reuse existing interface and ARP observations; avoid creating another
  interface API client or duplicate discovery service.
- [ ] Build a topology view only from observed or OS-reported relationships.
  Do not infer device roles or links from an IP address alone.
- [ ] Make stale, cache-only, and current-scan observations visibly distinct.
- [ ] Add fixtures for missing gateway/DNS data, multiple routes, and
  incomplete neighbor tables.

Topology is a visualization of available evidence, not proof of physical
connections.

## Phase 5 — Security Lab

**Status: Planned**

- [ ] Start with passive configuration review and clearly scoped,
  user-authorized inputs.
- [ ] Report wireless security/WPS properties only when supplied by the OS or
  an explicitly provided authorized dataset.
- [ ] Add a local password-strength estimator that does not transmit or store
  passwords.
- [ ] If offline capture analysis is added, require a user-provided authorized
  capture and document exactly what is inspected.
- [ ] Provide findings with evidence, confidence, limitations, and actionable
  defensive recommendations.
- [ ] Add tests for malformed and oversized inputs and ensure sensitive input
  is not logged.

Out of scope: unauthorized access, credential theft, automated password
guessing, deauthentication, denial of service, or other disruptive attacks.

## Phase 6 — Analytics and reporting

**Status: Planned**

- [ ] Build on explicitly retained, timestamped diagnostic measurements.
- [ ] Define explainable health-score inputs and avoid implying certainty from
  sparse samples.
- [ ] Visualize latency, loss, DNS/HTTP timings, and interface/network changes
  over time.
- [ ] Flag unusual changes as suggestions for investigation, not as
  definitive security findings.
- [ ] Add comparison windows and exportable reports after data retention and
  privacy behavior are settled.
- [ ] Test calculations with deterministic stored measurements and empty,
  missing, and outlier data.

## Phase 7 — Optional hardware integration

**Status: Future; no hardware-dependent implementation now**

- [ ] Stabilize software service interfaces first.
- [ ] Define a hardware adapter boundary and protocol only when the target
  board and capabilities are selected.
- [ ] Keep desktop-only operation fully usable when hardware is disconnected
  or unavailable.
- [ ] Add hardware-in-the-loop tests separately from ordinary desktop tests.

## Cross-phase engineering rules

- Keep API routes thin and business logic in services.
- Keep frontend API communication separate from presentation.
- Preserve real system measurements; represent missing data explicitly.
- Keep scanning local, bounded, selected, and explicitly authorized.
- Add focused tests for behavior and failure cases with OS/network operations
  mocked.
- Avoid dependencies and frameworks unless they solve a concrete need.
- Update [API.md](API.md), [ARCHITECTURE.md](ARCHITECTURE.md), and
  [DEVELOPMENT.md](DEVELOPMENT.md) when contracts or setup change.
- Do not start a later feature phase until the current phase's acceptance
  checks are met or its remaining platform limitation is explicitly accepted.

## How to use this checklist

1. Start from the current-position summary at the top.
2. Work only on the next unchecked item in the active phase unless scope is
   deliberately changed.
3. Update checkboxes and the status table in the same change that completes a
   feature.
4. Record platform-specific verification separately from unit-test results.
5. Reorder future phases only when there is a clear dependency or user
   priority; do not treat this roadmap as a promise that every future module
   will be implemented.
