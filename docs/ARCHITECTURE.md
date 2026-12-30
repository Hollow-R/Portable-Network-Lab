# Architecture

## Request and UI flow

```text
React page
  -> frontend/src/services/api.ts
  -> Vite same-origin /api proxy or VITE_API_BASE_URL
  -> FastAPI route
  -> diagnostics or discovery service
  -> operating-system APIs / Scapy
```

The browser API client validates response shapes at runtime, applies a
configurable timeout, supports abort signals, and distinguishes HTTP, network,
timeout, and invalid-response errors. UI components do not construct backend
URLs or call `fetch` directly.

## Backend

- `backend/app/main.py` owns the FastAPI app, CORS policy, generic safe error
  response, router registration, and application lifespan.
- `backend/app/core/config.py` validates process-environment settings.
- `backend/app/api/routes.py` maps HTTP requests to service calls and maps
  expected domain errors to HTTP statuses.
- `backend/app/api/diagnostics.py` exposes capability, forward/reverse DNS,
  one-host/one-port TCP, and Ping routes; operation logic remains in services.
- `backend/app/schemas/` contains Pydantic request and response contracts.
- `backend/app/schemas/diagnostics.py` defines shared diagnostic status,
  metadata, error, timing, capability, DNS, TCP, and Ping response models.
- `backend/app/services/diagnostics/validation.py` centralizes host/IP and
  numeric bounds without performing network operations, including DNS/TCP
  timeouts and the TCP address-attempt cap.
- `backend/app/services/diagnostics/admission.py` provides non-blocking,
  thread-safe global, traceroute, and resolver-process resource limits.
- `backend/app/services/diagnostics/capabilities.py` reports OS executable
  presence without running the tools and reflects implementation/availability
  for each operation.
- `backend/app/services/diagnostics/resolver.py` performs system forward and
  reverse lookups in spawned child processes. Deadlines terminate then kill
  stuck children; resolver leases are retained until children are confirmed
  reaped. Failed cleanup disables further resolver work.
- `backend/app/services/diagnostics/dns.py` maps resolver outcomes to typed
  forward/reverse DNS responses, including explicit no-PTR and timeout states.
- `backend/app/services/diagnostics/tcp.py` resolves hostnames through the
  controlled resolver and connects directly to bounded numeric address
  results under one overall timeout.
- `backend/app/services/diagnostics/ping.py` validates the target, resolves
  hostnames through the isolated resolver, builds a platform-specific argument
  list, and runs a managed subprocess against one numeric IP.
- `backend/app/services/diagnostics/ping_parsers.py` parses Windows, Linux,
  and macOS packet statistics and latency summaries independently of process
  execution.
- `backend/app/services/discovery/interfaces.py` reads interface addresses and
  operational status through psutil.
- `backend/app/services/discovery/classification.py` classifies interfaces
  using Windows adapter metadata or Linux sysfs where available.
- `backend/app/services/discovery/subnet.py` validates IPv4 configuration and
  calculates bounded subnet details with `ipaddress`.
- `backend/app/services/discovery/targets.py` chooses eligible scan targets.
- `backend/app/services/discovery/arp.py` performs active Scapy ARP discovery
  with optional dependency loading and bounded packet collection.
- `backend/app/services/discovery/arp_cache.py` reads supported operating
  system neighbor caches without sending packets.
- `backend/app/services/discovery/windows.py` runs bounded PowerShell queries
  and parses adapter/neighbor metadata.
- `backend/app/services/discovery/hostnames.py` performs bounded,
  cancellation-aware reverse DNS lookup.
- `backend/app/services/discovery/scan_manager.py` owns one active scan at a
  time, transitions job states, retains a bounded number of results, and
  coordinates cancellation and shutdown.

The scan manager is created and shut down by the FastAPI lifespan. Jobs and
results are in-memory and are not durable across backend restarts.

The diagnostics admission controller is a separate lifespan resource from the
discovery `ScanManager`. It allows at most four diagnostic operations and two
resolver children; traceroute has a reserved per-operation limit of one for
its future implementation. DNS resolution uses spawned processes so Python
cannot release a resolver slot while a timed-out `getaddrinfo()` call is still
executing. Shutdown closes diagnostics admission and terminates/reaps managed
resolver children without changing scan-manager behavior.

Shared operation resource limits are centralized in
`backend/app/services/diagnostics/validation.py`: ports 1–65535; ping 1–10
packets and 100–5,000 ms per packet; traceroute at most 30 hops and 100–5,000
ms per hop; absolute ping/traceroute deadlines of 20/35 seconds; at most four
diagnostics globally, one traceroute, and two DNS resolver processes. DNS and
TCP and Ping are implemented; HTTP/HTTPS and traceroute are not. Ping uses the
existing global four-operation limit and does not create a separate worker
pool or admission counter. Its synchronous route owns the admission lease
inside the worker operation, so cancellation of the client request cannot
release capacity while the thread or managed process is still active.

The Ping process manager is created and shut down by the FastAPI lifespan.
Each process is started with `shell=False`, tracked until completion, and
terminated/killed and reaped on deadline or shutdown. The 20-second deadline
includes hostname resolution and process execution; operating-system process
startup cannot be preempted, and cleanup may extend the response beyond that
deadline. The Ping utility receives a validated numeric address, never the
unresolved hostname. Packet/loss and latency values are only returned when
the platform parser recognizes them; unknown values remain `null`.

Windows uses `ping.exe -n` and `-w` in milliseconds. Linux uses `ping -n -c`
and `-W` in fractional seconds. macOS uses `ping -n -c` and `-W` in
milliseconds. macOS IPv6 is reported unsupported because `ping6` does not
provide the per-reply timeout required by the API. Parser statistics use
platform-specific layouts and numeric structures; explicit unreachable
message detection recognizes common English output, so localized error text
may result in a parse error rather than an inferred measurement.

An HTTP client abort does not cancel a synchronous DNS/TCP/Ping operation on
the backend. DNS resolver deadlines include process startup and child
execution, and children are terminated/reaped before resolver slots are
released. Ping holds global admission until the operation returns and its
subprocess is reaped. The operating system's synchronous process-creation call
cannot itself be preempted, so an exceptional startup stall may exceed the
requested deadline. These operations do not create background jobs.

## Frontend

- `frontend/src/App.tsx` owns the existing sidebar navigation and page shell.
- `frontend/src/pages/` contains page-level views.
- `frontend/src/components/discovery/` contains the interface overview,
  interface table, local discovery controls/results, and their shared view
  helpers.
- `frontend/src/contexts/ScanSessionContext.tsx` keeps the current scan and
  polling lifecycle above page navigation, so switching pages does not lose
  an active scan.
- `frontend/src/services/api.ts` is the typed request layer;
  `apiValidation.ts` validates API payloads.
- `frontend/src/config.ts` reads validated Vite environment settings.
- `frontend/src/types/api.ts` defines frontend API contracts.
- `frontend/src/index.css` and Tailwind utilities implement the existing dark
  visual system.

## Boundaries and limitations

Network discovery is restricted to a selected local IPv4 interface/subnet,
subject to backend validation and the host-count limit. Confirmation records
the user's acknowledgement but does not authenticate the user. The default
backend binds to loopback. There is no database persistence, device
manufacturer lookup, topology generation, or port scanning in this milestone.
DNS, TCP, and Ping results are one-shot and are not persisted. HTTP/HTTPS,
traceroute, diagnostic frontend pages, SQLite history, Wi-Fi intelligence,
and topology generation remain unimplemented.
