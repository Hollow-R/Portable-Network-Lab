# API Reference

All endpoints use the `/api` prefix. Most JSON errors use
`{"detail": "..."}`; admission saturation uses a typed `detail` object with
`code` and `resource` fields.
There is no authentication layer; binding the backend to loopback and limiting
CORS are development safeguards, not substitutes for authentication when
exposing the service beyond the local machine.

## Health

### `GET /api/health`

Returns `200` when the API process is responding:

```json
{"status": "ok"}
```

## Diagnostics

### `GET /api/diagnostics/capabilities`

Reports the operating system and whether its conventional ping and traceroute
executables can be located. Executable presence does not mean a diagnostic
operation is implemented. DNS and TCP use the standard-library resolver and
socket APIs. Ping is implemented on Windows, Linux, and macOS when the platform
Ping executable is available. HTTP/HTTPS and traceroute remain unimplemented.
An unavailable resolver disables DNS and TCP; Ping to an IP literal remains
available, while Ping hostnames require the resolver.

The typed response contains `operating_system`,
`ping_executable_available`, `traceroute_executable_available`,
`supported_operations`, per-operation capability entries, and
`platform_limitations`. The endpoint checks utility presence using
`shutil.which`; it does not run commands. Executable names are checked for
Windows, Linux, and macOS. Other operating systems report that executable
detection is not configured. On macOS, IPv6 Ping is unsupported because the
system `ping6` utility does not provide the required per-reply timeout
behavior.
For dual-stack hostnames the service can select an IPv4 result; IPv6-only
hostnames return `unsupported`.

### `POST /api/diagnostics/dns/resolve`

Resolves a hostname to IPv4 and IPv6 addresses using the operating system's
resolver. An IP literal is returned as a one-address result without performing
DNS. Request:

```json
{"host": "router.local", "timeout_ms": 3000}
```

`timeout_ms` is optional and bounded to 100–5,000 ms (default 3,000 ms).
Resolution runs in a spawned child process because system resolver calls
cannot be reliably interrupted in-process. On timeout, the child is
terminated, then killed if needed, and reaped before its resolver slot is
released. If cleanup cannot confirm reaping, the resolver is marked
unavailable and the slot remains held; new DNS/TCP work is rejected.

The response includes `status`, separate `ipv4_addresses` and
`ipv6_addresses`, operation timestamps/duration, phase timings, and a typed
error when applicable. DNS timing is omitted for IP literals. A failed
resolution does not include partial addresses. Resolution timing is the
controlled resolver's wall time, including child startup and cleanup, not a
DNS packet round-trip measurement.

### `POST /api/diagnostics/dns/reverse`

Performs a reverse lookup for one IPv4 or IPv6 address:

```json
{"ip": "192.0.2.1", "timeout_ms": 3000}
```

The response reports `ptr_record_found` separately from status. A completed
lookup with no PTR record is a successful lookup with `hostname: null` and
`ptr_record_found: false`; timeout and resolver failures are explicit errors.
IPv4-mapped IPv6 addresses are normalized to IPv4.
Reverse-resolution timing covers the complete resolver operation rather than
only network packet time.

### `POST /api/diagnostics/tcp/connect`

Checks one user-selected TCP host and port. It is a single endpoint check, not
a port scanner:

```json
{"host": "192.168.1.1", "port": 443, "timeout_ms": 3000}
```

The 100–5,000 ms timeout (default 3,000 ms) is an overall deadline that
includes DNS resolution and sequential connection attempts. Hostnames are
resolved by the controlled resolver; connections use the returned numeric
addresses directly, preventing an uncontrolled second DNS lookup. At most 16
addresses are attempted. Results distinguish success, refusal, timeout,
unreachable, partial (attempt cap), and other errors. DNS and per-attempt
timings are reported separately where measured.

DNS and reverse-DNS failures are returned as diagnostic result statuses with
HTTP `200`; malformed inputs return `422`. Admission saturation returns
`429` immediately, and resolver shutdown/unavailability returns `503`. A
client abort does not cancel synchronous backend work: bounded operations
continue until completion or timeout, and resolver children are cleaned up
before their slots are released.

### `POST /api/diagnostics/ping`

Runs one bounded Ping operation against one hostname or IP address:

```json
{"host": "192.168.1.1", "packet_count": 4, "timeout_ms": 1000}
```

`packet_count` is required and bounded to 1–10. `timeout_ms` is the required
per-reply timeout, bounded to 100–5,000 ms. The operation also has an absolute
20-second deadline that includes hostname resolution and Ping process
execution. Hostnames use the isolated DNS resolver; IP literals bypass DNS.
The utility receives only a resolved numeric IP address.

The response contains the original `target`, `resolved_ip`, `address_family`,
`packets_transmitted`, `packets_received`, `packet_loss_percentage`,
`minimum_latency_ms`, `average_latency_ms`, `maximum_latency_ms`, `elapsed_ms`,
phase timings, status, and safe error information. A measurement that could
not be parsed reliably is `null`; output that cannot establish packet
statistics produces an explicit parse error rather than invented metrics.
Statuses include success, partial loss, no-reply timeout, unreachable,
unsupported, and execution/parsing error.

Platform arguments differ: Windows uses `ping.exe -n ... -w <milliseconds>`;
Linux uses `ping -n -c ... -W <seconds>`; macOS uses `ping -n -c ... -W
<milliseconds>`. Linux's timeout argument is fractional seconds, while
macOS's is milliseconds. See the [Linux ping(8) manual](https://man7.org/linux/man-pages/man8/ping.8.html)
and [Apple's ping(8) source](https://github.com/apple-oss-distributions/network_cmds/blob/main/ping.tproj/ping.8).
The Linux arguments target iputils `ping`; alternate implementations may not
accept fractional `-W` values.
macOS IPv6 targets are explicitly unsupported because `ping6` does not expose
a compatible per-reply timeout option. For a dual-stack hostname, an
available IPv4 address is selected; an IPv6-only hostname returns
`unsupported`.

Ping runs synchronously in FastAPI's bounded worker pool, not on the event
loop. The process manager owns each subprocess through termination and
reaping. On the absolute deadline it terminates, then kills if necessary, and
waits for process exit before returning or releasing global diagnostic
admission. Shutdown performs the same cleanup. Aborting a client request does
not cancel the backend operation; its lease remains held until the operation
finishes and any subprocess is reaped. Process startup is an operating-system
call that cannot itself be preempted, and required cleanup can extend the
response slightly beyond the 20-second execution deadline.

The parser extracts packet counts and latency from platform-specific numeric
summary structures instead of depending on translated labels. Explicit
unreachable-message recognition uses known platform phrases, so an
unrecognized localized error may be reported as a parse error rather than
being assigned an unsupported classification.
Operation results, including timeouts and unsupported targets, use HTTP `200`;
invalid request bodies use `422`, admission saturation uses `429`, and
unavailable backend services use `503`.

## Network interfaces

### `GET /api/network/interfaces`

Returns system-reported interfaces, including inactive and virtual adapters.
Unavailable values are `null` or empty arrays. Interface classification is
`physical`, `virtual`, `loopback`, or `unknown`; unknown is used when the
operating-system metadata is insufficient.

Returns `503` if interface enumeration is unavailable.

## Local network discovery

### `GET /api/network/discovery/targets`

Returns valid, active, non-loopback, non-link-local IPv4 targets, their
calculated network/CIDR/broadcast summary, a `scan_allowed` flag, and the
configured `host_limit`. The API recalculates and validates the subnet when a
scan is requested; it does not trust a client-provided target subnet.

### `GET /api/network/discovery/capabilities`

Reports Scapy, Npcap, elevation, active ARP, and ARP-cache availability. An
unavailable method has a message explaining the missing requirement.

### `POST /api/network/discovery/scans`

Starts one scan and returns `202 Accepted` with a scan job. The body must
identify an available interface and its IPv4 address, repeat the displayed
subnet, choose `active_arp` or `arp_cache`, and set `confirmed` to `true`:

```json
{
  "interface_name": "the selected interface name",
  "ipv4": "the selected interface IPv4 address",
  "target_subnet": "the displayed network in CIDR notation",
  "method": "active_arp",
  "confirmed": true
}
```

The confirmation is an explicit user acknowledgement, not an authorization
mechanism. Only scan a network you own or are authorized to assess.

### `GET /api/network/discovery/scans/{scan_id}`

Returns the status, progress, timestamps, method, and results for a retained
job. Status values are `queued`, `scanning`, `cancelling`, `completed`,
`failed`, and `cancelled`. `devices` contains observations returned by the
selected method; an empty list is not proof that the network has no devices.

### `POST /api/network/discovery/scans/{scan_id}/cancel`

Requests cooperative cancellation and returns the current scan job. Partial
results can remain in the response.

## Device-result semantics

Each device includes IPv4 address, MAC address, optional reverse-DNS hostname,
discovery method, and first/last timestamps. `active_arp` records current-scan
observations. `arp_cache` identifies existing operating-system neighbor-cache
entries and does not establish that a device is currently online. Cache
timestamps are `null`; no scan history is persisted.

No manufacturer or device type is inferred.

## Error statuses

| Status | Meaning |
| --- | --- |
| `400` | Required scan confirmation was not supplied. |
| `404` | Scan ID is unknown or its in-memory history expired. |
| `409` | Another local network scan is already active. |
| `429` | Diagnostics admission capacity is full; retry after current operations finish. |
| `422` | Request schema, selected interface, or subnet validation failed. |
| `503` | Interface data or the requested discovery method is unavailable, or the service is shutting down. |
| `500` | Unexpected server error; the response is generic and the traceback is logged by the backend. |

