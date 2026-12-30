# Architecture

## Component Diagram

```
+----------+  +-----------+  +--------+  +------+  +------------+  +-----------+
| Services |  | Ingresses |  | Routes |  | Pods |  | HTTPRoutes |  | TLSRoutes |
+----+-----+  +-----+-----+  +---+----+  +--+---+  | Gateways   |  +-----------+
     |              |             |          |       +-----+------+       |
     +---------+----+------+------+          |             |             |
               |           |         +-------v--------+   +------+------+
       +-------v-------+ +-v------+  | Periodic Pod   |          |
       | Endpoint      | | Route  |  | Scanner        |  +-------v--------+
       | Resolver      | | API    |  | (scan cycle)   |  | Gateway API    |
       | + EndpointSlice | Detect |  +-------+--------+  | Detection      |
       +-------+-------+ +---+---+          |            +-------+--------+
               |              |              |                    |
       +-------v--------------v--------------v--------------------v-------+
       |                       Endpoint Controller                        |
       |  - Creates TLSComplianceReport CRs                               |
       |  - Triggers async TLS checks (parallel version probing)           |
       |  - Active ML-KEM probing for PQC readiness                        |
       |  - Labels hostNetwork pod CRs                                     |
       |  - Emits Kubernetes events                                        |
       +-------+----------------------------------------------------------+
               |
       +-------v--------+     +-----------+
       | TLS Checker    |     | Webhook   |
       | (crypto/tls)   |     | Validator |
       | Rate Limited   |     | (Targets) |
       +-------+--------+     +-----------+
               |
       +-------v--------+
       | TLSCompliance  |
       | Report CR      |
       +----------------+
```

## Flow

1. **Controller** watches Services, Ingresses, Routes, and Gateway API resources (HTTPRoute, TLSRoute, GRPCRoute, Gateway) for changes; periodically scans Pods and `TLSComplianceTarget` CRs. Each kind is reconciled by its own controller and work queue (`endpoint-service`, `endpoint-ingress`, and so on), so a Service and an Ingress or Route with the same name are both discovered. Headless services are resolved via the EndpointSlice API. NodePort services are probed on each node address; LoadBalancer services include ingress IP/hostname endpoints. The `--include-namespaces` / `--exclude-namespaces` filter applies to the namespace of the source object. It is checked on reconcile, in the periodic scan, in cleanup (which deletes reports outside the filter), in run-once output and in the `endpoints_total` gauge. Cluster-scoped `TLSComplianceTarget`s are exempt.
2. **Endpoint Resolver** extracts TLS endpoints (host:port) from each resource type. User-specified hosts (ExternalName services, Ingress TLS hosts, Route hosts, HTTPRoute/TLSRoute/GRPCRoute hostnames) are checked with `IsSafeHost()` so loopback, link-local/metadata, and RFC1918 addresses are not probed (SSRF). Cluster-internal addresses from Pods, NodePorts, ClusterIPs, and Gateway status are not filtered this way. `TLSComplianceTarget` hosts get the same check in the controller, so the protection does not depend on the optional admission webhook.
3. **TLS Checker** probes each endpoint with all TLS versions in parallel using Go's `crypto/tls`, then performs active ML-KEM probing for PQC readiness. For `TLSComplianceTarget` and ExternalName endpoints, every dial runs through `hostvalidation.DialControl`, which rejects the resolved IP if it is reserved. This covers hostnames that resolve or rebind to loopback, metadata, or private addresses. Such reports end as `Unreachable` with a `LastError` that names the blocked address, and they are not retried. After 3 consecutive Timeout or Unreachable failures, a circuit breaker skips that endpoint for 15 minutes.
4. **TLSComplianceReport** CR is created/updated with results
5. **Events and Metrics** are emitted for observability

## Scheduling

The periodic scan is driven by `--scan-interval` (default `1h`).

- The first scan runs at startup, as soon as the informer caches are synced, and is
  **not** gated by the scan window.
- `--scan-window-start` / `--scan-window-end` (`HH:MM`) together with
  `--scan-window-timezone` confine scans to a daily window. Both bounds must be set
  and must differ; the operator exits at startup otherwise.
- When a tick fires outside the window, the cycle is skipped and a catch-up timer is
  armed for the next window open. When that timer fires, the scan runs and the ticker
  is reset, so the next scan is a full interval after the catch-up rather than
  immediately after the tick that was skipped.
- `--run-once` runs a single scan, reports the result, and returns without ever
  starting the loop.
- `--scan-interval` and the window flags are separate: a `1h` interval inside a
  `22:00–02:00` window yields at most four scans per night.
- A cycle that outlasts `--scan-interval` is not retimed. The ticker buffers a
  single tick, so the next cycle starts as soon as the previous one returns.
  The cycle increments `tls_compliance_scan_cycle_overran_total` and logs the
  duration alongside the interval. The startup scan runs before the ticker
  exists and is not compared against the interval.

Two metrics expose this state: `tls_compliance_scan_cycle_next_scheduled_timestamp_seconds`
is the next expected cycle and is cleared to `0` when the operator shuts down, and
`tls_compliance_scan_cycle_skipped_total{reason}` counts cycles that did not run,
labelled `outside_window` or `invalid_window`. `tls_compliance_scan_cycle_overran_total`
counts cycles that ran over the interval. See [Metrics](metrics.md) for the
PromQL that distinguishes a closed window from a stalled loop.

## Compliance History

Each `TLSComplianceReport` keeps a bounded `status.history` audit trail of prior scan
results (default: 10 entries, configurable via `--max-history-entries`). Each history
entry records the scan timestamp, compliance status, cipher grade, supported TLS
versions, and certificate fingerprint.

History is appended only when compliance status, cipher grade, certificate
fingerprint, or TLS version support changes from the previous recorded entry.
Entries are stored newest-first; when the limit is exceeded, the oldest entries
are pruned. View the trail with `kubectl tlsreport describe <name>`.

## Compliance Logic

| Status | Condition |
|--------|-----------|
| **Compliant** | Supports TLS 1.2 or 1.3 (supporting older versions alongside is fine) |
| **NonCompliant** | Only supports TLS 1.0/1.1 with no modern TLS |
| **Warning** | Supports modern TLS (1.2/1.3) but also allows legacy versions (SSL 3.0/TLS 1.0/1.1) |
| **Timeout** | Connection timed out waiting for a response |
| **Closed** | Port is not listening (connection refused) |
| **Filtered** | Reserved for firewall-drop cases; the checker does not currently emit this status |
| **LocalhostOnly** | Every discovered bind address for the port is loopback, so the pod IP cannot reach it. Only produced with `--discover-listening-ports`; not a compliance failure |
| **Unreachable** | Could not connect to endpoint (unclassified network error) |
| **NoTLS** | Port is open but does not speak TLS |
| **PlaintextHTTP** | Port responds with HTTP and no TLS |
| **MutualTLSRequired** | Server requires a client certificate to complete handshake |
| **Pending** | Not yet checked |
| **Unknown** | Status could not be determined |

### Condition contract

The order of `status.conditions` on a new report is part of the observable API.
`TLSCompliant` comes first. If the check returned a certificate, `CertificateValid`
follows, then `CertificateTrusted` if a trust verdict is available, even when
the verdict is false. `CertificateKeyStrength` and `PQCCompliant` always follow
in that order. A policy result adds `PQCPolicyCompliant`, and a configured
profile fetcher adds `TLSProfileCompliant` last.

Look up conditions by type. Later checks update existing entries in place and
append new ones, so their positions can differ from those on a new report.
If you change the set or order, update `internal/controller/conditions_test.go`
and document the change in the release notes.

### Certificate Key Strength

Key strength is reported separately from `ComplianceStatus` and does not change
it. The `CertificateKeyStrength` condition reflects the leaf certificate only.

| `overallKeyStrength` | Meaning |
|----------------------|---------|
| **Strong** | RSA ≥ 3072 bits, ECDSA ≥ 256 bits, Ed25519, or a post-quantum key of NIST category 3+ (ML-DSA-65/87, SLH-DSA-192/256) |
| **Acceptable** | RSA 2048 bits or ML-DSA-44 / SLH-DSA-128 — reported, but not a finding |
| **Weak** | RSA < 2048 bits, ECDSA < 256 bits, or an MD5/SHA-1 certificate signature |
| **Unknown** | No certificate parsed, or an unsupported key algorithm |

RSA-2048 is deliberately **not** flagged: no public break exists, and the
recommendation is to retire keys below 2048 bits. Intermediate and root
certificates are not assessed.

### Post-Quantum Certificates

`certificateInfo.chainPQC` classifies the chain the server presented:

| `chainPQC` | Meaning |
|------------|---------|
| **Full** | The leaf key and every presented signature are ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) |
| **Partial** | Some are post-quantum, e.g. a classical leaf issued by an ML-DSA intermediate |
| **None** | Classical algorithms only |

`certificateInfo.chainSignatureAlgorithms` lists each presented certificate's
signature algorithm, leaf first. Public key and signature names include the
parameter set (`ML-DSA-65`, `SLH-DSA-SHA2-128s`). SLH-DSA is identified by OID
because Go's `crypto/x509` does not parse it.

Detection reads the certificate the server chooses to present. A server holding
both a classical and an ML-DSA certificate picks one from the client's
`signature_algorithms`; Go's client offers ML-DSA but has no option to offer it
alone, so such a server may be reported with its classical certificate. A
server whose leaf key is SLH-DSA cannot complete a handshake with Go's TLS
client, so its TLS details are not reported; SLH-DSA is still recognized when
it signs an intermediate or a classical leaf.

---

Next: [Viewing Reports](viewing-reports.md)
