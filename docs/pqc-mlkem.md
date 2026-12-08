# Post-Quantum Cryptography (ML-KEM)

The operator detects whether TLS endpoints support post-quantum key exchange,
helping you track your cluster's readiness for the transition to
quantum-resistant cryptography.

## What is ML-KEM?

ML-KEM (Module-Lattice Key Encapsulation Mechanism, FIPS 203) is the first
NIST-standardized post-quantum key exchange algorithm. In TLS 1.3, it is
deployed as **hybrid** key exchanges that combine a classical ECDH algorithm
with ML-KEM, so the connection remains secure even if one of the two
algorithms is broken.

Go 1.27 supports three hybrid ML-KEM groups and one pure ML-KEM group:

| Group | Components | Notes |
|-------|-----------|-------|
| `X25519MLKEM768` | X25519 + ML-KEM-768 | Hybrid; enabled by default in Go and most clients |
| `SecP256r1MLKEM768` | ECDH P-256 + ML-KEM-768 | Hybrid |
| `SecP384r1MLKEM1024` | ECDH P-384 + ML-KEM-1024 | Hybrid; meets the CNSA 2.0 ML-KEM-1024 requirement |
| `MLKEM1024` | ML-KEM-1024 only | Pure; disabled by default in Go |

### Hybrid vs Pure ML-KEM

Hybrid groups keep a classical ECDH component, so the connection stays secure
even if ML-KEM is broken. The December 2026 NSA/CISA/ONCD statement reported
lower long-term confidence in structured lattices, which ML-KEM is built on, so
hybrid groups are the safer choice. An endpoint that offers only pure
`MLKEM1024` is still `PQCReady`, but its `PQCCompliant` condition message
recommends adding a hybrid group.

## Detection

### Key Exchange Groups

During the TLS 1.3 version probe the operator offers every group Go supports,
including `MLKEM1024`, the way a modern client does. The negotiated group is
recorded in `negotiatedCurves`, and `pqcPreferred` records whether the server
picked a post-quantum group over a classical one.

When TLS 1.3 is supported, the operator then offers each post-quantum group on
its own, in parallel, and lists every group the server accepts in
`pqcKeyExchangeGroups`. `mlkemSupported` is true when that list is non-empty.
The group already negotiated by the version probe is not probed again.

### Certificate Chain

`certificateInfo.chainPQC` records whether the presented certificate chain
uses post-quantum signatures (ML-DSA or SLH-DSA). See
[Post-Quantum Certificates](architecture.md#post-quantum-certificates).

## PQC Readiness Classification

Each endpoint is classified into one of five readiness levels:

| Level | Meaning |
|-------|---------|
| **PQCFull** | ML-KEM key exchange and a fully post-quantum certificate chain (`chainPQC: Full`) |
| **PQCReady** | TLS 1.3 with ML-KEM key exchange; the certificate chain is classical or only partly PQ |
| **TLS13Capable** | TLS 1.3 supported but ML-KEM not detected |
| **LegacyTLS** | Only TLS 1.2 or older — no path to PQC without TLS 1.3 |
| **NoPQC** | No TLS detected at all |

The classification is determined by `determinePQCReadiness()` using this logic:

1. No TLS version supported at all → **NoPQC**
2. TLS 1.3 not supported → **LegacyTLS**
3. No post-quantum group accepted or negotiated → **TLS13Capable**
4. Certificate chain is fully post-quantum → **PQCFull**
5. Otherwise → **PQCReady**

PQ key exchange protects against "harvest now, decrypt later" and is the first
migration deadline (2030). PQ signatures follow (2031), so `PQCReady` is the
near-term target and `PQCFull` the end state.

## CRD Status Fields

The `TLSComplianceReport` status includes these PQC-related fields:

| Field | Type | Description |
|-------|------|-------------|
| `pqcReadiness` | enum | Classification level (PQCFull, PQCReady, TLS13Capable, LegacyTLS, NoPQC) |
| `quantumReady` | bool | True when the endpoint has a post-quantum key exchange (PQCReady or PQCFull) |
| `mlkemSupported` | bool | True if active probing found at least one ML-KEM group |
| `pqcKeyExchangeGroups` | list | Every post-quantum group the endpoint accepted |
| `pqcPreferred` | bool | Whether the server picks a PQ group when offered PQ and classical together |
| `certificateInfo.chainPQC` | enum | Full, Partial or None: post-quantum signatures in the presented chain |
| `negotiatedCurves` | map | Per-TLS-version key exchange curve (e.g., `"TLS 1.3": "X25519MLKEM768"`) |

## Viewing PQC Status

### List view

The `PQC` column appears in default `kubectl get` output:

```bash
$ kubectl get tlsreport
NAME                         HOST          PORT   SOURCE   COMPLIANCE   GRADE   KEYSTR      FS     TLS1.3   TLS1.2   TLS1.0   PQC            CERTEXPIRY   AGE
google-com-443-01d44386      google.com    443    Target   Compliant    B       Strong      true   true     true     true     PQCReady       53           2m
my-service-default-443-...   my-svc.ns     443    Service  Compliant    A       Acceptable  true   true     false    false    TLS13Capable   364          5m
```

### Wide view

`kubectl get tlsreport -o wide` adds SSL 3.0 and ML-KEM columns.
`kubectl tlsreport get` already includes ML-KEM in the default table; `-o wide`
adds namespace, TLS 1.0, SSL 3.0, issuer, and cert expiry.

```bash
$ kubectl tlsreport get -o wide
```

### Detailed view

```bash
$ kubectl describe tlsreport google-com-443-01d44386
```

The PQC section shows:

```
Negotiated Curves:
  TLS 1.2:  X25519
  TLS 1.3:  X25519MLKEM768
Quantum Ready:      true
ML-KEM Supported:   true
PQC Readiness:      PQCReady
```

### Conditions

The `PQCCompliant` condition provides programmatic access:

```
Conditions:
  Type: PQCCompliant  Status: True   Reason: PQCReady
    Message: Endpoint supports TLS 1.3 with ML-KEM key exchange (X25519MLKEM768); certificate chain is not fully post-quantum
```

Possible condition states:

| Status | Reason | Message |
|--------|--------|---------|
| True | PQCFull | Endpoint uses post-quantum key exchange (`<groups>`) and a fully post-quantum certificate chain |
| True | PQCReady | Endpoint supports TLS 1.3 with ML-KEM key exchange (`<groups>`); certificate chain is not fully post-quantum |
| False | TLS13Capable | Endpoint supports TLS 1.3 but has not negotiated a post-quantum key exchange |
| False | TLS13Capable | Endpoint supports TLS 1.3 but has not negotiated a post-quantum key exchange (FIPS mode active, ML-KEM unavailable) |
| False | LegacyTLS | Endpoint only supports TLS 1.2 or older, no path to post-quantum cryptography |
| Unknown | NoPQC | No TLS detected on endpoint |

When only pure ML-KEM is offered, the `PQCFull` and `PQCReady` messages end
with `; only pure ML-KEM is offered, a hybrid group is recommended`.

## Filtering and Sorting

Filter reports by PQC readiness:

```bash
# Only PQC-ready endpoints
kubectl tlsreport csv --pqc-status PQCReady

# Endpoints not yet PQC-ready (TLS 1.3 but no ML-KEM)
kubectl tlsreport csv --pqc-status TLS13Capable

# Legacy endpoints (no TLS 1.3)
kubectl tlsreport csv --pqc-status LegacyTLS

# Combine with other filters
kubectl tlsreport json --source Service --pqc-status TLS13Capable -n production
```

Sort by PQC readiness:

```bash
kubectl tlsreport csv --sort-by pqc
```

## PQC-Only Gate

Use `--require-pqc` to make PQC readiness a pass/fail condition rather than
just a report field. It exits 1 unless every **scannable** endpoint is
`PQCReady`, and is available on `--run-once` and every `kubectl tlsreport`
subcommand:

```bash
# Fail a pipeline when any scannable endpoint is not PQC-ready
kubectl tlsreport summary --require-pqc

# Same gate on a one-shot operator scan
bin/manager --run-once --require-pqc --output-format junit --output-file results.xml
```

| Readiness | Gate result |
|---|---|
| `PQCFull` | pass |
| `PQCReady` | pass |
| `TLS13Capable` | fail |
| `LegacyTLS` | fail |
| empty / unknown | fail |
| `NoPQC` (no TLS detected) | skipped |

Endpoints are also skipped when their compliance status is `Timeout`,
`Unreachable`, `Closed`, `Filtered`, `LocalhostOnly`, `MutualTLSRequired`,
`Pending`, `Unknown`, or `PlaintextHTTP`. Skipped endpoints never fail the gate, and they are always
counted and listed in the summary so a skip is never silent — see the
[CI integration guide](ci-integration.md#pqc-only-gate) for the full exit-code
table and sample output.

The key-exchange gate says nothing about certificates. To gate on the policy
grade instead, use `--require-pqc-policy` with `--pqc-policy=cnsa2`; see the
[PQC policy gate](ci-integration.md#pqc-policy-gate).

## Summary View

`kubectl tlsreport summary` includes a PQC readiness section:

```
Post-Quantum Cryptography Readiness
  PQC Ready Rate:                    12.5%
  ML-KEM Supported (active probe):   3/24
  PQCReady:       3
  TLS13Capable:   15
  LegacyTLS:      5
  NoPQC:          1
```

## Prometheus Metrics

The `tls_compliance_pqc_readiness` gauge tracks PQC status per endpoint using
one-hot encoding:

```promql
# Count of endpoints with a PQ key exchange (PQCReady or PQCFull)
count(tls_compliance_pqc_readiness{readiness=~"PQCReady|PQCFull"} == 1)

# Percentage of endpoints with a PQ key exchange
count(tls_compliance_pqc_readiness{readiness=~"PQCReady|PQCFull"} == 1)
/ count(tls_compliance_pqc_readiness{readiness="PQCReady"})
* 100

# Fully post-quantum endpoints (PQ key exchange + PQ certificate chain)
count(tls_compliance_pqc_readiness{readiness="PQCFull"} == 1)

# Endpoints capable of PQC but not yet ready
count(tls_compliance_pqc_readiness{readiness="TLS13Capable"} == 1)
```

## CNSA 2.0 Policy

`--pqc-policy=cnsa2` grades every scanned endpoint against NSA's Commercial
National Security Algorithm Suite 2.0 for TLS and records the result in
`status.pqcPolicy` and the `PQCPolicyCompliant` condition:

| Requirement | CNSA 2.0 | Missing it means |
|---|---|---|
| Protocol | TLS 1.3 only | NonCompliant |
| Key exchange | `SecP384r1MLKEM1024` or `MLKEM1024` (ML-KEM-1024) | NonCompliant (PQ key establishment due by 2030) |
| Certificate | ML-DSA-87 leaf and ML-DSA-87 signatures across the chain | Transitional with an RSA-3072+ or ECDSA P-384 leaf (accepted stopgap), otherwise NonCompliant (PQ signatures due by 2031) |

| `status.pqcPolicy.status` | Meaning |
|---|---|
| **Compliant** | Every requirement is met |
| **Transitional** | TLS 1.3 only and ML-KEM-1024 key exchange, but a classical stopgap certificate |
| **NonCompliant** | At least one requirement is unmet with no accepted stopgap |

`status.pqcPolicy.reasons` lists every unmet requirement and the deadline it
misses. For example, a stock OpenShift endpoint reports:

```yaml
pqcPolicy:
  policy: cnsa2
  status: NonCompliant
  reasons:
  - "TLS 1.2 or older is also offered; CNSA 2.0 requires TLS 1.3 only"
  - "no ML-KEM-1024 key exchange (accepted: X25519MLKEM768); CNSA 2.0 requires SecP384r1MLKEM1024 or MLKEM1024, PQ key establishment due by 2030"
  - "leaf key is RSA-2048; CNSA 2.0 requires ML-DSA-87 (RSA-3072+ or ECDSA P-384 only as a stopgap), PQ signatures due by 2031"
```

TLS 1.3 cipher suites are not graded. CNSA 2.0 calls for AES-256-GCM, but Go's
TLS client cannot restrict TLS 1.3 cipher suites, so the operator cannot probe
for it.

## Kubernetes Events

The operator emits events when PQC readiness changes:

| Event | Type | Reason | Description |
|-------|------|--------|-------------|
| Became fully PQ | Normal | `PQCFull` | Endpoint is now fully post-quantum (ML-KEM key exchange + PQ certificate chain) |
| Became PQC-ready | Normal | `PQCReady` | Endpoint is now post-quantum ready (TLS 1.3 + ML-KEM) |
| PQC readiness degraded | Warning | `PQCNotReady` | PQC readiness dropped (e.g., PQCFull → PQCReady, PQCReady → TLS13Capable) |

```bash
kubectl get events --field-selector reason=PQCReady
kubectl get events --field-selector reason=PQCNotReady
```

---

Back to [Viewing Reports](viewing-reports.md) | [README](../README.md)
