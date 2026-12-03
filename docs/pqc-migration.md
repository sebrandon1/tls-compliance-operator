# PQC Migration Guide

This guide shows how to use the operator to plan and track a move to
post-quantum cryptography (PQC) for TLS. It follows the December 2, 2026
[joint statement from ONCD, NSA and CISA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
and NSA's CNSA 2.0 suite.

For how detection works, see [Post-Quantum / ML-KEM](pqc-mlkem.md).

## What the guidance asks for

| Milestone | Requirement | Operator signal |
|---|---|---|
| Now | Inventory where classical public-key cryptography is used | Every `TLSComplianceReport`; `kubectl tlsreport summary` |
| From 2027 | New National Security System acquisitions comply with CNSA 2.0 | `--pqc-policy=cnsa2`, `status.pqcPolicy` |
| By 2030 | Post-quantum key establishment (ML-KEM) | `status.pqcKeyExchangeGroups`, `PQCReady` |
| By 2031 | Post-quantum signatures (ML-DSA) | `status.certificateInfo.chainPQC`, `PQCFull` |
| Until then | RSA-3072+ or ECDSA P-384 certificates as a stopgap | CNSA 2.0 `Transitional` |

The statement also notes lower confidence in structured lattices than in
classical primitives, so hybrid groups (`X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) are preferred over pure ML-KEM.
Endpoints that offer only pure `MLKEM1024` get a note in their
`PQCCompliant` condition.

## Step 1: Inventory

Deploy the operator. With no extra flags it scans every discovered endpoint and
records, per endpoint:

- `pqcReadiness`: `PQCFull`, `PQCReady`, `TLS13Capable`, `LegacyTLS` or `NoPQC`
- `pqcKeyExchangeGroups`: every ML-KEM group the server accepts
- `pqcPreferred`: whether the server picks a PQ group when a client offers
  both PQ and classical groups
- `certificateInfo.chainPQC`: `Full`, `Partial` or `None`, with
  `chainSignatureAlgorithms` listing each signature, leaf first

```bash
kubectl tlsreport summary
```

Output from an OpenShift test cluster. The PQCFull, Compliant and
Transitional rows here and below come from test fixtures:

```
Post-Quantum Cryptography Readiness
------------------------------------
PQC Ready Rate:                   99.6%
ML-KEM Supported (active probe):  278/279
  PQCFull:                        2
  PQCReady:                       276
  TLS13Capable:                   1
  PQ certificate chain Full:      2
  PQ certificate chain None:      277
```

Most OpenShift endpoints already accept `X25519MLKEM768`, because Go enables it
by default. No platform certificate is post-quantum yet.

## Step 2: Grade against CNSA 2.0

Add `--pqc-policy=cnsa2` (or `TLS_COMPLIANCE_PQC_POLICY=cnsa2`) to the manager.
Each report gains `status.pqcPolicy` and a `PQCPolicyCompliant` condition. The
reasons name the requirement and the deadline:

```bash
kubectl tlsreport describe <report>
```

```
  PQC Policy:       cnsa2 NonCompliant
    - TLS 1.2 or older is also offered; CNSA 2.0 requires TLS 1.3 only
    - no ML-KEM-1024 key exchange (accepted: X25519MLKEM768); CNSA 2.0 requires SecP384r1MLKEM1024 or MLKEM1024, PQ key establishment due by 2030
    - leaf key is RSA-2048; CNSA 2.0 requires ML-DSA-87 (RSA-3072+ or ECDSA P-384 only as a stopgap), PQ signatures due by 2031
```

The summary adds a policy block:

```
PQC Policy (cnsa2)
------------------
  Compliant:     2
  Transitional:  2
  NonCompliant:  275
```

On that test cluster, every OpenShift endpoint is `NonCompliant`. Every
one uses an RSA-2048 or ECDSA P-256 certificate, below the stopgap sizes. Most
also accept TLS 1.2 and offer only `X25519MLKEM768`; a handful of
Go-based add-ons also accept `SecP384r1MLKEM1024`.

The full requirement table is in [CNSA 2.0 Policy](pqc-mlkem.md#cnsa-20-policy).

## Step 3: Track progress

### Prometheus

Enable `--metrics-per-endpoint`, then:

```promql
# Endpoints with no PQ key exchange yet (2030 milestone)
tls_compliance_pqc_readiness{readiness=~"TLS13Capable|LegacyTLS|NoPQC"} == 1

# Endpoints that accept ML-KEM-1024
count by (host, port) (tls_compliance_pqc_key_exchange_group{group=~"SecP384r1MLKEM1024|MLKEM1024"})

# Fully post-quantum endpoints (2031 milestone)
count(tls_compliance_pqc_readiness{readiness="PQCFull"} == 1)

# CNSA 2.0 results by status
sum by (status) (tls_compliance_pqc_policy_status{policy="cnsa2"})
```

See [Prometheus Metrics](metrics.md) for the full list.

### Code scanning and CI

- SARIF export (`--output-format=sarif`) emits a `tls-pqc-policy` finding:
  a warning for `NonCompliant`, a note for `Transitional`. Upload it to GitHub
  Code Scanning to track each endpoint as an alert.
- `--run-once --require-pqc` fails CI unless every scannable endpoint has a
  PQ key exchange (`PQCReady` or `PQCFull`). See
  [CI Integration](ci-integration.md).
- CSV, JSON and YAML exports include the PQ groups, chain classification and
  policy result. See [Exporting Reports](exporting-reports.md).

### Events

The operator emits `PQCFull` when an endpoint becomes fully post-quantum,
`PQCReady` when it gains a PQ key exchange, and a `PQCNotReady` warning when it
regresses.

## Limitations

- **FIPS mode.** Go disables ML-KEM in FIPS 140-3 mode. When the operator runs
  in FIPS mode it cannot negotiate ML-KEM, so every endpoint appears to lack
  PQ key exchange. Reports set `fipsDetected`, and CNSA 2.0 reasons say so.
- **TLS 1.3 cipher suites.** CNSA 2.0 requires AES-256-GCM, but Go's TLS client
  cannot restrict TLS 1.3 cipher suites, so this requirement is not graded.
- **SLH-DSA leaf certificates.** Go cannot verify SLH-DSA handshake
  signatures, so TLS details are not reported for endpoints whose leaf key is
  SLH-DSA. SLH-DSA signatures elsewhere in the chain are detected.
