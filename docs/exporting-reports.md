# Exporting Reports

The `kubectl-tlsreport` plugin exports TLS compliance data in CSV, JSON, YAML,
JUnit XML, Markdown, HTML, and SARIF formats for CI/CD pipelines, auditing, and dashboards.

## Install the Plugin

### Krew (recommended)

```bash
kubectl krew install --manifest-url \
  https://github.com/sebrandon1/tls-compliance-operator/releases/latest/download/tlsreport.yaml
```

Once the plugin is in the [Krew index](https://krew.sigs.k8s.io/), this becomes
`kubectl krew install tlsreport`.

### Download a pre-built binary

Release binaries are published for `linux-amd64`, `linux-arm64`,
`darwin-amd64`, and `darwin-arm64`:

```bash
# Linux (amd64)
curl -LO https://github.com/sebrandon1/tls-compliance-operator/releases/latest/download/kubectl-tlsreport-linux-amd64
chmod +x kubectl-tlsreport-linux-amd64
sudo mv kubectl-tlsreport-linux-amd64 /usr/local/bin/kubectl-tlsreport

# macOS (Apple Silicon)
curl -LO https://github.com/sebrandon1/tls-compliance-operator/releases/latest/download/kubectl-tlsreport-darwin-arm64
chmod +x kubectl-tlsreport-darwin-arm64
sudo mv kubectl-tlsreport-darwin-arm64 /usr/local/bin/kubectl-tlsreport
```

### Build from source

```bash
make build-plugin
sudo mv bin/kubectl-tlsreport /usr/local/bin/
```

Once on your `PATH`, kubectl discovers it automatically as `kubectl tlsreport`.

## Export Formats

**CSV** (default):

```bash
kubectl tlsreport csv
```

**JSON**:

```bash
kubectl tlsreport json
```

**YAML**:

```bash
kubectl tlsreport yaml
```

**Raw JSON/YAML** (full `TLSComplianceReport` objects, includes `status.history`):

```bash
kubectl tlsreport json --raw > reports.json
kubectl tlsreport yaml --raw > reports.yaml
```

The default `json` and `yaml` exports use a flattened schema with one object
per endpoint and the **current** scan result only. Use `--raw` when you need
the full CR for archival, automation, or compliance history export.

The flattened schema includes `overallKeyStrength` and `keyStrengthReasons`,
plus the post-quantum fields `pqcKeyExchangeGroups`, `pqcPreferred`,
`chainPQC`, `chainSignatureAlgorithms` and `pqcPolicy` (`policy`, `status`,
`reasons`; present only with `--pqc-policy`). The CSV export ends with
`OverallKeyStrength`, `KeyStrengthReasons`, `PQCKeyExchangeGroups`,
`PQCPreferred`, `ChainPQC`, `PQCPolicy`, `PQCPolicyStatus` and
`PQCPolicyReasons`. New columns are always appended, so existing column
positions stay stable.

**JUnit XML** (for CI test result ingestion):

```bash
kubectl tlsreport junit
```

One testcase per endpoint. Cases that assert profile adherence carry the
`[OCPFeatureGate:TLSAdherence]` tag and names are keyed by
namespace/workload/port, so recreating a pod does not rename a case.

When a gate is enabled, its verdict is written as a testcase failure, so a CI
system reading the report shows the same result as the exit code rather than a
green case beside a failed job:

```
$ kubectl tlsreport junit --expected-groups X25519MLKEM768 --fail-on-group-mismatch
<testcase name="ns/openshift-multus Service/multus-admission-controller port/443 [OCPFeatureGate:TLSAdherence]" classname="Service">
  <failure message="Expected groups: missing X25519MLKEM768">multus-admission-controller.openshift-multus:443 advertised: X25519</failure>
</testcase>
```

`--require-pqc` produces `PQC gate: <readiness> (want PQCReady or PQCFull)`. Endpoints a
gate skips (unscannable, or no groups enumerated) are left as they are: nothing
was asserted about them. A case that already fails for its compliance status
keeps that failure.

An endpoint with `status.pqcPolicy` also gets its own testcase, named
`<case> pqc-policy/<policy>` with classname `PQC Policy`. A `NonCompliant`
grade is a failure whose message lists the unmet requirements, `Transitional`
is a skipped case carrying the reasons, and `Compliant` passes. The grade is
also a `pqcPolicyStatus` property on the endpoint's own case:

```
<testcase name="ns/prod Service/legacy port/8443 pqc-policy/cnsa2" classname="PQC Policy">
  <failure message="NonCompliant: does not satisfy the cnsa2 policy: TLS 1.2 or older is also offered; CNSA 2.0 requires TLS 1.3 only">TLS 1.2 or older is also offered; CNSA 2.0 requires TLS 1.3 only</failure>
</testcase>
<testcase name="ns/prod Service/stopgap port/8443 pqc-policy/cnsa2" classname="PQC Policy">
  <skipped message="Transitional: accepted only as a stopgap (leaf key is ECDSA-384, ...)"></skipped>
</testcase>
```

Reports from runs without `--pqc-policy` are unchanged.

**Markdown** (for GitHub issues, wikis, and documentation):

```bash
kubectl tlsreport markdown
kubectl tlsreport md  # shorthand
```

Produces a Markdown table matching `kubectl tlsreport get` columns:

```
| Host | Port | Source | Compliance | Grade | FS | TLS1.3 | TLS1.2 | TLS1.0 | PQC | PQC Policy | MLKEM | CertExpiry | Age |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| my-service.default | 443 | Service | Compliant | A | true | true | true | false | PQCReady | Transitional | true | 364 | 5m |
```

The `PQC Policy` column is empty for endpoints that were not graded. When a
grade carries reasons, a `### PQC Policy details` table follows the report:

```
### PQC Policy details

| Endpoint | Policy | Status | Reasons |
| --- | --- | --- | --- |
| my-service.default:443 | cnsa2 | Transitional | leaf key is ECDSA-384, accepted only as a stopgap; ... |
```

**HTML** (self-contained page for dashboards and email):

```bash
kubectl tlsreport html > tls-compliance.html
```

Inline CSS, a summary strip (compliant / warning / non-compliant / expired certs),
and the same per-endpoint columns as Markdown. Status, grade, key strength and
PQC policy are color-coded. The `PQC Policy` column is empty for endpoints that
were not graded, and a "PQC Policy details" table with the reasons follows the
main table when any endpoint carries one.

**SARIF** (for GitHub Code Scanning):

```bash
kubectl tlsreport sarif > tls-compliance.sarif
```

### SARIF

SARIF 2.1.0 with one result per finding. Results are sorted by rule id and
endpoint, so exporting the same reports twice produces byte-identical output.
The export honours the same filters (`--namespace`, `--compliance`, ...) as the
table output. Upload with `github/codeql-action/upload-sarif`.

| Rule id | Level | Trigger |
|---------|-------|---------|
| `tls-non-compliant` | error | Endpoint supports only legacy TLS (no TLS 1.2/1.3) |
| `tls-no-tls` | error | Port is open but does not negotiate TLS |
| `tls-plaintext-http` | error | Port serves plaintext HTTP |
| `tls-warning` | warning | Modern TLS supported alongside SSL 3.0 / TLS 1.0 / TLS 1.1 |
| `tls-certificate-expired` | error | Certificate is past its notAfter date |
| `tls-certificate-expiring-soon` | warning | Certificate expires within 14 days |
| `tls-certificate-untrusted` | error | Certificate chain does not verify against the `--ca-cert` roots (only when `--ca-cert` is set) |
| `tls-weak-cipher` | warning | Worst negotiated cipher suite grades D or F |
| `tls-no-forward-secrecy` | warning | Not every negotiated cipher suite uses ECDHE/DHE |
| `tls-pqc-not-ready` | note | PQC readiness is `LegacyTLS` or `NoPQC` |
| `tls-pqc-policy` | warning / note | Endpoint is `NonCompliant` (warning) or `Transitional` (note) under `--pqc-policy`; the message lists every reason |
| `tls-weak-key` | warning | Leaf certificate uses RSA < 2048 bits, ECDSA < 256 bits, or an MD5/SHA-1 signature |

The certificate, cipher, forward-secrecy, key-strength, and PQC rules are only emitted when
the probe completed a TLS handshake (Compliant, NonCompliant, or Warning
statuses). Timeout, Closed, Unreachable, NoTLS, PlaintextHTTP, and
MutualTLSRequired reports carry only their compliance-status result, so a
connection failure never masquerades as a cipher or certificate finding.

New rule ids appear as new alert types in GitHub Code Scanning on the first
upload after an upgrade.

Each rule carries a `helpUri` pointing at this section, so the alert in the
GitHub Security tab links here.

Every result carries a `partialFingerprints` entry under the
`tlsComplianceIdentity/v1` key. The value is a SHA-256 over the rule id, the
source object (`sourceKind`, `sourceNamespace`, `sourceName`), the host, and
the port. GitHub otherwise derives alert identity from the rule id and the
`tls://host:port` artifact URI, which collapses two sources exposing the same
host and port (a Route and an Ingress for one hostname, or a Service and a Pod
behind it) into a single alert.

The result message names the source object, for example
`Route prod/api-443 (api.example:443) is NonCompliant`. Because the source
object is part of the fingerprint, renaming a source object is treated as a
new endpoint: the old alert closes and a new one opens.

## Querying Reports

### List reports (`get`)

The `get` subcommand lists reports in table format with output options:

```bash
# Default table output
kubectl tlsreport get

# Wide output (adds namespace, TLS 1.0, SSL 3.0, issuer, cert expiry)
kubectl tlsreport get -o wide

# JSON output
kubectl tlsreport get -o json

# YAML output
kubectl tlsreport get -o yaml

# Resource names only, one per line (kubectl get -o name style)
kubectl tlsreport get -o name

# Table rows without the header, for scripts
kubectl tlsreport get --no-headers
```

### Detailed report (`describe`)

The `describe` subcommand shows the full report for a single endpoint,
including a bounded compliance history trail (status, grade, TLS versions,
and certificate fingerprint for each recorded transition):

```bash
kubectl tlsreport describe google-com-443-01d44386
```

Example history section:

```
Compliance History:
  [2026-09-02 10:15:00 UTC] Compliant  Grade:A  TLS:1.2,1.3  Cert:4f01b1f...
  [2026-09-01 08:00:00 UTC] Warning    Grade:B  TLS:1.2      Cert:def456...
```

History is stored on the `TLSComplianceReport` CR in `status.history` (newest
entry first, default limit 10 per report). Entries are recorded only when
compliance status, cipher grade, certificate fingerprint, or TLS version
support changes.

### Summary (`summary`)

Get an at-a-glance compliance summary:

```bash
kubectl tlsreport summary
```

### Compare snapshots (`diff`)

Compare two JSON/YAML exports, or a saved snapshot against the live cluster.
Useful after a cluster upgrade or TLS profile change.

The diff compares the **flattened** export schema (current compliance posture
per endpoint). It does not diff `status.history`; use `describe` or `--raw`
exports when you need the audit trail.

```bash
# Capture a baseline
kubectl tlsreport json > before.json

# Compare the baseline to the live cluster
kubectl tlsreport diff before.json

# Compare two files
kubectl tlsreport diff before.json after.json

# Fail CI when compliance, grade, or TLS posture gets worse
kubectl tlsreport diff before.json after.json --fail-on-regression
```

### Version

```bash
kubectl tlsreport version
```

## Filtering

Filter by namespace, compliance status, source kind, PQC readiness, TLS version,
cipher grade, or certificate expiry:

```bash
# Only reports from a specific namespace
kubectl tlsreport csv -n openshift-monitoring

# Only non-compliant endpoints
kubectl tlsreport csv --status NonCompliant

# Only Route-sourced endpoints
kubectl tlsreport csv --source Route

# Only endpoints not yet PQC-ready
kubectl tlsreport csv --pqc-status LegacyTLS

# Endpoints that support TLS 1.2
kubectl tlsreport csv --tls-version 1.2

# Exact cipher grade
kubectl tlsreport csv --grade A

# Minimum cipher grade (A and B)
kubectl tlsreport csv --min-grade B

# Certificates expiring within 30 days
kubectl tlsreport csv --expires-within 30d

# Only expired certificates
kubectl tlsreport csv --expired

# Combine filters: non-PQC-ready services in production
kubectl tlsreport json --source Service -n production --pqc-status TLS13Capable
```

All filters use AND logic. PQC status values: `PQCFull`, `PQCReady`, `TLS13Capable`, `LegacyTLS`, `NoPQC`.
The `--expires-within` flag accepts day-based durations (e.g. `7d`, `30d`, `90d`) or Go durations (e.g. `24h`).
The `--expired` flag excludes endpoints without certificates.

### Label selectors

Filter reports by Kubernetes label using `--selector` / `-l`:

```bash
# Only hostNetwork pod endpoints
kubectl tlsreport csv -l tls-compliance.telco.openshift.io/host-network=true

# Custom labels
kubectl tlsreport json -l env=production
```

### Certificate filters

```bash
# Filter by certificate issuer (substring match)
kubectl tlsreport csv --cert-issuer "Let's Encrypt"

# Filter by certificate subject (substring match)
kubectl tlsreport csv --cert-subject "*.example.com"
```

## Sorting

Sort results with `--sort-by`:

```bash
# Sort by hostname
kubectl tlsreport csv --sort-by host

# Sort by certificate expiry (soonest first)
kubectl tlsreport csv --sort-by expiry

# Sort by cipher grade
kubectl tlsreport csv --sort-by grade

# Sort by PQC readiness
kubectl tlsreport csv --sort-by pqc

# Combine with filters: non-compliant endpoints sorted by expiry
kubectl tlsreport csv --status NonCompliant --sort-by expiry
```

Supported sort keys: `host`, `port`, `compliance`, `expiry`, `grade`, `pqc`.
Endpoints without certificates sort to the end when sorting by `expiry`.

## CI/CD Integration

### Pipeline gating with --fail-on-non-compliant

Use `--fail-on-non-compliant` to exit with code 1 when any non-compliant
endpoints are found (NonCompliant, NoTLS, or PlaintextHTTP). Infrastructure
statuses like Timeout and Unreachable do not trigger a failure.

```bash
# Gate on all endpoints
kubectl tlsreport summary --fail-on-non-compliant

# Export JUnit and gate in one step
kubectl tlsreport junit --fail-on-non-compliant > tls-results.xml

# Gate on a specific namespace
kubectl tlsreport get -n production --fail-on-non-compliant

# Gate on a specific source kind
kubectl tlsreport summary --source Service --fail-on-non-compliant

# Combine: non-compliant services in production
kubectl tlsreport json -n production --source Service --fail-on-non-compliant
```

The flag works with export, get, summary, and describe, and respects all
filter flags.

### Upgrade validation with --fail-on-regression

Compare a saved JSON/YAML snapshot to a later export (or the live cluster)
and fail when posture gets worse:

```bash
kubectl tlsreport json > before.json
# ... upgrade ...
kubectl tlsreport diff before.json after.json --fail-on-regression
```

### JUnit XML for test result ingestion

```bash
kubectl tlsreport junit > tls-results.xml
```

Most CI systems (Jenkins, GitLab CI, GitHub Actions) can ingest JUnit XML and
display test results natively.

**Test case naming** is keyed by workload identity, not by IP, so runs can be
diffed even when pods are recreated:

```
ns/<namespace> <kind>/<name> port/<port>
```

Examples:

```
ns/prod Service/web port/443
ns/prod Ingress/public-api port/8443
ns/prod ReplicaSet/web-6b7f9c4d5 port/8443
```

For Pod sources the operator records the pod's owning controller
(`status.workloadKind` / `status.workloadName`) at scan time, so the case name
does not change when the pod is deleted and recreated. Pods without an owner
reference fall back to `Pod/<pod-name>`.

Each case also carries properties rather than packing detail into the name:

| Property | Meaning |
|---|---|
| `endpoint` | `host:port` as scanned (the previous `classname` data is also still available) |
| `complianceStatus` | Compliance status |
| `cipherGrade` | Overall cipher grade, when computed |
| `keyStrength` | Certificate key strength (Strong, Acceptable, Weak, Unknown), when computed |
| `pqcReadiness` | PQC readiness level, when computed |
| `certNotAfter` | Certificate expiry, RFC 3339, when available |

Cases that assert TLS profile adherence are suffixed with
`[OCPFeatureGate:TLSAdherence]`, matching upstream `tls-scanner` so existing
gate tooling recognizes them. `classname` remains the source kind. Duplicate
case names (one workload exposing the same port twice) get a ` #2`, ` #3`
suffix.

See [CI/CD Integration](ci-integration.md) for full pipeline examples
(GitHub Actions, Jenkins, Prow, Tekton, run-once scan mode).

## Compliance History Export

Each `TLSComplianceReport` keeps a bounded audit trail in `status.history`.
Export behavior by format:

| Format | History included | Notes |
| --- | --- | --- |
| `describe` | Yes | Human-readable trail per endpoint |
| `json --raw` / `yaml --raw` | Yes | Full CR objects with `status.history` |
| `kubectl get tlsreport -o yaml` | Yes | Native Kubernetes access |
| Default `json` / `yaml` | No | Flattened current-state snapshot |
| `csv` | No | One row per endpoint, current state |
| `junit` / `markdown` / `html` / `sarif` | No | Current posture for CI dashboards |
| `diff` | No | Compares flattened snapshots only |

For CI pipelines that archive snapshots, use `--raw` when history must be
preserved:

```bash
kubectl tlsreport json --raw > tls-reports-with-history.json
```

For interactive triage of a single endpoint, use `describe`:

```bash
kubectl tlsreport describe my-service-443-abc12345
```

Configure how many history entries the operator retains per report with
`--max-history-entries` (default 10, range 1–100). See
[Configuration Reference](configuration.md#report-retention).

---

Next: [Troubleshooting](troubleshooting.md)
