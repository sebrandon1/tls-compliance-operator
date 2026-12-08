# kubectl-tlsreport Reference

The `kubectl-tlsreport` plugin provides CLI access to TLS compliance data
in your cluster. Once installed, kubectl discovers it as `kubectl tlsreport`.

## Install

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

## Global Flags

These flags are available on all subcommands:

| Flag | Short | Description |
|------|-------|-------------|
| `--namespace` | `-n` | Filter by source namespace |
| `--status` | | Filter by compliance status (Compliant, NonCompliant, Warning, Unreachable, Timeout, Closed, Filtered, LocalhostOnly, NoTLS, PlaintextHTTP, MutualTLSRequired, Pending, Unknown) |
| `--source` | | Filter by source kind (Service, Ingress, Route, Pod, HTTPRoute, TLSRoute, GRPCRoute, Gateway, Target) |
| `--pqc-status` | | Filter by PQC readiness (PQCFull, PQCReady, TLS13Capable, LegacyTLS, NoPQC) |
| `--expires-within` | | Show certs expiring within duration (e.g. 30d, 7d, 90d) |
| `--expired` | | Show only expired certificates |
| `--cert-issuer` | | Filter by certificate issuer (substring match) |
| `--cert-subject` | | Filter by certificate subject (substring match) |
| `--tls-version` | | Filter by TLS version support (`1.0`, `1.1`, `1.2`, `1.3`, `ssl3.0`; aliases `tls1.x`, `ssl30`, `3.0`). Invalid values error instead of matching nothing. |
| `--grade` | | Filter by exact cipher grade (A, B, C, D, F) |
| `--min-grade` | | Filter by minimum cipher grade (e.g. B shows A and B) |
| `--trust` | | Filter by certificate chain trust: `trusted`, `untrusted`, or `unknown` (no verdict, i.e. `--ca-cert` unset) |
| `--sort-by` | | Sort results (`host`, `port`, `compliance`, `expiry`, `grade`, `pqc`, `pqc-policy`) |
| `--selector` | `-l` | Label selector to filter reports |
| `--fail-on-non-compliant` | | Exit with code 1 if any non-compliant endpoints are found |
| `--require-pqc` | | Exit with code 1 unless every scannable endpoint is `PQCReady` or `PQCFull` (TLS 1.3 with ML-KEM); unscannable endpoints are skipped. See [PQC-Only Gate](pqc-mlkem.md#pqc-only-gate) |
| `--require-pqc-policy` | | Exit with code 1 when any scannable endpoint's `status.pqcPolicy` is `NonCompliant`; unscannable endpoints are skipped. `summary` prints the gate. See [PQC policy gate](ci-integration.md#pqc-policy-gate) |
| `--allow-transitional` | | With `--require-pqc-policy`, treat `Transitional` endpoints as passing (default `true`). Set `--allow-transitional=false` to fail on them too |
| `--pqc-policy-status` | | Filter by PQC policy grade from `status.pqcPolicy`: `Compliant`, `Transitional`, or `NonCompliant`. Reports with no policy result are excluded. |
| `--expected-groups` | | Comma-separated TLS groups every scannable endpoint must advertise (e.g. `X25519MLKEM768,X25519`) |
| `--expected-groups-mode` | | How `--expected-groups` is compared: `contains` (default, subset) or `exact` (set equality) |
| `--fail-on-group-mismatch` | | Exit with code 1 when the advertised groups do not satisfy `--expected-groups`; requires `--expected-groups` |
| `--kubeconfig` | | Path to kubeconfig file |
| `--context` | | Kubeconfig context to use |

When a filter matches nothing, `get`, `summary`, export, `rescan --all`, and
`target list` print a single stderr message (`No reports match the specified
filters.` or `No targets match the specified filters.`) and skip table headers.
JSON/YAML still emit an empty array so pipelines keep working.

## Subcommands

### Export (root command)

Export reports in CSV, JSON, YAML, JUnit XML, Markdown, HTML, or SARIF format.
JSON and YAML default to a flattened snapshot schema; pass `--raw` to write
full `TLSComplianceReport` objects (ciphers, curves, profile compliance,
timestamps, errors, and certificate SANs).

```bash
kubectl tlsreport [csv|json|yaml|junit|markdown|md|html|sarif]
```

CSV is the default format when no argument is given.

```bash
# Export as CSV
kubectl tlsreport csv

# Export as JSON
kubectl tlsreport json

# Export as JUnit XML for CI ingestion
kubectl tlsreport junit

# Export as Markdown
kubectl tlsreport markdown

# Export as a self-contained HTML page
kubectl tlsreport html > tls-compliance.html

# Export SARIF for GitHub Code Scanning
kubectl tlsreport sarif > tls-compliance.sarif

# Export non-compliant endpoints as JSON
kubectl tlsreport json --status NonCompliant

# Export full TLSComplianceReport objects (status.tlsVersions, SANs, ciphers, errors)
kubectl tlsreport json --raw > reports.json
kubectl tlsreport yaml --raw > reports.yaml

# Export with CI gating (exit 1 on non-compliance)
kubectl tlsreport junit --fail-on-non-compliant > results.xml
```

### get

Display reports in a table. Supports `table`, `wide`, `name`, `json`, and
`yaml` output formats. Use `--watch` (`-w`) to stream create, update, and
delete events until you interrupt the command (Ctrl-C). Filters (`--status`,
`-l`, and the other report flags) apply to the initial snapshot and to later
events. Table output prints the header once, then one row per event;
JSON and YAML emit one object per event.

`-o name` prints one `tlscompliancereport/<name>` identifier per line, the
same shape as `kubectl get -o name`, so report names can be handed straight to
other commands. `--no-headers` suppresses the column header for `table` and
`wide`, removing the need for `tail -n +2` in scripts; combining it with
`json`, `yaml`, or `name` is rejected with an error rather than ignored.

Default table columns: NAME, HOST, PORT, SOURCE, COMPLIANCE, GRADE, KEYSTR, FS,
TLS 1.3, TLS 1.2, PQC, MLKEM.

```bash
kubectl tlsreport get [name] [-o format] [--watch]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--output` | `-o` | `table` | Output format: table, wide, name, json, yaml |
| `--no-headers` | | `false` | Do not print column headers (table and wide only) |
| `--watch` | `-w` | `false` | Watch for create, update, and delete events |

```bash
# List all reports
kubectl tlsreport get

# Wide output (adds namespace, TLS 1.0, SSL 3.0, trust, issuer, and cert expiry)
kubectl tlsreport get -o wide

# Get a specific report by name
kubectl tlsreport get my-service-443-abc12345

# Get non-compliant endpoints in a namespace
kubectl tlsreport get --status NonCompliant -n production

# Get reports as JSON
kubectl tlsreport get -o json

# Print only resource names, one per line
kubectl tlsreport get -o name

# Print table rows without the header
kubectl tlsreport get --no-headers

# Watch reports as they are created or updated
kubectl tlsreport get --watch

# Watch a single report
kubectl tlsreport get my-service-443-abc12345 --watch
```

### describe

Show the full detail view for a single report, including TLS versions,
cipher suites, certificate info, key exchange, ALPN, and scan history.

```bash
kubectl tlsreport describe <name>
```

```bash
kubectl tlsreport describe google-com-443-01d44386
```

When history is present, the output includes a `Compliance History:` section
(newest entry first). See [Exporting Reports — Compliance History Export](exporting-reports.md#compliance-history-export).

### summary

Show an at-a-glance compliance summary with counts by status, source kind, PQC
readiness (including post-quantum certificate chain counts), cipher grade, TLS
version support, namespace, hostname match, top offenders (worst grades and
soonest cert expiry), and certificate expiry buckets. When the operator runs
with `--pqc-policy`, a `PQC Policy (<name>)` block counts Compliant,
Transitional and NonCompliant endpoints (see the
[PQC Migration Guide](pqc-migration.md)).

```bash
kubectl tlsreport summary
```

```bash
# Summary for all endpoints
kubectl tlsreport summary

# Summary for a specific namespace
kubectl tlsreport summary -n production

# Summary with CI gating
kubectl tlsreport summary --fail-on-non-compliant
```

### diff

Compare two JSON/YAML snapshots, or a snapshot against the live cluster.
Endpoints are matched by host:port. Diff uses the **flattened** export schema
(current posture per endpoint) and does not compare `status.history`; use
`describe` or `json --raw` when you need the audit trail.

```bash
kubectl tlsreport diff <before-file> [after-file] [--fail-on-regression] [-o text|json]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--fail-on-regression` | | `false` | Exit with code 1 if any endpoint got worse |
| `--output` | `-o` | `text` | Output format: text, json |

A regression is a worse compliance status, a lower cipher grade, newly enabled
legacy TLS (1.0/1.1/SSL 3.0), lost TLS 1.3, worse PQC readiness, or a newly
added non-compliant endpoint. Certificate expiry and issuer changes are
reported but are not regressions (rotation is expected).

```bash
# Capture a baseline, then compare against the live cluster
kubectl tlsreport json > before.json
kubectl tlsreport diff before.json

# Compare two files (before and after a cluster upgrade)
kubectl tlsreport json > after.json
kubectl tlsreport diff before.json after.json

# Fail CI when posture gets worse
kubectl tlsreport diff before.json after.json --fail-on-regression

# Machine-readable output
kubectl tlsreport diff before.json after.json -o json
```

With one file argument, filter flags (`-n`, `--status`, and so on) apply only
to the live cluster fetch. Filter flags cannot be combined with two file
arguments.

### rescan

Trigger an immediate rescan of one or more reports by setting a rescan
annotation. The operator detects the annotation, performs a fresh TLS check,
and removes the annotation when complete.

```bash
kubectl tlsreport rescan [name] [--all] [--wait] [--timeout duration]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--all` | `false` | Rescan all reports matching current filters |
| `--wait` | `false` | Wait for the rescan to complete before returning |
| `--timeout` | `60s` | Timeout when waiting for rescan completion |

```bash
# Rescan a specific report
kubectl tlsreport rescan my-service-443-abc12345

# Rescan and wait for completion
kubectl tlsreport rescan my-service-443-abc12345 --wait

# Rescan all reports
kubectl tlsreport rescan --all

# Rescan all non-compliant reports
kubectl tlsreport rescan --all --status NonCompliant

# Rescan reports matching a label selector
kubectl tlsreport rescan --all -l host-network=true

# Rescan all reports in a namespace and wait
kubectl tlsreport rescan --all -n production --wait --timeout 120s
```

With `--all --wait`, progress is printed to stderr as a running count
(`scanned 42/120`) so a long wait does not look hung. The final
`Rescan completed for x/y reports` line is unchanged. `--wait=false`
prints only the trigger counts.

The operator ignores rescans on reports whose source namespace is outside its
`--include-namespaces` / `--exclude-namespaces` filter. It records a
`RescanSkipped` event, and cleanup deletes those reports. When `--wait` is set:

- A rescan that times out prints a note about the namespace filter.
- If a report is deleted while you wait, it is listed as deleted and the
  command keeps waiting for the other reports. It is not counted as completed,
  so the command exits 1.

### target

Manage `TLSComplianceTarget` resources for scanning arbitrary host:port
endpoints (external services, partner APIs, etc.).

#### target list

```bash
kubectl tlsreport target list [-o table|wide|json|yaml] [--status status] [--sort-by field] [-l selector]
```

Lists targets with their host, port, status, associated report name,
last scan time, and age.

`--status`, `--sort-by`, and `-l` are the same global flags used by `get`.
`--sort-by` supports `host`, `port`, and `compliance` (alias: `status`).
Report-only keys (`expiry`, `grade`, `pqc`) are rejected.

```bash
kubectl tlsreport target list --status NonCompliant --sort-by host
kubectl tlsreport target list -l team=platform
```

#### target get

```bash
kubectl tlsreport target get <name> [-o table|wide|json|yaml]
```

```bash
kubectl tlsreport target get google-com-443
kubectl tlsreport target get google-com-443 -o json
```

#### target describe

```bash
kubectl tlsreport target describe <name>
```

```bash
kubectl tlsreport target describe google-com-443
```

#### target create

```bash
kubectl tlsreport target create <host> <port> [--wait] [--timeout duration]
```

Creates a `TLSComplianceTarget` resource. The operator picks it up and
creates a corresponding `TLSComplianceReport` within seconds.

| Flag | Default | Description |
|------|---------|-------------|
| `--wait` | `false` | Wait for the scan to complete and display the result |
| `--timeout` | `60s` | Timeout when waiting for scan completion |

```bash
# Scan an external endpoint
kubectl tlsreport target create google.com 443

# Scan an internal service by DNS
kubectl tlsreport target create my-api.partner.example.com 8443

# Create and wait for the scan result
kubectl tlsreport target create google.com 443 --wait --timeout 120s
```

#### target update

```bash
kubectl tlsreport target update <name> [--host host] [--port port]
```

Patches `spec.host` and/or `spec.port` on an existing target. At least one
of `--host` or `--port` is required. Changing host or port this way keeps
the target name and its linked report.

| Flag | Default | Description |
|------|---------|-------------|
| `--host` | | New hostname or IP |
| `--port` | | New port (1–65535) |

```bash
# Update the host
kubectl tlsreport target update google-com-443 --host google.com

# Update the port
kubectl tlsreport target update google-com-443 --port 8443

# Update both
kubectl tlsreport target update google-com-443 --host google.com --port 443
```

#### target delete

```bash
kubectl tlsreport target delete <name> [--all]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--all` | `false` | Delete all TLSComplianceTargets |

```bash
# Delete a specific target
kubectl tlsreport target delete google-com-443

# Delete all targets
kubectl tlsreport target delete --all
```

#### target export

```bash
kubectl tlsreport target export [--file targets.yaml]
```

Writes every `TLSComplianceTarget` as a `TLSComplianceTargetList` YAML document
that `target export` and `target import` both accept. Prints to stdout unless
`--file` is given.

| Flag | Default | Description |
|------|---------|-------------|
| `--file` | | Write the export to this file instead of stdout |

```bash
# Review the current targets
kubectl tlsreport target export

# Save them for another cluster
kubectl tlsreport target export --file targets.yaml
```

#### target import

```bash
kubectl tlsreport target import --from-file targets.yaml
```

Creates targets from a `TLSComplianceTargetList`, a single
`TLSComplianceTarget`, or a plain host list with one `host[:port]` per line
(default port `443`; blank lines and `#` comments are skipped; IPv6 literals
must be bracketed, as in `[2001:db8::1]:8443`). Existing targets are skipped,
not overwritten, and the command reports how many were created versus skipped.
Names are derived deterministically from host and port, matching
`target create`.

| Flag | Default | Description |
|------|---------|-------------|
| `--from-file` | | Required. YAML export or one `host[:port]` per line |

```bash
# Recreate the targets from another cluster
kubectl tlsreport target export --file targets.yaml
kubectl tlsreport target import --from-file targets.yaml

# Import a plain list
kubectl tlsreport target import --from-file endpoints.txt
```

### doctor

Diagnose why the report list is empty or stale. Runs read-only checks and
prints PASS/WARN/FAIL for each, exiting non-zero when any check FAILs.

| Check | PASS means |
|-------|------------|
| `api-server` | The API server answers and reports its version |
| `crds` | `tlscompliancereports` and `tlscompliancetargets` are served by `security.telco.openshift.io/v1alpha1` |
| `rbac` | You may `list` and `get` both CRDs (evaluated with SelfSubjectAccessReview) |
| `operator` | The manager Deployment in `--operator-namespace` has ready replicas; reports leader election |
| `scan-freshness` | The newest `status.lastCheckAt` is within two scan intervals and no report is stuck `Pending` |
| `webhook` | The optional validating webhook is installed and its Service has ready endpoints (WARN when absent) |

```bash
# Diagnose an empty or stale report list
kubectl tlsreport doctor

# Point at a non-default install namespace
kubectl tlsreport doctor --operator-namespace my-namespace

# Machine-readable output; never fail the script
kubectl tlsreport doctor -o json --fail-on-error=false
```

| Flag | Default | Description |
|------|---------|-------------|
| `--operator-namespace` | `tls-compliance-operator-system` | Namespace the operator is installed in |
| `--scan-interval` | `1h` | Configured scan interval, used to judge freshness |
| `--fail-on-error` | `true` | Exit with code 1 when any check FAILs |
| `--output` | `table` | `table` or `json` |

The command creates, updates, and deletes nothing.

### version

Print the plugin version.

```bash
kubectl tlsreport version
```

### completion

Generate shell completion scripts.

```bash
kubectl tlsreport completion [bash|zsh|fish|powershell]
```

```bash
# Bash
source <(kubectl-tlsreport completion bash)

# Zsh
source <(kubectl-tlsreport completion zsh)

# Fish
kubectl-tlsreport completion fish | source

# PowerShell
kubectl-tlsreport completion powershell | Out-String | Invoke-Expression
```

To load completions permanently, add the `source` line to your shell profile
(e.g. `~/.bashrc`, `~/.zshrc`).

## Asserting TLS Named Groups

`--expected-groups` asserts the key exchange groups an endpoint advertises,
independently of the cluster TLS profile. Group names are compared
case-insensitively and ignore `-`/`_`, so `X25519MLKEM768`, `x25519mlkem768`
and `x25519_mlkem768` are equivalent. Profile names map to Go names too
(`secp256r1` matches `CurveP256`).

```bash
# Require hybrid ML-KEM plus classic X25519; extras are allowed
kubectl tlsreport summary --expected-groups X25519MLKEM768,X25519

# Require exactly these two groups, no others
kubectl tlsreport summary --expected-groups X25519MLKEM768,X25519 \
  --expected-groups-mode exact

# Fail the pipeline on mismatch
kubectl tlsreport junit --expected-groups X25519MLKEM768,X25519 \
  --fail-on-group-mismatch > results.xml
```

The assertion block is written to stderr for export formats so stdout stays
machine-readable, and to stdout for `summary`:

```
Expected Groups (contains)
-----------------------
  Expected:	X25519MLKEM768, X25519
  Checked:	12
  Passed:	9
  Failed:	2
  Skipped:	1

  legacy.example.com:8443
    missing:	X25519MLKEM768
```

Endpoints whose groups could not be enumerated — no TLS, mTLS required,
unreachable, or TLS 1.2 only (no TLS 1.3 group negotiation) — are **skipped**
and listed. They never fail the assertion; the skip count keeps the result
honest. An empty `--expected-groups` disables the assertion entirely.

## CI Gating with --fail-on-non-compliant

The `--fail-on-non-compliant` flag causes the plugin to exit with code 1
if any reports in the result set have a non-compliant status (NonCompliant,
NoTLS, or PlaintextHTTP). Infrastructure statuses like Timeout and
Unreachable do not trigger a failure.

The flag works with export, get, summary, and describe, and respects all
filter flags, so you can scope checks to specific namespaces, sources, or
statuses:

```bash
# Gate on all endpoints
kubectl tlsreport summary --fail-on-non-compliant

# Gate on a specific namespace
kubectl tlsreport get -n production --fail-on-non-compliant

# Export JUnit and gate
kubectl tlsreport junit --fail-on-non-compliant > results.xml

# Gate on endpoints with expiring certificates
kubectl tlsreport get --expires-within 30d --fail-on-non-compliant
```

See [CI/CD Integration](ci-integration.md) for full pipeline examples
(GitHub Actions, Jenkins, Prow, Tekton).

---

Next: [Exporting Reports](exporting-reports.md)
