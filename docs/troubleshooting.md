# Troubleshooting

**Start here:** `kubectl tlsreport doctor` runs read-only checks for API
reachability, CRD installation, RBAC, operator health, scan freshness, and the
admission webhook, and prints a FAIL/WARN row with a remediation for anything
wrong. See [the doctor docs](kubectl-tlsreport.md#doctor).

## Reports Stuck in "Pending"

Reports start as `Pending` and transition after TLS checks complete. If reports
stay Pending for more than a few minutes:

**Check the operator logs:**

```bash
kubectl logs deployment/tls-compliance-operator-controller-manager \
  -n tls-compliance-operator-system
```

**Check for NetworkPolicy restrictions.** The default install includes a
NetworkPolicy that allows egress to all ports. If your cluster policy requires
tighter restrictions, you can replace or remove the default NetworkPolicy:

```bash
kubectl delete networkpolicy tls-compliance-operator-controller-manager \
  -n tls-compliance-operator-system
```

**Check rate limiting.** With the default rate of 10 checks/second, a cluster
with hundreds of endpoints will take several minutes to complete the initial
scan. You can increase throughput:

```yaml
env:
- name: TLS_COMPLIANCE_RATE_LIMIT
  value: "50"
- name: TLS_COMPLIANCE_WORKERS
  value: "20"
```

## "Closed" Status

`Closed` means the port is not listening (connection refused). This is normal
for services that don't have backing pods running:

```bash
$ kubectl describe tlsreport ocp4-cis-rs-openshift-compliance-8443-aab74008
...
Status:
  Compliance Status:  Closed
  Consecutive Errors: 4
  Last Error:         could not establish TLS connection to ocp4-cis-rs.openshift-compliance:8443 on any TLS version
Events:
  Warning  RetryExhausted  2m  tls-compliance-controller  TLS check retries exhausted for ocp4-cis-rs.openshift-compliance:8443 after 4 attempts: Closed
```

The operator retries (default 3 retries with 30s backoff) before marking as
Closed.

## Rescan Never Completes

If `kubectl tlsreport rescan --wait` times out, or the
`tls-compliance.telco.openshift.io/rescan` annotation stays on a report, the
report's source namespace is probably outside the operator's namespace filter.
The operator ignores rescans on those reports, records a `RescanSkipped` event,
and the next cleanup cycle deletes the report:

```bash
$ kubectl get events -A --field-selector reason=RescanSkipped
NAMESPACE   LAST SEEN   TYPE      REASON          OBJECT                                          MESSAGE
default     46m         Warning   RescanSkipped   tlscompliancereport/10-132-0-31-8443-5b631e06   Rescan ignored: source namespace "openshift-monitoring" is outside the operator's namespace filter
```

Rescans on `TLSComplianceTarget` reports always run. See
[Namespace Filtering](configuration.md#namespace-filtering).

## Pod Not Starting on OpenShift

If the operator pod fails to schedule with SCC errors:

```
unable to validate against any security context constraint
```

Grant the appropriate SCC:

```bash
oc adm policy add-scc-to-user privileged \
  -z tls-compliance-operator-controller-manager \
  -n tls-compliance-operator-system

oc rollout restart deployment/tls-compliance-operator-controller-manager \
  -n tls-compliance-operator-system
```

## Common Compliance Statuses

| Status | Meaning | Action |
|--------|---------|--------|
| **Compliant** | Supports TLS 1.2 or 1.3 | None needed |
| **NonCompliant** | Only supports TLS 1.0/1.1 | Upgrade TLS config |
| **Warning** | Supports modern TLS but also legacy versions | Remove legacy TLS support |
| **Closed** | Port not listening | Check if service pods are running |
| **Timeout** | Connection timed out | Check network connectivity / firewall rules |
| **Filtered** | Reserved (firewall drop); not currently produced | Check network policies |
| **LocalhostOnly** | Listener is bound only to `127.0.0.1`/`::1`, so the pod IP probe cannot reach it | Expected for sidecars and control-plane components; not a compliance failure. Requires `--discover-listening-ports` to detect |
| **Unreachable** | Could not connect (generic failure), or a Target/ExternalName host resolved to a reserved address | Check DNS resolution, verify the endpoint exists. If `lastError` names a blocked reserved address, the probe was refused on purpose and is not retried; see [Blocked Host Categories](custom-targets.md#blocked-host-categories) |
| **NoTLS** | Port open but doesn't speak TLS | Expected for non-TLS services |
| **PlaintextHTTP** | Endpoint responds with HTTP but no TLS | Add TLS termination via ingress controller or sidecar proxy |
| **MutualTLSRequired** | Server requires client certificate | Expected for mTLS endpoints; use `--client-cert`/`--client-key` to probe |
| **Pending** | Not yet checked | Wait for scan cycle |
| **Unknown** | Status could not be determined | Investigate endpoint health, check operator logs |

## Endpoints Stuck as Timeout or Unreachable

An endpoint on a known STARTTLS port (SMTP, IMAP, LDAP, PostgreSQL, XMPP, …) is
probed a second time over STARTTLS after the plain TLS probe times out, because
servers that speak only after the client does answer nothing to a TLS
ClientHello. A `Timeout` that persists therefore means both probes failed: the
port is not answering at all, or its STARTTLS negotiation did not complete. The
built-in port map and `--starttls-ports` are documented under
[Scanning](configuration.md#scanning).

After 3 consecutive Timeout or Unreachable results, the operator opens a
circuit breaker for that report and skips further TLS checks for 15 minutes.
This avoids hammering dead endpoints. Successful checks close the circuit.
Skipped checks increment `tls_compliance_circuit_open_skipped_total`.

## Reports Accumulating / Not Being Cleaned Up

If old reports are piling up, report retention may be disabled (the default).
Enable it with `--report-retention-days`:

```yaml
env:
- name: TLS_COMPLIANCE_REPORT_RETENTION_DAYS
  value: "90"
```

Reports with no scan activity for the configured number of days are removed
during each cleanup cycle. Monitor deletions with:

```promql
increase(tls_compliance_reports_ttl_deleted_total[24h])
```

See [Report Retention](configuration.md#report-retention) for details.

## Viewing Operator Configuration

The operator logs its configuration at startup:

```
INFO  setup  TLS checker configured  {"timeout": "5s", "rateLimit": 10, "rateBurst": 20,
  "scanInterval": "1h0m0s", "cleanupInterval": "5m0s", "certExpiryWarningDays": 30,
  "includeNamespaces": {}, "excludeNamespaces": {}, "workers": 5, "maxRetries": 3,
  "retryBackoff": "30s"}
```

---

Back to [README](../README.md)
