# CLAUDE.md

Guidance for working in this repository.

## Overview

Kubebuilder operator that discovers TLS endpoints (Services including
ExternalName/NodePort/LoadBalancer, Ingresses, OpenShift Routes, Gateway API
resources, Pods, and `TLSComplianceTarget` CRs) and probes TLS versions,
ciphers, certificates, and post-quantum (ML-KEM) readiness. Results are stored
as `TLSComplianceReport` CRs, Kubernetes events, and Prometheus metrics.
An optional cluster-scoped `TLSSecurityProfile` CR (selected with
`--custom-profile`) adds a custom profile every endpoint is graded against.

Compliance statuses and scan flow are documented in
[docs/architecture.md](docs/architecture.md). PQC readiness levels, PQ group
probing and the CNSA 2.0 policy are in [docs/pqc-mlkem.md](docs/pqc-mlkem.md)
and [docs/pqc-migration.md](docs/pqc-migration.md).

## Commands

```bash
# Build and test
make build                    # bin/manager
make build-plugin             # bin/kubectl-tlsreport
make package-plugin           # dist/kubectl-tlsreport-$GOOS-$GOARCH.tar.gz (Krew)
make test                     # unit tests (envtest) + Krew packaging checks
make benchmark                # Go benchmarks
make check-coverage           # default threshold 70%
make lint                     # golangci-lint
make lint-fix
make security                 # gosec + govulncheck (local CI security checks)
make test-rules               # promtool check + unit tests for config/prometheus

# Run locally (current kubeconfig)
make run
make run-once                 # single scan, then exit

# E2E / parity
make test-testserver          # unit tests for the STARTTLS fixtures (separate module)
make setup-test-e2e
make test-e2e                 # Kind cluster, run, cleanup
make cleanup-test-e2e
make test-parity              # compare with openshift/tls-scanner

# Test server image
make docker-build-testserver
make docker-push-testserver

# After editing *_types.go or kubebuilder markers
make manifests generate

# Images and deploy
make docker-build IMG=quay.io/bapalm/tls-compliance-operator:latest
make docker-push IMG=quay.io/bapalm/tls-compliance-operator:latest
make docker-buildx IMG=quay.io/bapalm/tls-compliance-operator:latest
make install                  # CRDs only
make deploy IMG=<img>
make build-installer IMG=<img>  # dist/install.yaml (gitignored; git add -f)
make check-install-manifest    # fail if dist/install.yaml is stale

# Helm chart
make helm-lint                # helm lint --strict + render with default values
make helm-crds                # regenerate charts/tls-compliance-operator/crds
make check-helm-crds          # fail when the chart CRDs drift from config/crd/bases
```

Requires **Go 1.27.5+**.

## Layout

| Path | Role |
|------|------|
| `cmd/main.go` | Manager: flags, TLS checker, controller setup |
| `cmd/kubectl-tlsreport/` | Cobra plugin (`kubectl tlsreport`) |
| `plugins/tlsreport.yaml` | Krew manifest (SHA-pinned copy also uploaded on each release) |
| `hack/package-plugin.sh` | Pack plugin binary + LICENSE into a Krew tar.gz |
| `charts/tls-compliance-operator/` | Helm chart (CRDs generated into `crds/`) |
| `api/v1alpha1/` | CRD types (`TLSComplianceReport`, `TLSComplianceTarget`, `TLSSecurityProfile`) |
| `internal/controller/` | Watches, periodic scan, cleanup, circuit breaker |
| `pkg/tlscheck/` | TLS probing (`crypto/tls`, rate-limited) |
| `pkg/endpoint/` | Endpoint extraction from K8s resources |
| `pkg/export/` | Filter/sort/summary + CSV/JSON/YAML/JUnit/Markdown/HTML/SARIF export |
| `pkg/tlsprofile/` | OpenShift TLS security profiles |
| `pkg/fips/` | FIPS mode detection (procfs + Go runtime check) |
| `pkg/hostvalidation/` | Reserved/internal host checks before probing targets |
| `pkg/pqcpolicy/` | Grades check results against post-quantum policies (`--pqc-policy=cnsa2`) |
| `pkg/policy/` | Maps discovered endpoints to their component TLS profile (`--policy-configmap`) |
| `internal/metrics/` | Prometheus metrics |
| `internal/notify/` | Webhook notifications for compliance status changes |
| `test/e2e/`, `test/parity/`, `test/testserver/`, `test/utils/` | Integration and fixture tests |

One `EndpointReconciler`, registered as a controller per kind
(`endpoint-service`, `endpoint-ingress`, `endpoint-route`, `endpoint-<gateway
kind>`, `endpoint-target`, `endpoint-report`), each with its own work queue so
same-named objects of different kinds never collide. Routes and Gateway API
kinds are registered only when present. Periodic Pod scans avoid CR ownership
fights.
CR names are `<sanitized-host>-<port>-<8-char-hash>`. Scan interval defaults to
1h; cleanup to 5m. Endpoints that fail Timeout/Unreachable 3 times are skipped
for 15m (circuit breaker).

OpenShift Route and Gateway API kinds are detected via the REST mapper and
skipped on clusters that lack them.

## Rules

**Never edit:** `config/crd/bases/*.yaml`, `config/rbac/role.yaml`, `**/zz_generated.*.go`.

**Never remove:** `// +kubebuilder:scaffold:*` comments.

After API/marker changes: `make manifests generate`.

After Go edits: `make fmt && make vet && make lint && make security && make test`.

Single-package tests:

```bash
go test -v ./internal/controller/... -run TestSpecificName
go test -v ./pkg/tlscheck/... -run TestSpecificName
go test -v ./pkg/export/... -run TestSpecificName
```
