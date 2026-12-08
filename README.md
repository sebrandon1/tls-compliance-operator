# TLS Compliance Operator

> **See also:** [openshift/tls-scanner](https://github.com/openshift/tls-scanner) — a batch Job-based TLS auditing tool from the OpenShift team. If you want a one-shot scan or are looking for alternatives, check it out.
>
> **See also:** [tls-config-lint](https://github.com/sebrandon1/tls-config-lint) — a GitHub Action that scans source code for TLS configuration anti-patterns (shift-left). Use **tls-config-lint** to catch issues during development and **tls-compliance-operator** to verify runtime compliance in your cluster.

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

Continuously monitor all TLS endpoints in your Kubernetes or OpenShift cluster
for TLS version compliance, certificate health, and security posture.

## Overview

The TLS Compliance Operator watches Services, Ingresses, OpenShift Routes,
Gateway API resources (HTTPRoute, TLSRoute, GRPCRoute, Gateway), Pods, and optional
`TLSComplianceTarget` CRs to discover TLS endpoints, then probes each endpoint
to determine which TLS versions it supports. It creates `TLSComplianceReport`
custom resources with compliance status, supported TLS versions, cipher suites,
certificate details, and post-quantum readiness.

## Key Features

- **Automatic Discovery** — Services (including ExternalName, NodePort, and LoadBalancer), Ingresses, Routes, and Pods
- **Gateway API Support** — Auto-discovers HTTPRoute, TLSRoute, GRPCRoute, and Gateway resources
- **Headless Service Scanning** — Discovers pod endpoints via EndpointSlice API
- **TLS Version Detection** — Probes for SSL 3.0, TLS 1.0, 1.1, 1.2, and 1.3 support (in parallel)
- **Compliance Classification** — Compliant, Warning, NonCompliant, plus connectivity statuses (Timeout, Closed, Unreachable, NoTLS, PlaintextHTTP, MutualTLSRequired, LocalhostOnly)
- **Certificate Tracking** — Issuer, subject, DNS names, IP SANs, serial, SHA-256 fingerprint, expiration, chain length, public key details
- **Cipher Strength Grading** — A-F grades for negotiated cipher suites
- **Key Strength Grading** — Flags RSA < 2048, ECDSA < 256, and MD5/SHA-1 signatures; RSA 2048 is reported as Acceptable
- **Forward Secrecy Detection** — Identifies whether all cipher suites use ephemeral key exchange (ECDHE/DHE)
- **ALPN Protocol Detection** — Reports negotiated application-layer protocols (h2, http/1.1)
- **Post-Quantum Readiness** — Enumerates every ML-KEM key exchange group an endpoint accepts, detects ML-DSA/SLH-DSA certificate chains, and grades endpoints against [CNSA 2.0](docs/pqc-migration.md) with `--pqc-policy=cnsa2`
- **Prometheus Metrics** — Compliance status, certificate expiry, TLS versions, PQC readiness, forward secrecy
- **Kubernetes Events** — Non-compliance, status changes, certificate warnings, PQC readiness changes
- **OpenShift TLS Profiles** — Checks against APIServer, IngressController, and KubeletConfig profiles
- **Arbitrary Targets** — Scan any host:port via `TLSComplianceTarget` CRD with webhook defaulting and validation
- **mTLS Client Certificates** — Optionally provide client certs for probing mTLS-protected endpoints
- **Per-Namespace Rate Limiting** — Fine-grained rate control for sensitive namespaces
- **Report Export** — CSV, JSON, YAML, JUnit XML, Markdown, HTML, and SARIF via `kubectl-tlsreport`, plus snapshot diff for upgrade validation
- **Compliance History** — Bounded audit trail of status, grade, TLS versions, and cert fingerprint changes per endpoint

## Quick Deploy

```bash
kubectl apply -f https://github.com/sebrandon1/tls-compliance-operator/releases/latest/download/install.yaml
```

For a walkthrough from deploy through export, see [Quick Start](docs/quickstart.md).

Prefer Helm? Every release publishes the chart to `oci://quay.io/bapalm/charts` —
see [Install with Helm](docs/installation.md#install-with-helm).

Prefer OLM? The operator is also on [OperatorHub.io](https://operatorhub.io/operator/tls-compliance-operator)
and in the OpenShift community catalog — see [Install with OperatorHub](docs/installation.md#install-with-operatorhub).

To uninstall:

```bash
kubectl delete -f https://github.com/sebrandon1/tls-compliance-operator/releases/latest/download/install.yaml
```

## Guides

| Guide | Description |
|-------|-------------|
| [Quick Start](docs/quickstart.md) | Deploy, view reports, create a target, export |
| [Installation](docs/installation.md) | Deploy with the release manifest, Helm, or OLM |
| [Configuration](docs/configuration.md) | Flags, environment variables, resource sizing |
| [Architecture](docs/architecture.md) | How the operator works, compliance logic |
| [Viewing Reports](docs/viewing-reports.md) | Compliance status, cipher grades, certificate info |
| [Post-Quantum / ML-KEM](docs/pqc-mlkem.md) | PQC readiness detection, active ML-KEM probing |
| [PQC Migration Guide](docs/pqc-migration.md) | Using the operator to track a CNSA 2.0 / post-quantum migration |
| [Prometheus Metrics](docs/metrics.md) | Metrics reference and example PromQL queries |
| [Custom Targets](docs/custom-targets.md) | Scan arbitrary external hosts with TLSComplianceTarget |
| [Exporting Reports](docs/exporting-reports.md) | CSV, JSON, YAML, JUnit, Markdown, HTML, SARIF export with filtering |
| [kubectl-tlsreport Reference](docs/kubectl-tlsreport.md) | Complete CLI reference for all subcommands and flags |
| [CI/CD Integration](docs/ci-integration.md) | Pipeline gating with GitHub Actions, Jenkins, Prow, Tekton |
| [Comparison](docs/comparison.md) | Feature comparison with openshift/tls-scanner |
| [Troubleshooting](docs/troubleshooting.md) | Common issues and fixes |
| [Interoperability](docs/interoperability.md) | Enrich TLS reports with image cert data from imagecertinfo-operator |

## Prerequisites

- Kubernetes v1.28+ or OpenShift 4.x
- kubectl or oc CLI
- Cluster-admin privileges (for CRD installation)
- Go 1.27.4+ (for development)

## Development

```bash
make build          # Build binary
make test           # Run unit tests
make lint           # Run linter
make manifests generate  # After editing *_types.go
make bundle         # Generate and validate the OLM bundle (Operator SDK v1.42.3)
make test-e2e       # E2E tests (creates Kind cluster)
make docker-buildx IMG=quay.io/bapalm/tls-compliance-operator:latest  # Multi-arch build
```

## Blog Posts

- [See What Your Cluster Is Really Serving: TLS Visibility with the tls-compliance-operator](https://blog.palmsoftware.org/2026/05/06/see-what-your-cluster-is-really-serving-tls-visibility-with-the-tls-compliance-operator/)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0 - See [LICENSE](LICENSE) for details.
