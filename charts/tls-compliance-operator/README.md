# tls-compliance-operator Helm chart

Installs the operator: CRDs, RBAC, the manager Deployment, the secure metrics
Service, a PodDisruptionBudget and a NetworkPolicy. Everything the kustomize
overlay installs, with `values.yaml` in place of `kustomize edit`.

```bash
helm install tls-compliance-operator charts/tls-compliance-operator \
  --namespace tls-compliance-operator-system --create-namespace \
  --set config.pqcPolicy=cnsa2
```

`--set` splits its argument on commas, so a list value has to come from a
values file rather than `--set`:

```yaml
# values-prod.yaml
config:
  includeNamespaces: production,staging
```

```bash
helm install tls-compliance-operator charts/tls-compliance-operator \
  --namespace tls-compliance-operator-system --create-namespace \
  -f values-prod.yaml
```

`--set config.includeNamespaces=production,staging` fails with
`key "staging" has no value`. If you would rather not keep a values file, escape
the comma: `--set-string 'config.includeNamespaces=production\,staging'`.

## Install from the registry

Every release publishes the chart to quay.io as an OCI artifact, versioned in
lockstep with the operator (chart `1.2.3` deploys image `v1.2.3`):

```bash
helm install tls-compliance-operator \
  oci://quay.io/bapalm/charts/tls-compliance-operator --version 1.2.3 \
  --namespace tls-compliance-operator-system --create-namespace
```

## Values → manager flags

A flag is passed to the manager only when its value is non-empty, so leaving a
value out keeps the operator's own default. `config.extraArgs` is appended last,
so it wins over the mapped values.

| Value | Flag | Default |
|---|---|---|
| `leaderElection` | `--leader-elect` | `true` |
| `config.scanInterval` | `--scan-interval` | operator default (`1h`) |
| `config.cleanupInterval` | `--cleanup-interval` | operator default (`5m`) |
| `config.scanTimeout` | `--tls-check-timeout` | operator default (`5s`) |
| `config.workers` | `--workers` | operator default (`5`) |
| `config.rateLimit` | `--rate-limit` | operator default |
| `config.rateBurst` | `--rate-burst` | operator default |
| `config.includeNamespaces` | `--include-namespaces` | all namespaces |
| `config.excludeNamespaces` | `--exclude-namespaces` | none |
| `config.pqcPolicy` | `--pqc-policy` | `none` |
| `config.requirePQC` | `--require-pqc` | `false` |
| `config.logFormat` | `--log-format` | `text` |
| `config.logLevel` | `--log-level` | `info` |
| `metrics.enabled` | `--metrics-bind-address` / `--metrics-secure` | `true` |

The full flag list is in [docs/configuration.md](../../docs/configuration.md).

## Resource sizing

`resourcesPreset` picks a starting point, and an explicit `resources` block
overrides it:

| Preset | Sizing suits |
|---|---|
| `small` | up to ~100 endpoints |
| `medium` | up to ~1000 endpoints |
| `large` | many endpoints, or a scan interval under an hour |

```yaml
resourcesPreset: medium
# or
resources:
  requests: {cpu: 250m, memory: 256Mi}
  limits: {cpu: "1", memory: 1Gi}
```

## CRDs

`crds/` is generated from `config/crd/bases` and checked in CI
(`make check-helm-crds`). Regenerate with `make helm-crds` after any API change.

Helm installs `crds/` on `helm install` but never upgrades them. After a CRD
change, apply them before upgrading the release:

```bash
make helm-crds
kubectl apply -f charts/tls-compliance-operator/crds/
helm upgrade tls-compliance-operator charts/tls-compliance-operator --reuse-values
```

## Alerting rules

The PrometheusRule in `config/prometheus/alerting-rules.yaml` is not templated
by this chart, so there is one copy of the alert expressions:

```bash
kubectl apply -f config/prometheus/alerting-rules.yaml
```

## Development

```bash
make helm-lint        # helm lint --strict, then render with default values
make helm-crds        # regenerate crds/ from config/crd/bases
make check-helm-crds  # fail when crds/ drifts from config/crd/bases
make helm-package     # dist/tls-compliance-operator-<version>.tgz
```

`make helm-package HELM_CHART_VERSION=1.2.3 HELM_APP_VERSION=v1.2.3` is what the
release workflow runs; without the overrides the versions come from
`Chart.yaml`.
