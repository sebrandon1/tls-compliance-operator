# Image URL to use all building/pushing image targets
IMG ?= quay.io/bapalm/tls-compliance-operator:latest

# OLM bundle metadata
BUNDLE_VERSION ?= 1.2.3
BUNDLE_IMAGE ?= quay.io/bapalm/tls-compliance-operator:v$(BUNDLE_VERSION)
BUNDLE_PACKAGE ?= tls-compliance-operator
BUNDLE_CHANNELS ?= stable
BUNDLE_DEFAULT_CHANNEL ?= stable
OPERATOR_SDK_VERSION ?= v1.42.3
OPERATOR_SDK ?= $(LOCALBIN)/operator-sdk
# OS/arch naming used by the upstream release assets we download.
TOOL_OS ?= $(shell uname -s | tr '[:upper:]' '[:lower:]')
TOOL_ARCH ?= $(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	"$(CONTROLLER_GEN)" rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	"$(CONTROLLER_GEN)" object:headerFile="hack/boilerplate.go.txt" paths="./..."

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: test
# GO_TEST_FLAGS defaults to the race detector; CI overrides it (e.g. GO_TEST_FLAGS=).
GO_TEST_FLAGS ?= -race

test: manifests generate fmt vet setup-envtest test-krew ## Run tests.
	KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)" go test $(GO_TEST_FLAGS) $$(go list ./... | grep -v /e2e) -coverprofile cover.out

.PHONY: test-krew
test-krew: ## Validate Krew plugin packaging and manifest generation.
	hack/krew_test.sh

.PHONY: test-rules
test-rules: promtool yq ## Validate the alerting rules and run their promtool unit tests.
	PROMTOOL="$(PROMTOOL)" YQ="$(YQ)" hack/test-rules.sh

# test/testserver is a separate Go module, so the root `go test ./...` and the
# root coverage gate cannot see it.
.PHONY: test-testserver
test-testserver: ## Run unit tests for the STARTTLS test-server preludes.
	cd test/testserver && go vet ./... && go test ./...

.PHONY: benchmark
benchmark: ## Run Go benchmark tests.
	go test -bench=. -benchmem ./pkg/tlscheck/ ./pkg/endpoint/

COVERAGE_THRESHOLD ?= 70

.PHONY: check-coverage
check-coverage: ## Check that test coverage meets the minimum threshold.
	@echo "Checking coverage threshold (minimum $(COVERAGE_THRESHOLD)%)..."
	@total=$$(go tool cover -func=cover.out | grep '^total:' | awk '{print $$NF}' | tr -d '%'); \
	if [ $$(echo "$$total < $(COVERAGE_THRESHOLD)" | bc) -eq 1 ]; then \
		echo "FAIL: total coverage $${total}% is below threshold $(COVERAGE_THRESHOLD)%"; \
		exit 1; \
	else \
		echo "OK: total coverage $${total}% meets threshold $(COVERAGE_THRESHOLD)%"; \
	fi

KIND_CLUSTER ?= tls-compliance-operator-test-e2e
E2E_LABEL_FILTER ?=

.PHONY: setup-test-e2e
setup-test-e2e: ## Set up a Kind cluster for e2e tests if it does not exist
	@command -v $(KIND) >/dev/null 2>&1 || { \
		echo "Kind is not installed. Please install Kind manually."; \
		exit 1; \
	}
	@case "$$($(KIND) get clusters)" in \
		*"$(KIND_CLUSTER)"*) \
			echo "Kind cluster '$(KIND_CLUSTER)' already exists. Skipping creation." ;; \
		*) \
			echo "Creating Kind cluster '$(KIND_CLUSTER)'..."; \
			$(KIND) create cluster --name $(KIND_CLUSTER) ;; \
	esac

.PHONY: test-e2e
test-e2e: setup-test-e2e manifests generate fmt vet ## Run the e2e tests. Expected an isolated environment using Kind.
	KIND=$(KIND) KIND_CLUSTER=$(KIND_CLUSTER) go test -tags=e2e ./test/e2e/ -v -ginkgo.v -timeout 45m $(if $(E2E_LABEL_FILTER),-ginkgo.label-filter="$(E2E_LABEL_FILTER)")
	$(MAKE) cleanup-test-e2e

.PHONY: cleanup-test-e2e
cleanup-test-e2e: ## Tear down the Kind cluster used for e2e tests
	@$(KIND) delete cluster --name $(KIND_CLUSTER)

TEST_SERVER_IMG ?= quay.io/bapalm/tls-test-server:latest

.PHONY: test-parity
test-parity: manifests generate fmt vet ## Run TLS parity tests comparing operator results with tls-scanner.
	go test -tags=parity ./test/parity/ -v -ginkgo.v -timeout 30m

.PHONY: docker-build-testserver
docker-build-testserver: ## Build the TLS test server image.
	$(CONTAINER_TOOL) build -t $(TEST_SERVER_IMG) -f test/testserver/Dockerfile test/testserver/

.PHONY: docker-push-testserver
docker-push-testserver: ## Push the TLS test server image.
	$(CONTAINER_TOOL) push $(TEST_SERVER_IMG)

.PHONY: check-manager-image
check-manager-image: ## Verify config/manager uses a released quay.io image tag
	./hack/check-manager-image.sh

.PHONY: check-install-manifest
check-install-manifest: manifests generate kustomize ## Fail if the committed dist/install.yaml is stale
	@rendered=$$(mktemp); trap 'rm -f "$$rendered"' EXIT; \
	img=$$(awk '/^[[:space:]]*newName:/{n=$$2} /^[[:space:]]*newTag:/{t=$$2} END{print n":"t}' config/manager/kustomization.yaml); \
	"$(KUSTOMIZE)" build config/default > "$$rendered"; \
	if ! diff -u dist/install.yaml "$$rendered"; then \
		echo ""; \
		echo "dist/install.yaml is out of date with config/crd/bases and config/default."; \
		echo "Regenerate and commit it (dist/ is gitignored, so force-add):"; \
		echo "    make build-installer IMG=$$img"; \
		echo "    git add -f dist/install.yaml"; \
		exit 1; \
	fi

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	"$(GOLANGCI_LINT)" run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	"$(GOLANGCI_LINT)" run --fix

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager binary.
	go build -o bin/manager cmd/main.go

# Only match release tags: the v<major> tag points at the same commit as the
# latest release, and an unqualified describe would report "v1" for local builds.
PLUGIN_VERSION ?= $(shell git describe --tags --always --dirty --match 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null || echo dev)

.PHONY: build-plugin
build-plugin: fmt vet ## Build kubectl-tlsreport plugin binary.
	go build -ldflags "-X main.version=$(PLUGIN_VERSION)" -o bin/kubectl-tlsreport ./cmd/kubectl-tlsreport

PLUGIN_OS ?= $(shell go env GOOS)
PLUGIN_ARCH ?= $(shell go env GOARCH)

.PHONY: package-plugin
package-plugin: build-plugin ## Package kubectl-tlsreport as a Krew tar.gz for PLUGIN_OS/PLUGIN_ARCH.
	hack/package-plugin.sh bin/kubectl-tlsreport dist/kubectl-tlsreport-$(PLUGIN_OS)-$(PLUGIN_ARCH).tar.gz

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd/main.go

SCAN_FORMAT ?= junit
SCAN_FILE ?= results.xml
SCAN_NAMESPACES ?=
SCAN_NAMESPACE ?= tls-compliance-scan ## deploy-run-once-scan only

.PHONY: run-once
run-once: install build ## Install CRDs and run a single compliance scan, then exit.
	@echo "Running one-shot TLS compliance scan..."
	bin/manager --run-once \
		--output-format=$(SCAN_FORMAT) \
		--output-file=$(SCAN_FILE) \
		$(if $(SCAN_NAMESPACES),--include-namespaces=$(SCAN_NAMESPACES))
	@echo "Results written to $(SCAN_FILE)"

.PHONY: deploy-run-once-scan
deploy-run-once-scan: install ## Deploy a run-once scan Job to the current cluster, collect results, and clean up.
	@SCAN_FORMAT=$(SCAN_FORMAT) SCAN_FILE=$(SCAN_FILE) SCAN_NAMESPACES=$(SCAN_NAMESPACES) \
		SCAN_NAMESPACE=$(SCAN_NAMESPACE) hack/deploy-run-once-scan.sh

.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	$(CONTAINER_TOOL) build -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}

PLATFORMS ?= linux/arm64,linux/amd64,linux/s390x,linux/ppc64le
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile > Dockerfile.cross
	- $(CONTAINER_TOOL) buildx create --name tls-compliance-operator-builder
	$(CONTAINER_TOOL) buildx use tls-compliance-operator-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) --tag ${IMG} -f Dockerfile.cross .
	- $(CONTAINER_TOOL) buildx rm tls-compliance-operator-builder
	rm Dockerfile.cross

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p dist
	cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG}
	"$(KUSTOMIZE)" build config/default > dist/install.yaml

.PHONY: bundle
bundle: manifests kustomize operator-sdk ## Generate and validate the OLM bundle.
	"$(KUSTOMIZE)" build config/manifests | sed -E 's#quay\.io/bapalm/tls-compliance-operator:v[0-9][^[:space:]]*#$(BUNDLE_IMAGE)#g' | "$(OPERATOR_SDK)" generate bundle --quiet --overwrite --version "$(BUNDLE_VERSION)" --package "$(BUNDLE_PACKAGE)" --channels "$(BUNDLE_CHANNELS)" --default-channel "$(BUNDLE_DEFAULT_CHANNEL)"
	"$(OPERATOR_SDK)" bundle validate ./bundle
	"$(OPERATOR_SDK)" bundle validate ./bundle --select-optional name=operatorhubv2 --optional-values=k8s-version=1.28
	"$(OPERATOR_SDK)" bundle validate ./bundle --select-optional name=capabilities
	"$(OPERATOR_SDK)" bundle validate ./bundle --select-optional name=categories

.PHONY: bundle-validate
bundle-validate: operator-sdk ## Validate the OLM bundle, including OperatorHub listing requirements.
	"$(OPERATOR_SDK)" bundle validate ./bundle
	"$(OPERATOR_SDK)" bundle validate ./bundle --select-optional name=operatorhubv2 --optional-values=k8s-version=1.28
	"$(OPERATOR_SDK)" bundle validate ./bundle --select-optional name=capabilities
	"$(OPERATOR_SDK)" bundle validate ./bundle --select-optional name=categories

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" apply -f -; else echo "No CRDs to install; skipping."; fi

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -; else echo "No CRDs to delete; skipping."; fi

.PHONY: deploy
deploy: manifests kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG}
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" apply -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config.
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p "$(LOCALBIN)"

## Tool Binaries
KUBECTL ?= kubectl
KIND ?= kind
HELM ?= helm
HELM_RELEASE ?= tls-compliance-operator
# Override when packaging a release, e.g. HELM_CHART_VERSION=1.2.3
# HELM_APP_VERSION=v1.2.3. Empty keeps the values in Chart.yaml.
HELM_CHART_VERSION ?=
HELM_APP_VERSION ?=
HELM_PACKAGE_FLAGS ?= $(if $(HELM_CHART_VERSION),--version $(HELM_CHART_VERSION)) $(if $(HELM_APP_VERSION),--app-version $(HELM_APP_VERSION))
KUSTOMIZE ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint
GOVULNCHECK = $(LOCALBIN)/govulncheck
PROMTOOL ?= $(LOCALBIN)/promtool
YQ ?= $(LOCALBIN)/yq

## Tool Versions
KUSTOMIZE_VERSION ?= v5.8.3
CONTROLLER_TOOLS_VERSION ?= v0.23.0
PROMETHEUS_VERSION ?= v3.16.0
YQ_VERSION ?= v4.54.3

#ENVTEST_VERSION is the version of controller-runtime release branch to fetch the envtest setup script
ENVTEST_VERSION ?= $(shell v='$(call gomodver,sigs.k8s.io/controller-runtime)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_VERSION manually (controller-runtime replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v" | sed -E 's/^v?([0-9]+)\.([0-9]+).*/release-\1.\2/')

#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries
ENVTEST_K8S_VERSION ?= $(shell v='$(call gomodver,k8s.io/api)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_K8S_VERSION manually (k8s.io/api replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v" | sed -E 's/^v?[0-9]+\.([0-9]+).*/1.\1/')

GOLANGCI_LINT_VERSION ?= v2.15.0
GOVULNCHECK_VERSION ?= v1.10.0
.PHONY: helm-crds
helm-crds: manifests ## Copy the generated CRDs into the Helm chart.
	cp config/crd/bases/security.telco.openshift.io_*.yaml charts/tls-compliance-operator/crds/
	chmod 644 charts/tls-compliance-operator/crds/*.yaml

.PHONY: check-helm-crds
check-helm-crds: manifests ## Fail when charts/tls-compliance-operator/crds drifts from config/crd/bases.
	@set -e; \
	for f in config/crd/bases/security.telco.openshift.io_*.yaml; do \
		diff -u "$$f" "charts/tls-compliance-operator/crds/$$(basename "$$f")" && continue; \
		echo ""; \
		echo "charts/tls-compliance-operator/crds is out of date with config/crd/bases."; \
		echo "Run: make helm-crds"; \
		exit 1; \
	done

.PHONY: helm-lint
helm-lint: ## Lint the Helm chart and render it with default values.
	$(HELM) lint charts/tls-compliance-operator --strict
	$(HELM) template $(HELM_RELEASE) charts/tls-compliance-operator > /dev/null

.PHONY: helm-package
helm-package: ## Package the Helm chart into dist/ (versions default to Chart.yaml).
	mkdir -p dist
	$(HELM) package charts/tls-compliance-operator --destination dist/ $(HELM_PACKAGE_FLAGS)

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: operator-sdk
operator-sdk: $(OPERATOR_SDK) ## Download Operator SDK locally if necessary.
$(OPERATOR_SDK): $(LOCALBIN)
	curl -fsSL "https://github.com/operator-framework/operator-sdk/releases/download/$(OPERATOR_SDK_VERSION)/operator-sdk_$(TOOL_OS)_$(TOOL_ARCH)" -o "$@"
	chmod +x "$@"

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: promtool
promtool: $(PROMTOOL) ## Download promtool locally if necessary.
$(PROMTOOL): $(LOCALBIN)
	@set -e; \
	version=$$(echo "$(PROMETHEUS_VERSION)" | sed 's/^v//'); \
	url="https://github.com/prometheus/prometheus/releases/download/$(PROMETHEUS_VERSION)/prometheus-$${version}.$(TOOL_OS)-$(TOOL_ARCH).tar.gz"; \
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	echo "Downloading $$url"; \
	curl -fsSL "$$url" | tar -xz -C "$$tmp"; \
	install -m 0755 "$$tmp"/prometheus-*/promtool "$@"

.PHONY: yq
yq: $(YQ) ## Download yq locally if necessary.
$(YQ): $(LOCALBIN)
	curl -fsSL "https://github.com/mikefarah/yq/releases/download/$(YQ_VERSION)/yq_$(TOOL_OS)_$(TOOL_ARCH)" -o "$@"
	chmod +x "$@"

.PHONY: setup-envtest
setup-envtest: envtest ## Download the binaries required for ENVTEST in the local bin directory.
	@echo "Setting up envtest binaries for Kubernetes version $(ENVTEST_K8S_VERSION)..."
	@"$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path || { \
		echo "Error: Failed to set up envtest binaries for version $(ENVTEST_K8S_VERSION)."; \
		exit 1; \
	}

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))

$(GOVULNCHECK): $(LOCALBIN)
	$(call go-install-tool,$(GOVULNCHECK),golang.org/x/vuln/cmd/govulncheck,$(GOVULNCHECK_VERSION))

##@ Security

.PHONY: gosec
gosec: golangci-lint ## Run gosec static analysis (via golangci-lint).
	"$(GOLANGCI_LINT)" run --enable-only gosec

.PHONY: govulncheck
govulncheck: $(GOVULNCHECK) ## Run govulncheck against all packages.
	hack/govulncheck.sh "$(GOVULNCHECK)"

.PHONY: security
security: ## Run local security checks (gosec + govulncheck).
	$(MAKE) -j2 gosec govulncheck

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)-$(3)" ] && [ "$$(readlink -- "$(1)" 2>/dev/null)" = "$(1)-$(3)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f "$(1)" ;\
GOBIN="$(LOCALBIN)" go install $${package} ;\
mv "$(LOCALBIN)/$$(basename "$(1)")" "$(1)-$(3)" ;\
} ;\
ln -sf "$$(realpath "$(1)-$(3)")" "$(1)"
endef

define gomodver
$(shell go list -m -f '{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}' $(1) 2>/dev/null)
endef
