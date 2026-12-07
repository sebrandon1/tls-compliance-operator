//go:build e2e
// +build e2e

/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// projectRoot returns the absolute path to the project root directory.
func projectRoot() string {
	_, filename, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(filename), "..", "..")
}

var managerImage = os.Getenv("IMG")

// managerKustomization is rewritten in place by `make deploy IMG=...`
// (kustomize edit set image). The suite snapshots it and restores the
// original bytes so a local run never leaves a dev image ref behind (#763).
const managerKustomization = "config/manager/kustomization.yaml"

// preserveFile restores path (relative to the project root) to its current
// contents when the test finishes, including after t.Fatalf.
func preserveFile(t *testing.T, path string) {
	t.Helper()
	full := filepath.Join(projectRoot(), path)
	original, err := os.ReadFile(full)
	if err != nil {
		t.Fatalf("Failed to snapshot %s: %v", path, err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(full, original, 0o644); err != nil {
			t.Errorf("Failed to restore %s: %v", path, err)
		}
	})
}

func TestE2E(t *testing.T) {
	preserveFile(t, managerKustomization)

	if managerImage == "" {
		// Build the manager image if not specified. The name is fully
		// qualified because podman stores short names as localhost/<name>,
		// while the Kind node resolves them to docker.io/library/<name>,
		// which leaves the manager pod in ImagePullBackOff (#766).
		managerImage = "docker.io/library/tls-compliance-operator:test-e2e"

		cmd := exec.Command("make", "docker-build", fmt.Sprintf("IMG=%s", managerImage))
		cmd.Dir = projectRoot()
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Failed to build manager image: %v\nOutput: %s", err, output)
		}

		// Load the image into Kind cluster
		kindCluster := os.Getenv("KIND_CLUSTER")
		if kindCluster == "" {
			kindCluster = "tls-compliance-operator-test-e2e"
		}
		kindBin := os.Getenv("KIND")
		if kindBin == "" {
			kindBin = "kind"
		}
		cmd = exec.Command(kindBin, "load", "docker-image", managerImage, "--name", kindCluster)
		output, err = cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Failed to load image into Kind: %v\nOutput: %s", err, output)
		}
	}

	// Build and load the test server image if not pre-loaded by CI
	if os.Getenv("TEST_SERVER_IMG") == "" {
		testServerImage := "quay.io/bapalm/tls-test-server:latest"
		tsCmd := exec.Command("docker", "build", "-t", testServerImage, filepath.Join(projectRoot(), "test", "testserver"))
		tsOutput, tsErr := tsCmd.CombinedOutput()
		if tsErr != nil {
			t.Logf("WARNING: Failed to build test server image (TLS validation tests may fail): %v\nOutput: %s", tsErr, tsOutput)
		} else {
			kindCluster := os.Getenv("KIND_CLUSTER")
			if kindCluster == "" {
				kindCluster = "tls-compliance-operator-test-e2e"
			}
			kindBin := os.Getenv("KIND")
			if kindBin == "" {
				kindBin = "kind"
			}
			loadCmd := exec.Command(kindBin, "load", "docker-image", testServerImage, "--name", kindCluster)
			loadOutput, loadErr := loadCmd.CombinedOutput()
			if loadErr != nil {
				t.Logf("WARNING: Failed to load test server image into Kind: %v\nOutput: %s", loadErr, loadOutput)
			}
		}
	}

	RegisterFailHandler(Fail)
	RunSpecs(t, "E2E Suite")
}
