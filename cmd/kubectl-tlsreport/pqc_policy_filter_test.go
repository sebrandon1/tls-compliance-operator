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

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestPQCPolicyStatusFlagRegistered(t *testing.T) {
	cmd := newRootCmd()

	f := cmd.PersistentFlags().Lookup("pqc-policy-status")
	if f == nil {
		t.Fatal("expected persistent flag \"pqc-policy-status\"")
	}
	if f.DefValue != "" {
		t.Errorf("expected empty default, got %q", f.DefValue)
	}
}

// The flag's shell completion reads pqcPolicyStatusValues, so asserting on the
// slice covers what the shell is offered.
func TestPQCPolicyStatusCompletionValues(t *testing.T) {
	for _, want := range []string{"Compliant", "Transitional", "NonCompliant"} {
		if !slices.Contains(pqcPolicyStatusValues, want) {
			t.Errorf("completion values %v do not offer %q", pqcPolicyStatusValues, want)
		}
	}
}

func TestSortByCompletionIncludesPQCPolicy(t *testing.T) {
	if !slices.Contains(sortByValues, "pqc-policy") {
		t.Errorf("sort-by completion values %v do not offer pqc-policy", sortByValues)
	}
}

func TestSortByFlagHelpListsPQCPolicy(t *testing.T) {
	cmd := newRootCmd()

	f := cmd.PersistentFlags().Lookup("sort-by")
	if f == nil {
		t.Fatal("expected persistent flag \"sort-by\"")
	}
	if !strings.Contains(f.Usage, "pqc-policy") {
		t.Errorf("--sort-by help %q does not mention pqc-policy", f.Usage)
	}
}
