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

package export

import (
	"bytes"
	"strings"
	"testing"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/pqcpolicy"
)

// gradedReport builds a compliant endpoint carrying a PQC policy result.
func gradedReport(host, status string, reasons ...string) securityv1alpha1.TLSComplianceReport {
	return securityv1alpha1.TLSComplianceReport{
		Spec: securityv1alpha1.TLSComplianceReportSpec{
			Host:            host,
			Port:            443,
			SourceKind:      securityv1alpha1.SourceKindService,
			SourceNamespace: "prod",
			SourceName:      host,
		},
		Status: securityv1alpha1.TLSComplianceReportStatus{
			ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			PQCReadiness:     securityv1alpha1.PQCReadinessPQCFull,
			PQCPolicy: &securityv1alpha1.PQCPolicyResult{
				Policy:  string(pqcpolicy.PolicyCNSA2),
				Status:  status,
				Reasons: reasons,
			},
		},
	}
}

func findCase(t *testing.T, suite JUnitTestSuite, name string) JUnitTestCase {
	t.Helper()
	for _, tc := range suite.TestCases {
		if tc.Name == name {
			return tc
		}
	}
	t.Fatalf("no testcase named %q in %v", name, caseNames(suite))
	return JUnitTestCase{}
}

func caseNames(suite JUnitTestSuite) []string {
	names := make([]string, 0, len(suite.TestCases))
	for i := range suite.TestCases {
		names = append(names, suite.TestCases[i].Name)
	}
	return names
}

func TestWriteJUnit_PQCPolicyCompliant(t *testing.T) {
	suite := writeCases(t, []securityv1alpha1.TLSComplianceReport{
		gradedReport("ok.test", string(pqcpolicy.StatusCompliant)),
	}, JUnitOptions{})

	if suite.Tests != 2 {
		t.Fatalf("Tests = %d, want 2 (endpoint + policy)", suite.Tests)
	}
	if suite.Failures != 0 || suite.Skipped != 0 {
		t.Errorf("Failures = %d, Skipped = %d; want 0/0", suite.Failures, suite.Skipped)
	}

	tc := findCase(t, suite, "ns/prod Service/ok.test port/443 pqc-policy/cnsa2")
	if tc.ClassName != "PQC Policy" {
		t.Errorf("ClassName = %q, want PQC Policy", tc.ClassName)
	}
	if tc.Failure != nil || tc.Skipped != nil {
		t.Errorf("compliant policy case should be a plain pass, got failure %+v skipped %+v", tc.Failure, tc.Skipped)
	}
	props := map[string]string{}
	for _, p := range tc.Properties {
		props[p.Name] = p.Value
	}
	if props["pqcPolicyStatus"] != string(pqcpolicy.StatusCompliant) {
		t.Errorf("pqcPolicyStatus property = %q", props["pqcPolicyStatus"])
	}
	if props["endpoint"] != "ok.test:443" {
		t.Errorf("endpoint property = %q", props["endpoint"])
	}
}

func TestWriteJUnit_PQCPolicyNonCompliant(t *testing.T) {
	suite := writeCases(t, []securityv1alpha1.TLSComplianceReport{
		gradedReport("bad.test", string(pqcpolicy.StatusNonCompliant), "no ML-KEM", "TLS 1.2 only"),
	}, JUnitOptions{})

	if suite.Failures != 1 {
		t.Fatalf("Failures = %d, want 1", suite.Failures)
	}

	tc := findCase(t, suite, "ns/prod Service/bad.test port/443 pqc-policy/cnsa2")
	if tc.Failure == nil {
		t.Fatal("expected a failure on the policy case")
	}
	for _, want := range []string{"NonCompliant", "cnsa2", "no ML-KEM", "TLS 1.2 only"} {
		if !strings.Contains(tc.Failure.Message, want) {
			t.Errorf("failure message %q does not contain %q", tc.Failure.Message, want)
		}
	}
	if !strings.Contains(tc.Failure.Text, "no ML-KEM") {
		t.Errorf("failure text %q does not list the reasons", tc.Failure.Text)
	}
}

func TestWriteJUnit_PQCPolicyTransitional(t *testing.T) {
	suite := writeCases(t, []securityv1alpha1.TLSComplianceReport{
		gradedReport("stopgap.test", string(pqcpolicy.StatusTransitional), "leaf key is ECDSA-384"),
	}, JUnitOptions{})

	if suite.Failures != 0 {
		t.Errorf("Failures = %d, want 0: Transitional is not a failure", suite.Failures)
	}
	if suite.Skipped != 1 {
		t.Errorf("Skipped = %d, want 1", suite.Skipped)
	}

	tc := findCase(t, suite, "ns/prod Service/stopgap.test port/443 pqc-policy/cnsa2")
	if tc.Skipped == nil {
		t.Fatal("expected a skipped policy case")
	}
	if !strings.Contains(tc.Skipped.Message, "Transitional") {
		t.Errorf("skipped message %q does not name the grade", tc.Skipped.Message)
	}
	if !strings.Contains(tc.Skipped.Message, "leaf key is ECDSA-384") {
		t.Errorf("skipped message %q does not carry the reasons", tc.Skipped.Message)
	}
}

func TestWriteJUnit_PQCPolicyUnknownStatus(t *testing.T) {
	suite := writeCases(t, []securityv1alpha1.TLSComplianceReport{
		gradedReport("odd.test", "AlmostCompliant"),
	}, JUnitOptions{})

	tc := findCase(t, suite, "ns/prod Service/odd.test port/443 pqc-policy/cnsa2")
	if tc.Skipped == nil {
		t.Fatal("an unrecognised grade should be skipped, not silently passed")
	}
	if !strings.Contains(tc.Skipped.Message, "AlmostCompliant") {
		t.Errorf("skipped message %q does not name the grade", tc.Skipped.Message)
	}
}

func TestWriteJUnit_NoPolicyResultAddsNoCase(t *testing.T) {
	report := gradedReport("plain.test", string(pqcpolicy.StatusCompliant))
	report.Status.PQCPolicy = nil

	suite := writeCases(t, []securityv1alpha1.TLSComplianceReport{report}, JUnitOptions{})

	if suite.Tests != 1 {
		t.Errorf("Tests = %d, want 1: an ungraded endpoint gets no policy case", suite.Tests)
	}
}

func TestWriteJUnit_ComplianceCaseCarriesPolicyProperty(t *testing.T) {
	suite := writeCases(t, []securityv1alpha1.TLSComplianceReport{
		gradedReport("ok.test", string(pqcpolicy.StatusTransitional)),
	}, JUnitOptions{})

	tc := findCase(t, suite, "ns/prod Service/ok.test port/443")
	for _, p := range tc.Properties {
		if p.Name == "pqcPolicyStatus" {
			if p.Value != string(pqcpolicy.StatusTransitional) {
				t.Errorf("pqcPolicyStatus = %q, want Transitional", p.Value)
			}
			return
		}
	}
	t.Error("compliance case has no pqcPolicyStatus property")
}

func TestWriteJUnit_PolicyCaseNamesAreUnique(t *testing.T) {
	// Two endpoints exposing the same workload-port produce the same base name.
	a := gradedReport("dup.test", string(pqcpolicy.StatusCompliant))
	b := gradedReport("dup.test", string(pqcpolicy.StatusCompliant))

	suite := writeCases(t, []securityv1alpha1.TLSComplianceReport{a, b}, JUnitOptions{})

	seen := map[string]bool{}
	for _, name := range caseNames(suite) {
		if seen[name] {
			t.Errorf("duplicate testcase name %q in %v", name, caseNames(suite))
		}
		seen[name] = true
	}
}

func TestWriteMarkdown_IncludesPQCPolicyColumn(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, []securityv1alpha1.TLSComplianceReport{
		gradedReport("policy.test", string(pqcpolicy.StatusTransitional), "leaf key is ECDSA-384"),
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "| PQC Policy |") {
		t.Errorf("header has no PQC Policy column:\n%s", out)
	}
	// The column carries the grade and the details section carries the reasons.
	if !strings.Contains(out, "| Transitional |") {
		t.Errorf("row has no policy grade:\n%s", out)
	}
	if !strings.Contains(out, "### PQC Policy details") {
		t.Errorf("missing details section:\n%s", out)
	}
	if !strings.Contains(out, "policy.test:443 | cnsa2 | Transitional | leaf key is ECDSA-384") {
		t.Errorf("details row is wrong:\n%s", out)
	}
}

func TestWriteMarkdown_NoDetailsWithoutReasons(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, []securityv1alpha1.TLSComplianceReport{
		gradedReport("clean.test", string(pqcpolicy.StatusCompliant)),
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(buf.String(), "PQC Policy details") {
		t.Errorf("details section printed without reasons:\n%s", buf.String())
	}
}

func TestWriteHTML_IncludesPQCPolicy(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, []securityv1alpha1.TLSComplianceReport{
		gradedReport("bad.test", string(pqcpolicy.StatusNonCompliant), "no ML-KEM"),
		gradedReport("warn.test", string(pqcpolicy.StatusTransitional), "stopgap"),
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"<th>PQC Policy</th>",
		`<span class="pill bad">NonCompliant</span>`,
		`<span class="pill warn">Transitional</span>`,
		"PQC Policy details",
		"bad.test:443",
		"no ML-KEM",
		"warn.test:443",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML output missing %q", want)
		}
	}
}

func TestWriteHTML_NoPolicyDetailsWithoutReasons(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, []securityv1alpha1.TLSComplianceReport{
		gradedReport("clean.test", string(pqcpolicy.StatusCompliant)),
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(buf.String(), "PQC Policy details") {
		t.Error("details table rendered without reasons")
	}
}

func TestPQCPolicyHTMLClass(t *testing.T) {
	tests := []struct {
		status string
		want   string
	}{
		{status: string(pqcpolicy.StatusCompliant), want: "ok"},
		{status: string(pqcpolicy.StatusTransitional), want: "warn"},
		{status: string(pqcpolicy.StatusNonCompliant), want: "bad"},
		// An unrecognised grade must not be styled as a pass.
		{status: "AlmostCompliant", want: "info"},
	}
	for _, tc := range tests {
		t.Run(tc.status, func(t *testing.T) {
			r := gradedReport("x.test", tc.status)
			if got := pqcPolicyHTMLClass(&r); got != tc.want {
				t.Errorf("pqcPolicyHTMLClass(%q) = %q, want %q", tc.status, got, tc.want)
			}
		})
	}

	ungraded := gradedReport("x.test", string(pqcpolicy.StatusCompliant))
	ungraded.Status.PQCPolicy = nil
	if got := pqcPolicyHTMLClass(&ungraded); got != "info" {
		t.Errorf("pqcPolicyHTMLClass(ungraded) = %q, want info", got)
	}
	if got := pqcPolicyStatus(&ungraded); got != "" {
		t.Errorf("pqcPolicyStatus(ungraded) = %q, want empty", got)
	}
}
