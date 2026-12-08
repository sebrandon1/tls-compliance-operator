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
	"strings"
	"testing"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/pqcpolicy"
)

func makePolicyReport(host string, status securityv1alpha1.ComplianceStatus, policy *securityv1alpha1.PQCPolicyResult) securityv1alpha1.TLSComplianceReport {
	return securityv1alpha1.TLSComplianceReport{
		Spec: securityv1alpha1.TLSComplianceReportSpec{Host: host, Port: 443},
		Status: securityv1alpha1.TLSComplianceReportStatus{
			ComplianceStatus: status,
			PQCPolicy:        policy,
		},
	}
}

func cnsa2Result(status string, reasons ...string) *securityv1alpha1.PQCPolicyResult {
	return &securityv1alpha1.PQCPolicyResult{
		Policy:  string(pqcpolicy.PolicyCNSA2),
		Status:  status,
		Reasons: reasons,
	}
}

func TestEvaluatePQCPolicyGate_StatusMatrix(t *testing.T) {
	tests := []struct {
		name         string
		report       securityv1alpha1.TLSComplianceReport
		wantCompl    int
		wantTrans    int
		wantNon      int
		wantSkip     int
		wantPass     bool
		wantNoReason string
	}{
		{
			name:      "Compliant passes",
			report:    makePolicyReport("a", securityv1alpha1.ComplianceStatusCompliant, cnsa2Result(string(pqcpolicy.StatusCompliant))),
			wantCompl: 1,
			wantPass:  true,
		},
		{
			name:      "Transitional passes by default",
			report:    makePolicyReport("a", securityv1alpha1.ComplianceStatusCompliant, cnsa2Result(string(pqcpolicy.StatusTransitional), "classical stopgap certificate")),
			wantTrans: 1,
			wantPass:  true,
		},
		{
			name:         "NonCompliant fails",
			report:       makePolicyReport("a", securityv1alpha1.ComplianceStatusCompliant, cnsa2Result(string(pqcpolicy.StatusNonCompliant), "no ML-KEM")),
			wantNon:      1,
			wantPass:     false,
			wantNoReason: "",
		},
		{
			name:     "unscannable endpoints are skipped",
			report:   makePolicyReport("a", securityv1alpha1.ComplianceStatusTimeout, nil),
			wantSkip: 1,
			wantPass: true,
		},
		{
			name:     "plaintext HTTP is skipped",
			report:   makePolicyReport("a", securityv1alpha1.ComplianceStatusPlaintextHTTP, nil),
			wantSkip: 1,
			wantPass: true,
		},
		{
			name:     "scannable report with no policy result fails",
			report:   makePolicyReport("a", securityv1alpha1.ComplianceStatusCompliant, nil),
			wantNon:  1,
			wantPass: false,
		},
		{
			name:     "unknown policy status fails",
			report:   makePolicyReport("a", securityv1alpha1.ComplianceStatusCompliant, cnsa2Result("Bogus")),
			wantNon:  1,
			wantPass: false,
		},
		{
			name:     "empty policy status fails",
			report:   makePolicyReport("a", securityv1alpha1.ComplianceStatusCompliant, cnsa2Result("")),
			wantNon:  1,
			wantPass: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluatePQCPolicyGate([]securityv1alpha1.TLSComplianceReport{tc.report})
			if got.Compliant != tc.wantCompl || got.Transitional != tc.wantTrans ||
				got.NonCompliant != tc.wantNon || got.Skipped != tc.wantSkip {
				t.Errorf("counts = compliant %d, transitional %d, nonCompliant %d, skipped %d; want %d/%d/%d/%d",
					got.Compliant, got.Transitional, got.NonCompliant, got.Skipped,
					tc.wantCompl, tc.wantTrans, tc.wantNon, tc.wantSkip)
			}
			if got.Passed(true) != tc.wantPass {
				t.Errorf("Passed(allowTransitional=true) = %v, want %v", got.Passed(true), tc.wantPass)
			}
		})
	}
}

func TestEvaluatePQCPolicyGate_TransitionalDependsOnFlag(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		makePolicyReport("a", securityv1alpha1.ComplianceStatusCompliant, cnsa2Result(string(pqcpolicy.StatusTransitional), "stopgap")),
	}

	got := EvaluatePQCPolicyGate(reports)
	if !got.Passed(true) {
		t.Error("expected Transitional to pass with --allow-transitional=true")
	}
	if got.Passed(false) {
		t.Error("expected Transitional to fail with --allow-transitional=false")
	}
}

func TestEvaluatePQCPolicyGate_ReasonsAndSorting(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		makePolicyReport("z", securityv1alpha1.ComplianceStatusCompliant,
			cnsa2Result(string(pqcpolicy.StatusNonCompliant), "no ML-KEM", "TLS 1.2 only")),
		makePolicyReport("a", securityv1alpha1.ComplianceStatusCompliant,
			cnsa2Result(string(pqcpolicy.StatusNonCompliant))),
	}

	got := EvaluatePQCPolicyGate(reports)

	if len(got.NonCompliantReports) != 2 {
		t.Fatalf("expected 2 non-compliant reports, got %v", got.NonCompliantReports)
	}
	if got.NonCompliantReports[0] != "a:443 (no reasons given)" {
		t.Errorf("first report = %q, want sorted %q", got.NonCompliantReports[0], "a:443 (no reasons given)")
	}
	want := "z:443 (no ML-KEM; TLS 1.2 only)"
	if got.NonCompliantReports[1] != want {
		t.Errorf("second report = %q, want %q", got.NonCompliantReports[1], want)
	}
	if got.Policy != string(pqcpolicy.PolicyCNSA2) {
		t.Errorf("Policy = %q, want %q", got.Policy, pqcpolicy.PolicyCNSA2)
	}
}

func TestEvaluatePQCPolicyGate_EmptyInput(t *testing.T) {
	got := EvaluatePQCPolicyGate(nil)
	if !got.Passed(false) {
		t.Error("an empty report set must pass even with --allow-transitional=false")
	}
	if got.Policy != "" {
		t.Errorf("Policy = %q, want empty", got.Policy)
	}
}

func TestWritePQCPolicyGate(t *testing.T) {
	result := PQCPolicyGateResult{
		Policy:              string(pqcpolicy.PolicyCNSA2),
		Compliant:           1,
		Transitional:        1,
		NonCompliant:        1,
		Skipped:             1,
		NonCompliantReports: []string{"c:443 (no ML-KEM)"},
		TransitionalReports: []string{"b:443 (stopgap)"},
		SkippedReports:      []string{"d:443 (Timeout)"},
	}

	var sb strings.Builder
	if err := WritePQCPolicyGate(&sb, &result, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := sb.String()

	for _, want := range []string{
		"PQC Policy Gate (cnsa2)",
		"Compliant:\t1",
		"Transitional:\t1",
		"Non-Compliant:\t1",
		"Skipped:\t1",
		"--allow-transitional=false",
		"c:443 (no ML-KEM)",
		"b:443 (stopgap)",
		"d:443 (Timeout)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}

	// Transitional endpoints are only listed when they fail the gate.
	var allowed strings.Builder
	if err := WritePQCPolicyGate(&allowed, &result, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(allowed.String(), "b:443 (stopgap)") {
		t.Errorf("transitional endpoint listed while allowed:\n%s", allowed.String())
	}
	if strings.Contains(allowed.String(), "--allow-transitional=false") {
		t.Errorf("allow-transitional note printed while allowed:\n%s", allowed.String())
	}
}

func TestWritePQCPolicyGate_NoPolicy(t *testing.T) {
	var sb strings.Builder
	if err := WritePQCPolicyGate(&sb, &PQCPolicyGateResult{}, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(sb.String(), "()") {
		t.Errorf("expected no empty policy name in header:\n%s", sb.String())
	}
}
