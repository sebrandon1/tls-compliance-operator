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
	"errors"
	"testing"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/pqcpolicy"
)

func makePolicyReport(status string) securityv1alpha1.TLSComplianceReport {
	return securityv1alpha1.TLSComplianceReport{
		Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "a.example.com", Port: 443},
		Status: securityv1alpha1.TLSComplianceReportStatus{
			ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			PQCPolicy: &securityv1alpha1.PQCPolicyResult{
				Policy: string(pqcpolicy.PolicyCNSA2),
				Status: status,
			},
		},
	}
}

func TestRequirePQCPolicyFlagRegistered(t *testing.T) {
	cmd := newRootCmd()

	f := cmd.PersistentFlags().Lookup("require-pqc-policy")
	if f == nil {
		t.Fatal("expected persistent flag \"require-pqc-policy\"")
	}
	if f.DefValue != "false" {
		t.Errorf("expected default false, got %s", f.DefValue)
	}

	at := cmd.PersistentFlags().Lookup("allow-transitional")
	if at == nil {
		t.Fatal("expected persistent flag \"allow-transitional\"")
	}
	if at.DefValue != "true" {
		t.Errorf("expected default true, got %s", at.DefValue)
	}
}

func TestCheckExitCode_RequirePQCPolicy(t *testing.T) {
	tests := []struct {
		name              string
		reports           []securityv1alpha1.TLSComplianceReport
		allowTransitional bool
		wantExit          bool
	}{
		{
			name:              "all Compliant passes",
			reports:           []securityv1alpha1.TLSComplianceReport{makePolicyReport(string(pqcpolicy.StatusCompliant))},
			allowTransitional: true,
			wantExit:          false,
		},
		{
			name:              "Transitional passes when allowed",
			reports:           []securityv1alpha1.TLSComplianceReport{makePolicyReport(string(pqcpolicy.StatusTransitional))},
			allowTransitional: true,
			wantExit:          false,
		},
		{
			name:              "Transitional fails when not allowed",
			reports:           []securityv1alpha1.TLSComplianceReport{makePolicyReport(string(pqcpolicy.StatusTransitional))},
			allowTransitional: false,
			wantExit:          true,
		},
		{
			name:              "NonCompliant fails",
			reports:           []securityv1alpha1.TLSComplianceReport{makePolicyReport(string(pqcpolicy.StatusNonCompliant))},
			allowTransitional: true,
			wantExit:          true,
		},
		{
			name: "unscannable endpoints are skipped",
			reports: []securityv1alpha1.TLSComplianceReport{
				{Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusTimeout}},
				{Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusUnreachable}},
			},
			allowTransitional: false,
			wantExit:          false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requirePQCPolicy = true
			allowTransitional = tc.allowTransitional
			t.Cleanup(func() {
				requirePQCPolicy = false
				allowTransitional = true
			})

			err := checkExitCode(tc.reports)

			var ece exitCodeError
			gotExit := errors.As(err, &ece)
			if gotExit != tc.wantExit {
				t.Fatalf("checkExitCode() error = %v, wantExit %v", err, tc.wantExit)
			}
			if gotExit && ece.code != 1 {
				t.Errorf("exit code = %d, want 1", ece.code)
			}
		})
	}
}

func TestCheckExitCode_RequirePQCPolicy_DisabledIgnoresPolicy(t *testing.T) {
	requirePQCPolicy = false

	reports := []securityv1alpha1.TLSComplianceReport{makePolicyReport(string(pqcpolicy.StatusNonCompliant))}
	if err := checkExitCode(reports); err != nil {
		t.Errorf("expected nil error when --require-pqc-policy is off, got %v", err)
	}
}
