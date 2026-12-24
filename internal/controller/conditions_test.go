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

package controller

import (
	"reflect"
	"testing"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
)

func TestUpdateConditionsConditionSetAndOrder(t *testing.T) {
	tests := []struct {
		name                   string
		trust, profile, policy bool
		want                   []string
	}{
		{name: "certificate",
			want: []string{"TLSCompliant", "CertificateValid", "CertificateKeyStrength", "PQCCompliant"},
		},
		{name: "trust check failed", trust: true,
			want: []string{"TLSCompliant", "CertificateValid", "CertificateTrusted", "CertificateKeyStrength", "PQCCompliant"},
		},
		{name: "profile", profile: true,
			want: []string{"TLSCompliant", "CertificateValid", "CertificateKeyStrength", "PQCCompliant", "TLSProfileCompliant"},
		},
		{name: "policy", policy: true,
			want: []string{"TLSCompliant", "CertificateValid", "CertificateKeyStrength", "PQCCompliant", "PQCPolicyCompliant"},
		},
		{name: "all checks", trust: true, profile: true, policy: true,
			want: []string{"TLSCompliant", "CertificateValid", "CertificateTrusted", "CertificateKeyStrength", "PQCCompliant", "PQCPolicyCompliant", "TLSProfileCompliant"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &EndpointReconciler{}
			cr := &securityv1alpha1.TLSComplianceReport{}
			cert := &tlscheck.CertificateDetails{DaysUntilExpiry: 30}
			result := &tlscheck.TLSCheckResult{Certificate: cert}

			if tc.trust {
				trusted := false
				cert.Trusted = &trusted
			}
			if tc.policy {
				cr.Status.PQCPolicy = &securityv1alpha1.PQCPolicyResult{Status: "Compliant"}
			}
			if tc.profile {
				r.ProfileFetcher = profileFetcherForTest(t)
			}

			r.updateConditions(cr, securityv1alpha1.ComplianceStatusCompliant, result)
			assertConditionTypes(t, cr, tc.want)
		})
	}

	t.Run("unreachable", func(t *testing.T) {
		r := &EndpointReconciler{}
		cr := &securityv1alpha1.TLSComplianceReport{}
		r.updateConditions(cr, securityv1alpha1.ComplianceStatusUnreachable, &tlscheck.TLSCheckResult{})
		assertConditionTypes(t, cr, []string{"TLSCompliant", "CertificateKeyStrength", "PQCCompliant"})
	})
}

// Only CertificateValid and CertificateTrusted depend on a certificate.
// CertificateKeyStrength is emitted even when the strength is unknown.
func TestUpdateConditionsNoCertificateConditionsWithoutCertificate(t *testing.T) {
	r := &EndpointReconciler{ProfileFetcher: profileFetcherForTest(t)}
	cr := &securityv1alpha1.TLSComplianceReport{}
	r.updateConditions(cr, securityv1alpha1.ComplianceStatusLocalhostOnly, &tlscheck.TLSCheckResult{})
	assertConditionTypes(t, cr, []string{"TLSCompliant", "CertificateKeyStrength", "PQCCompliant", "TLSProfileCompliant"})
}

func assertConditionTypes(t *testing.T, cr *securityv1alpha1.TLSComplianceReport, want []string) {
	t.Helper()
	got := make([]string, 0, len(cr.Status.Conditions))
	for _, c := range cr.Status.Conditions {
		got = append(got, c.Type)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("condition types:\n got %v\nwant %v", got, want)
	}
}
