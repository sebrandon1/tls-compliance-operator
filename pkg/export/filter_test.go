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
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
)

func testReports() []securityv1alpha1.TLSComplianceReport {
	return []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host:            "svc1.default",
				Port:            443,
				SourceKind:      securityv1alpha1.SourceKindService,
				SourceNamespace: "default",
				SourceName:      "svc1",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host:            "ing1.kube-system",
				Port:            8443,
				SourceKind:      securityv1alpha1.SourceKindIngress,
				SourceNamespace: "kube-system",
				SourceName:      "ing1",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusNonCompliant,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host:            "route1.default",
				Port:            443,
				SourceKind:      securityv1alpha1.SourceKindRoute,
				SourceNamespace: "default",
				SourceName:      "route1",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			},
		},
	}
}

func TestFilterReports_EmptyFilters(t *testing.T) {
	reports := testReports()
	filtered, _ := FilterReports(reports, &FilterOptions{})

	if len(filtered) != len(reports) {
		t.Errorf("expected %d reports, got %d", len(reports), len(filtered))
	}
}

func TestFilterReports_ByLocalhostOnlyStatus(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "10.244.1.5", Port: 8443},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusLocalhostOnly},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "svc.default", Port: 443},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant},
		},
	}

	filtered, err := FilterReports(reports, &FilterOptions{Status: "localhostonly"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(filtered) != 1 || filtered[0].Status.ComplianceStatus != securityv1alpha1.ComplianceStatusLocalhostOnly {
		t.Fatalf("filtered = %+v, want the LocalhostOnly report", filtered)
	}
}

func TestFilterReports_ByNamespace(t *testing.T) {
	reports := testReports()
	filtered, _ := FilterReports(reports, &FilterOptions{Namespace: "default"})

	if len(filtered) != 2 {
		t.Fatalf("expected 2 reports in default namespace, got %d", len(filtered))
	}
	for _, r := range filtered {
		if r.Spec.SourceNamespace != "default" {
			t.Errorf("expected namespace default, got %s", r.Spec.SourceNamespace)
		}
	}
}

func TestFilterReports_ByStatus(t *testing.T) {
	reports := testReports()
	filtered, _ := FilterReports(reports, &FilterOptions{Status: "NonCompliant"})

	if len(filtered) != 1 {
		t.Fatalf("expected 1 NonCompliant report, got %d", len(filtered))
	}
	if filtered[0].Spec.SourceName != "ing1" {
		t.Errorf("expected ing1, got %s", filtered[0].Spec.SourceName)
	}
}

func TestFilterReports_ByStatusCaseInsensitive(t *testing.T) {
	reports := testReports()
	filtered, _ := FilterReports(reports, &FilterOptions{Status: "noncompliant"})

	if len(filtered) != 1 {
		t.Fatalf("expected 1 report, got %d", len(filtered))
	}
}

func TestFilterReports_BySource(t *testing.T) {
	reports := testReports()
	filtered, _ := FilterReports(reports, &FilterOptions{Source: "Service"})

	if len(filtered) != 1 {
		t.Fatalf("expected 1 Service report, got %d", len(filtered))
	}
	if filtered[0].Spec.SourceKind != securityv1alpha1.SourceKindService {
		t.Errorf("expected Service, got %s", filtered[0].Spec.SourceKind)
	}
}

func TestFilterReports_BySourceCaseInsensitive(t *testing.T) {
	reports := testReports()
	filtered, _ := FilterReports(reports, &FilterOptions{Source: "service"})

	if len(filtered) != 1 {
		t.Fatalf("expected 1 report, got %d", len(filtered))
	}
}

func TestFilterReports_CombinedFilters(t *testing.T) {
	reports := testReports()
	filtered, _ := FilterReports(reports, &FilterOptions{
		Namespace: "default",
		Status:    "Compliant",
	})

	if len(filtered) != 2 {
		t.Fatalf("expected 2 compliant reports in default, got %d", len(filtered))
	}
}

func TestFilterReports_CombinedFiltersAllThree(t *testing.T) {
	reports := testReports()
	filtered, _ := FilterReports(reports, &FilterOptions{
		Namespace: "default",
		Status:    "Compliant",
		Source:    "Route",
	})

	if len(filtered) != 1 {
		t.Fatalf("expected 1 report, got %d", len(filtered))
	}
	if filtered[0].Spec.SourceName != "route1" {
		t.Errorf("expected route1, got %s", filtered[0].Spec.SourceName)
	}
}

func TestFilterReports_NoMatch(t *testing.T) {
	reports := testReports()
	filtered, _ := FilterReports(reports, &FilterOptions{Namespace: "nonexistent"})

	if len(filtered) != 0 {
		t.Errorf("expected 0 reports, got %d", len(filtered))
	}
}

func TestFilterReports_NilInput(t *testing.T) {
	filtered, _ := FilterReports(nil, &FilterOptions{Namespace: "default"})

	if len(filtered) != 0 {
		t.Errorf("expected 0 reports, got %d", len(filtered))
	}
}

func TestFilterReports_ByPQCStatus(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "a.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{PQCReadiness: securityv1alpha1.PQCReadinessPQCReady},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "b.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{PQCReadiness: securityv1alpha1.PQCReadinessTLS13Capable},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "c.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{PQCReadiness: securityv1alpha1.PQCReadinessLegacyTLS},
		},
	}

	filtered, _ := FilterReports(reports, &FilterOptions{PQCStatus: "LegacyTLS"})
	if len(filtered) != 1 {
		t.Fatalf("expected 1 LegacyTLS report, got %d", len(filtered))
	}
	if filtered[0].Spec.Host != "c.test" {
		t.Errorf("expected c.test, got %s", filtered[0].Spec.Host)
	}
}

func TestFilterReports_ByPQCStatusCaseInsensitive(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "a.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{PQCReadiness: securityv1alpha1.PQCReadinessPQCReady},
		},
	}

	filtered, _ := FilterReports(reports, &FilterOptions{PQCStatus: "pqcready"})
	if len(filtered) != 1 {
		t.Fatalf("expected 1 report, got %d", len(filtered))
	}
}

func TestFilterReports_ByExpired(t *testing.T) {
	now := time.Now()
	expired := metav1.NewTime(now.Add(-24 * time.Hour))
	valid := metav1.NewTime(now.Add(30 * 24 * time.Hour))

	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "expired.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				CertificateInfo: &securityv1alpha1.CertificateInfo{NotAfter: &expired, IsExpired: true},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "valid.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				CertificateInfo: &securityv1alpha1.CertificateInfo{NotAfter: &valid},
			},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "nocert.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{},
		},
	}

	filtered, _ := FilterReports(reports, &FilterOptions{Expired: true})
	if len(filtered) != 1 {
		t.Fatalf("expected 1 expired report, got %d", len(filtered))
	}
	if filtered[0].Spec.Host != "expired.test" {
		t.Errorf("expected expired.test, got %s", filtered[0].Spec.Host)
	}
}

func TestFilterReports_ByExpiresWithin(t *testing.T) {
	now := time.Now()
	expiring5d := metav1.NewTime(now.Add(5 * 24 * time.Hour))
	expiring60d := metav1.NewTime(now.Add(60 * 24 * time.Hour))
	expired := metav1.NewTime(now.Add(-24 * time.Hour))

	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "soon.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				CertificateInfo: &securityv1alpha1.CertificateInfo{NotAfter: &expiring5d},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "later.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				CertificateInfo: &securityv1alpha1.CertificateInfo{NotAfter: &expiring60d},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "dead.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				CertificateInfo: &securityv1alpha1.CertificateInfo{NotAfter: &expired},
			},
		},
	}

	filtered, _ := FilterReports(reports, &FilterOptions{ExpiresWithin: "30d"})
	if len(filtered) != 1 {
		t.Fatalf("expected 1 report expiring within 30d, got %d", len(filtered))
	}
	if filtered[0].Spec.Host != "soon.test" {
		t.Errorf("expected soon.test, got %s", filtered[0].Spec.Host)
	}
}

func TestFilterReports_CombinedWithPQC(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "a.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService, SourceNamespace: "prod"},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessLegacyTLS,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "b.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService, SourceNamespace: "prod"},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessPQCReady,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "c.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService, SourceNamespace: "dev"},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessLegacyTLS,
			},
		},
	}

	filtered, _ := FilterReports(reports, &FilterOptions{Namespace: "prod", PQCStatus: "LegacyTLS"})
	if len(filtered) != 1 {
		t.Fatalf("expected 1 report, got %d", len(filtered))
	}
	if filtered[0].Spec.Host != "a.test" {
		t.Errorf("expected a.test, got %s", filtered[0].Spec.Host)
	}
}

func TestFilterReports_ByIssuer(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "a.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				CertificateInfo: &securityv1alpha1.CertificateInfo{Issuer: "CN=Let's Encrypt Authority X3,O=Let's Encrypt,C=US"},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "b.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				CertificateInfo: &securityv1alpha1.CertificateInfo{Issuer: "CN=DigiCert Global Root G2,O=DigiCert Inc,C=US"},
			},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "c.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{},
		},
	}

	filtered, _ := FilterReports(reports, &FilterOptions{Issuer: "let's encrypt"})
	if len(filtered) != 1 {
		t.Fatalf("expected 1 report, got %d", len(filtered))
	}
	if filtered[0].Spec.Host != "a.test" {
		t.Errorf("expected a.test, got %s", filtered[0].Spec.Host)
	}
}

func TestFilterReports_BySubject(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "a.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				CertificateInfo: &securityv1alpha1.CertificateInfo{Subject: "CN=api.example.com"},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "b.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				CertificateInfo: &securityv1alpha1.CertificateInfo{Subject: "CN=*.internal.corp"},
			},
		},
	}

	filtered, _ := FilterReports(reports, &FilterOptions{Subject: "example.com"})
	if len(filtered) != 1 {
		t.Fatalf("expected 1 report, got %d", len(filtered))
	}
	if filtered[0].Spec.Host != "a.test" {
		t.Errorf("expected a.test, got %s", filtered[0].Spec.Host)
	}
}

func TestFilterReports_CombinedIssuerAndStatus(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "a.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				CertificateInfo:  &securityv1alpha1.CertificateInfo{Issuer: "CN=Self-Signed"},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "b.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusNonCompliant,
				CertificateInfo:  &securityv1alpha1.CertificateInfo{Issuer: "CN=Self-Signed"},
			},
		},
	}

	filtered, _ := FilterReports(reports, &FilterOptions{Issuer: "self-signed", Status: "NonCompliant"})
	if len(filtered) != 1 {
		t.Fatalf("expected 1 report, got %d", len(filtered))
	}
	if filtered[0].Spec.Host != "b.test" {
		t.Errorf("expected b.test, got %s", filtered[0].Spec.Host)
	}
}

func TestFilterReports_NoCertExcludedByIssuer(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "nocert.test", Port: 443, SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{},
		},
	}

	filtered, _ := FilterReports(reports, &FilterOptions{Issuer: "anything"})
	if len(filtered) != 0 {
		t.Errorf("expected 0 reports for nil cert info, got %d", len(filtered))
	}
}

func TestParseExpiresWithin(t *testing.T) {
	tests := []struct {
		input string
		want  time.Duration
		err   bool
	}{
		{"7d", 7 * 24 * time.Hour, false},
		{"30d", 30 * 24 * time.Hour, false},
		{"90d", 90 * 24 * time.Hour, false},
		{"24h", 24 * time.Hour, false},
		{"", 0, true},
		{"abc", 0, true},
	}

	for _, tt := range tests {
		got, err := ParseExpiresWithin(tt.input)
		if tt.err && err == nil {
			t.Errorf("ParseExpiresWithin(%q): expected error", tt.input)
		}
		if !tt.err && err != nil {
			t.Errorf("ParseExpiresWithin(%q): unexpected error: %v", tt.input, err)
		}
		if !tt.err && got != tt.want {
			t.Errorf("ParseExpiresWithin(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestFilterReports_ByTLSVersion(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "modern.example.com", Port: 443},
			Status: securityv1alpha1.TLSComplianceReportStatus{TLSVersions: securityv1alpha1.TLSVersionSupport{TLS12: true, TLS13: true}},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "legacy.example.com", Port: 443},
			Status: securityv1alpha1.TLSComplianceReportStatus{TLSVersions: securityv1alpha1.TLSVersionSupport{TLS10: true, TLS11: true, TLS12: true}},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "ancient.example.com", Port: 443},
			Status: securityv1alpha1.TLSComplianceReportStatus{TLSVersions: securityv1alpha1.TLSVersionSupport{SSL30: true, TLS10: true}},
		},
	}

	tests := []struct {
		name      string
		version   string
		wantCount int
		wantHost  string
	}{
		{"TLS 1.3", "1.3", 1, "modern.example.com"},
		{"TLS 1.2", "1.2", 2, ""},
		{"TLS 1.0", "1.0", 2, ""},
		{"TLS 1.1", "1.1", 1, "legacy.example.com"},
		{"SSL 3.0", "ssl3.0", 1, "ancient.example.com"},
		{"case insensitive", "TLS1.3", 1, "modern.example.com"},
		{"alias tls1.2", "tls1.2", 2, ""},
		{"alias ssl30", "ssl30", 1, "ancient.example.com"},
		{"alias 3.0", "3.0", 1, "ancient.example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := FilterReports(reports, &FilterOptions{TLSVersion: tt.version})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != tt.wantCount {
				t.Errorf("expected %d reports, got %d", tt.wantCount, len(got))
			}
			if tt.wantHost != "" && len(got) > 0 && got[0].Spec.Host != tt.wantHost {
				t.Errorf("expected host %q, got %q", tt.wantHost, got[0].Spec.Host)
			}
		})
	}
}

func TestFilterReports_ByGrade(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "a.test"}, Status: securityv1alpha1.TLSComplianceReportStatus{OverallCipherGrade: "A"}},
		{Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "b.test"}, Status: securityv1alpha1.TLSComplianceReportStatus{OverallCipherGrade: "B"}},
		{Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "c.test"}, Status: securityv1alpha1.TLSComplianceReportStatus{OverallCipherGrade: "C"}},
		{Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "f.test"}, Status: securityv1alpha1.TLSComplianceReportStatus{OverallCipherGrade: "F"}},
		{Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "empty.test"}, Status: securityv1alpha1.TLSComplianceReportStatus{OverallCipherGrade: ""}},
	}

	tests := []struct {
		name      string
		grade     string
		minGrade  string
		wantCount int
	}{
		{"exact A", "A", "", 1},
		{"exact a (case)", "a", "", 1},
		{"min-grade B", "", "B", 2},
		{"min-grade A", "", "A", 1},
		{"min-grade F", "", "F", 4},
		{"empty grade excluded", "", "A", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := FilterReports(reports, &FilterOptions{Grade: tt.grade, MinGrade: tt.minGrade})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != tt.wantCount {
				t.Errorf("expected %d reports, got %d", tt.wantCount, len(got))
			}
		})
	}
}

func TestFilterReports_InvalidTLSVersion(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{Host: "modern.example.com", Port: 443},
			Status: securityv1alpha1.TLSComplianceReportStatus{TLSVersions: securityv1alpha1.TLSVersionSupport{TLS12: true, TLS13: true}},
		},
	}

	tests := []struct {
		name      string
		version   string
		wantErr   string
		wantCount int
	}{
		{"unknown version", "tls1.9", `invalid tls-version "tls1.9"`, 0},
		{"empty after trim", "   ", `invalid tls-version "   "`, 0},
		{"legacy unknown 2.0", "2.0", `invalid tls-version "2.0"`, 0},
		{"valid alias tls1.3", "tls1.3", "", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := FilterReports(reports, &FilterOptions{TLSVersion: tt.version})
			if tt.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("expected error containing %q, got %q", tt.wantErr, err.Error())
				}
				if !strings.Contains(err.Error(), "must be one of") {
					t.Errorf("expected error to list accepted values, got %q", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != tt.wantCount {
				t.Errorf("expected %d reports, got %d", tt.wantCount, len(got))
			}
		})
	}
}

func TestFilterReports_InvalidGrade(t *testing.T) {
	reports := testReports()

	tests := []struct {
		name     string
		grade    string
		minGrade string
		wantErr  string
	}{
		{"invalid grade", "Z", "", `invalid grade "Z"`},
		{"invalid min-grade", "", "excellent", `invalid min-grade "excellent"`},
		{"invalid grade number", "1", "", `invalid grade "1"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := FilterReports(reports, &FilterOptions{Grade: tt.grade, MinGrade: tt.minGrade})
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

func TestMeetsMinGrade(t *testing.T) {
	tests := []struct {
		actual   string
		min      string
		expected bool
	}{
		{"A", "B", true},
		{"B", "B", true},
		{"C", "B", false},
		{"F", "A", false},
		{"A", "F", true},
		{"", "A", false},
		{"A", "", false},
	}
	for _, tt := range tests {
		got := meetsMinGrade(tt.actual, tt.min)
		if got != tt.expected {
			t.Errorf("meetsMinGrade(%q, %q) = %v, want %v", tt.actual, tt.min, got, tt.expected)
		}
	}
}

func TestFilterReports_ByTrust(t *testing.T) {
	trusted, untrusted := true, false
	reports := []securityv1alpha1.TLSComplianceReport{
		{Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "trusted.example.com"}},
		{Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "untrusted.example.com"}},
		{Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "unknown.example.com"}},
	}
	reports[0].Status.CertificateInfo = &securityv1alpha1.CertificateInfo{Trusted: &trusted}
	reports[1].Status.CertificateInfo = &securityv1alpha1.CertificateInfo{
		Trusted: &untrusted, TrustError: "x509: certificate signed by unknown authority",
	}

	tests := []struct {
		trust string
		want  []string
	}{
		{"trusted", []string{"trusted.example.com"}},
		{"untrusted", []string{"untrusted.example.com"}},
		{"unknown", []string{"unknown.example.com"}},
		{"TRUSTED", []string{"trusted.example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.trust, func(t *testing.T) {
			got, err := FilterReports(reports, &FilterOptions{Trust: tt.trust})
			if err != nil {
				t.Fatalf("FilterReports() error = %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d reports, want %d", len(got), len(tt.want))
			}
			for i := range got {
				if got[i].Spec.Host != tt.want[i] {
					t.Errorf("report[%d].Host = %q, want %q", i, got[i].Spec.Host, tt.want[i])
				}
			}
		})
	}

	if _, err := FilterReports(reports, &FilterOptions{Trust: "maybe"}); err == nil {
		t.Error("expected an error for an invalid --trust value")
	}
}

func policyFilterReports() []securityv1alpha1.TLSComplianceReport {
	mk := func(host, status string) securityv1alpha1.TLSComplianceReport {
		r := securityv1alpha1.TLSComplianceReport{
			Spec: securityv1alpha1.TLSComplianceReportSpec{Host: host, Port: 443},
		}
		if status != "" {
			r.Status.PQCPolicy = &securityv1alpha1.PQCPolicyResult{Policy: "cnsa2", Status: status}
		}
		return r
	}
	return []securityv1alpha1.TLSComplianceReport{
		mk("compliant.test", "Compliant"),
		mk("transitional.test", "Transitional"),
		mk("noncompliant.test", "NonCompliant"),
		mk("ungraded.test", ""),
	}
}

func TestFilterReports_ByPQCPolicyStatus(t *testing.T) {
	reports := policyFilterReports()

	tests := []struct {
		filter string
		want   []string
	}{
		{filter: "Compliant", want: []string{"compliant.test"}},
		{filter: "Transitional", want: []string{"transitional.test"}},
		{filter: "NonCompliant", want: []string{"noncompliant.test"}},
		// Case-insensitive, like the other string filters.
		{filter: "noncompliant", want: []string{"noncompliant.test"}},
	}

	for _, tc := range tests {
		t.Run(tc.filter, func(t *testing.T) {
			got, err := FilterReports(reports, &FilterOptions{PQCPolicyStatus: tc.filter})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d reports, want %d (%v)", len(got), len(tc.want), hosts(got))
			}
			for i, want := range tc.want {
				if got[i].Spec.Host != want {
					t.Errorf("report %d = %q, want %q", i, got[i].Spec.Host, want)
				}
			}
		})
	}
}

func TestFilterReports_ByPQCPolicyStatus_ExcludesUngraded(t *testing.T) {
	// A report with no status.pqcPolicy matches no grade, including Compliant.
	reports := policyFilterReports()
	for _, filter := range []string{"Compliant", "Transitional", "NonCompliant"} {
		got, err := FilterReports(reports, &FilterOptions{PQCPolicyStatus: filter})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for i := range got {
			if got[i].Spec.Host == "ungraded.test" {
				t.Errorf("filter %q matched the ungraded report", filter)
			}
		}
	}
}

func TestFilterReports_ByPQCPolicyStatus_InvalidValue(t *testing.T) {
	_, err := FilterReports(policyFilterReports(), &FilterOptions{PQCPolicyStatus: "Almost"})
	if err == nil {
		t.Fatal("expected an error for an unknown policy status")
	}
	for _, want := range []string{"Almost", "Compliant", "Transitional", "NonCompliant"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func hosts(reports []securityv1alpha1.TLSComplianceReport) []string {
	out := make([]string, 0, len(reports))
	for i := range reports {
		out = append(out, reports[i].Spec.Host)
	}
	return out
}
