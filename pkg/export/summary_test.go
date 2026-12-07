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
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
)

func TestComputeSummary_Empty(t *testing.T) {
	s := ComputeSummary(nil, time.Now())

	if s.Total != 0 {
		t.Errorf("expected Total 0, got %d", s.Total)
	}
	if s.TLSCapable != 0 {
		t.Errorf("expected TLSCapable 0, got %d", s.TLSCapable)
	}
	if s.CompliancePercent != 0 {
		t.Errorf("expected CompliancePercent 0, got %f", s.CompliancePercent)
	}
}

func TestComputeSummary_AllCompliant(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				SourceKind: securityv1alpha1.SourceKindService,
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				SourceKind: securityv1alpha1.SourceKindService,
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			},
		},
	}

	s := ComputeSummary(reports, time.Now())

	if s.Total != 2 {
		t.Errorf("expected Total 2, got %d", s.Total)
	}
	if s.TLSCapable != 2 {
		t.Errorf("expected TLSCapable 2, got %d", s.TLSCapable)
	}
	if s.CompliancePercent != 100 {
		t.Errorf("expected 100%% compliance, got %f", s.CompliancePercent)
	}
	if s.ByStatus[securityv1alpha1.ComplianceStatusCompliant] != 2 {
		t.Errorf("expected 2 compliant, got %d", s.ByStatus[securityv1alpha1.ComplianceStatusCompliant])
	}
	if s.BySourceKind[securityv1alpha1.SourceKindService] != 2 {
		t.Errorf("expected 2 services, got %d", s.BySourceKind[securityv1alpha1.SourceKindService])
	}
}

func TestComputeSummary_MixedStatuses(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				SourceKind: securityv1alpha1.SourceKindService,
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				SourceKind: securityv1alpha1.SourceKindIngress,
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusNonCompliant,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				SourceKind: securityv1alpha1.SourceKindRoute,
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusUnreachable,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				SourceKind: securityv1alpha1.SourceKindService,
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			},
		},
	}

	s := ComputeSummary(reports, time.Now())

	if s.Total != 4 {
		t.Errorf("expected Total 4, got %d", s.Total)
	}
	if s.TLSCapable != 3 {
		t.Errorf("expected TLSCapable 3, got %d", s.TLSCapable)
	}
	expected := float64(2) / float64(3) * 100
	if math.Abs(s.CompliancePercent-expected) > 0.01 {
		t.Errorf("expected ~%.2f%% compliance, got %f", expected, s.CompliancePercent)
	}
	if s.ByStatus[securityv1alpha1.ComplianceStatusCompliant] != 2 {
		t.Errorf("expected 2 compliant, got %d", s.ByStatus[securityv1alpha1.ComplianceStatusCompliant])
	}
	if s.ByStatus[securityv1alpha1.ComplianceStatusNonCompliant] != 1 {
		t.Errorf("expected 1 non-compliant, got %d", s.ByStatus[securityv1alpha1.ComplianceStatusNonCompliant])
	}
	if s.BySourceKind[securityv1alpha1.SourceKindService] != 2 {
		t.Errorf("expected 2 services, got %d", s.BySourceKind[securityv1alpha1.SourceKindService])
	}
	if s.BySourceKind[securityv1alpha1.SourceKindIngress] != 1 {
		t.Errorf("expected 1 ingress, got %d", s.BySourceKind[securityv1alpha1.SourceKindIngress])
	}
}

func TestComputeSummary_LocalhostOnlyIsNotTLSCapable(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			},
		},
		{
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusLocalhostOnly,
			},
		},
	}

	s := ComputeSummary(reports, time.Now())

	if s.Total != 2 {
		t.Errorf("Total = %d, want 2", s.Total)
	}
	if s.TLSCapable != 1 {
		t.Errorf("TLSCapable = %d, want 1 (localhost-only has no handshake)", s.TLSCapable)
	}
	if s.CompliancePercent != 100 {
		t.Errorf("CompliancePercent = %f, want 100", s.CompliancePercent)
	}
	if s.ByStatus[securityv1alpha1.ComplianceStatusLocalhostOnly] != 1 {
		t.Errorf("ByStatus[LocalhostOnly] = %d, want 1", s.ByStatus[securityv1alpha1.ComplianceStatusLocalhostOnly])
	}
}

// A report whose latest check failed keeps stale probe fields from its last
// successful scan; it must not inflate ratios over TLS-capable endpoints (#753).
func TestComputeSummary_StaleFieldsOnFailedReportExcludedFromRatios(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				ForwardSecrecy:   true,
				MLKEMSupported:   true,
				PQCReadiness:     securityv1alpha1.PQCReadinessPQCReady,
			},
		},
		{
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusTimeout,
				ForwardSecrecy:   true,
				MLKEMSupported:   true,
				PQCReadiness:     securityv1alpha1.PQCReadinessPQCFull,
			},
		},
	}

	s := ComputeSummary(reports, time.Now())

	if s.TLSCapable != 1 {
		t.Fatalf("TLSCapable = %d, want 1", s.TLSCapable)
	}
	if s.ForwardSecrecyCount != 1 || s.ForwardSecrecyPercent != 100 {
		t.Errorf("ForwardSecrecy = %d (%.1f%%), want 1 (100%%)", s.ForwardSecrecyCount, s.ForwardSecrecyPercent)
	}
	if s.MLKEMProbeCount != 1 {
		t.Errorf("MLKEMProbeCount = %d, want 1", s.MLKEMProbeCount)
	}
	if s.PQCReadyPercent != 100 {
		t.Errorf("PQCReadyPercent = %.1f, want 100", s.PQCReadyPercent)
	}
	// The readiness breakdown still reports every endpoint's last known level.
	if s.ByPQCReadiness[securityv1alpha1.PQCReadinessPQCFull] != 1 {
		t.Errorf("ByPQCReadiness[PQCFull] = %d, want 1", s.ByPQCReadiness[securityv1alpha1.PQCReadinessPQCFull])
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("WriteSummary: %v", err)
	}
	if !strings.Contains(buf.String(), "1/1 (100.0%)") {
		t.Errorf("summary output missing forward secrecy 1/1 (100.0%%):\n%s", buf.String())
	}
}

func TestComputeSummary_CertExpiry(t *testing.T) {
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)

	expired := metav1.NewTime(now.Add(-24 * time.Hour))           // yesterday
	expiring3d := metav1.NewTime(now.Add(3 * 24 * time.Hour))     // 3 days
	expiring20d := metav1.NewTime(now.Add(20 * 24 * time.Hour))   // 20 days
	expiring60d := metav1.NewTime(now.Add(60 * 24 * time.Hour))   // 60 days
	expiring120d := metav1.NewTime(now.Add(120 * 24 * time.Hour)) // 120 days (not in any bucket)

	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				CertificateInfo:  &securityv1alpha1.CertificateInfo{NotAfter: &expired},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				CertificateInfo:  &securityv1alpha1.CertificateInfo{NotAfter: &expiring3d},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				CertificateInfo:  &securityv1alpha1.CertificateInfo{NotAfter: &expiring20d},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				CertificateInfo:  &securityv1alpha1.CertificateInfo{NotAfter: &expiring60d},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				CertificateInfo:  &securityv1alpha1.CertificateInfo{NotAfter: &expiring120d},
			},
		},
	}

	s := ComputeSummary(reports, now)

	if s.CertExpired != 1 {
		t.Errorf("expected 1 expired cert, got %d", s.CertExpired)
	}
	if s.CertExpiring7d != 1 {
		t.Errorf("expected 1 cert expiring < 7d, got %d", s.CertExpiring7d)
	}
	if s.CertExpiring30d != 1 {
		t.Errorf("expected 1 cert expiring < 30d, got %d", s.CertExpiring30d)
	}
	if s.CertExpiring90d != 1 {
		t.Errorf("expected 1 cert expiring < 90d, got %d", s.CertExpiring90d)
	}
}

func TestComputeSummary_NoCertInfo(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusNoTLS,
			},
		},
	}

	s := ComputeSummary(reports, time.Now())

	if s.CertExpired != 0 || s.CertExpiring7d != 0 || s.CertExpiring30d != 0 || s.CertExpiring90d != 0 {
		t.Error("expected no cert expiry counts for reports without cert info")
	}
}

func TestComputeSummary_PQCReadiness(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessPQCReady,
				MLKEMSupported:   true,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessTLS13Capable,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessLegacyTLS,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusNoTLS,
				PQCReadiness:     securityv1alpha1.PQCReadinessNoPQC,
			},
		},
	}

	s := ComputeSummary(reports, time.Now())

	if s.ByPQCReadiness[securityv1alpha1.PQCReadinessPQCReady] != 1 {
		t.Errorf("expected 1 PQCReady, got %d", s.ByPQCReadiness[securityv1alpha1.PQCReadinessPQCReady])
	}
	if s.ByPQCReadiness[securityv1alpha1.PQCReadinessTLS13Capable] != 1 {
		t.Errorf("expected 1 TLS13Capable, got %d", s.ByPQCReadiness[securityv1alpha1.PQCReadinessTLS13Capable])
	}
	if s.ByPQCReadiness[securityv1alpha1.PQCReadinessLegacyTLS] != 1 {
		t.Errorf("expected 1 LegacyTLS, got %d", s.ByPQCReadiness[securityv1alpha1.PQCReadinessLegacyTLS])
	}
	if s.ByPQCReadiness[securityv1alpha1.PQCReadinessNoPQC] != 1 {
		t.Errorf("expected 1 NoPQC, got %d", s.ByPQCReadiness[securityv1alpha1.PQCReadinessNoPQC])
	}
	expectedPQC := float64(1) / float64(3) * 100
	if math.Abs(s.PQCReadyPercent-expectedPQC) > 0.01 {
		t.Errorf("expected ~%.2f%% PQC ready, got %f", expectedPQC, s.PQCReadyPercent)
	}
	if s.MLKEMProbeCount != 1 {
		t.Errorf("expected 1 MLKEM probe count, got %d", s.MLKEMProbeCount)
	}
}

func TestWriteSummary_Output(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindIngress},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusNonCompliant,
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Total Endpoints:") {
		t.Error("expected output to contain 'Total Endpoints:'")
	}
	if !strings.Contains(output, "TLS-Capable Endpoints:") {
		t.Error("expected output to contain 'TLS-Capable Endpoints:'")
	}
	if !strings.Contains(output, "Compliance Rate:") {
		t.Error("expected output to contain 'Compliance Rate:'")
	}
	if !strings.Contains(output, "Compliant:") {
		t.Error("expected output to contain 'Compliant:'")
	}
	if !strings.Contains(output, "NonCompliant:") {
		t.Error("expected output to contain 'NonCompliant:'")
	}
	if !strings.Contains(output, "Service:") {
		t.Error("expected output to contain 'Service:'")
	}
	if !strings.Contains(output, "Ingress:") {
		t.Error("expected output to contain 'Ingress:'")
	}
}

func TestWriteSummary_PQCSection(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessPQCReady,
				MLKEMSupported:   true,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessTLS13Capable,
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Post-Quantum Cryptography Readiness") {
		t.Error("expected output to contain PQC readiness section")
	}
	if !strings.Contains(output, "PQC Ready Rate:") {
		t.Error("expected output to contain 'PQC Ready Rate:'")
	}
	if !strings.Contains(output, "PQCReady:") {
		t.Error("expected output to contain 'PQCReady:'")
	}
	if !strings.Contains(output, "TLS13Capable:") {
		t.Error("expected output to contain 'TLS13Capable:'")
	}
	if !strings.Contains(output, "ML-KEM Supported (active probe):") {
		t.Error("expected output to contain 'ML-KEM Supported (active probe):'")
	}
}

func TestWriteSummary_Empty(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSummary(&buf, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Total Endpoints:") {
		t.Error("expected output to contain 'Total Endpoints:'")
	}
	if !strings.Contains(output, "TLS-Capable Endpoints:") {
		t.Error("expected output to contain 'TLS-Capable Endpoints:'")
	}
	if !strings.Contains(output, "0.0%") {
		t.Error("expected 0.0% compliance rate")
	}
}

func TestComputeSummary_CertExpiryBoundaries(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	makeReport := func(daysFromNow int) securityv1alpha1.TLSComplianceReport {
		expiry := metav1.NewTime(now.AddDate(0, 0, daysFromNow))
		return securityv1alpha1.TLSComplianceReport{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host:       "test.example",
				Port:       443,
				SourceKind: securityv1alpha1.SourceKindService,
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				CertificateInfo: &securityv1alpha1.CertificateInfo{
					NotAfter: &expiry,
				},
			},
		}
	}

	tests := []struct {
		name            string
		daysFromNow     int
		wantExpired     int
		wantExpiring7d  int
		wantExpiring30d int
		wantExpiring90d int
	}{
		{"expired yesterday", -1, 1, 0, 0, 0},
		{"expires today", 0, 0, 1, 0, 0},
		{"expires in 1 day", 1, 0, 1, 0, 0},
		{"expires in 6 days", 6, 0, 1, 0, 0},
		{"expires in 8 days", 8, 0, 0, 1, 0},
		{"expires in 29 days", 29, 0, 0, 1, 0},
		{"expires in 31 days", 31, 0, 0, 0, 1},
		{"expires in 89 days", 89, 0, 0, 0, 1},
		{"expires in 91 days", 91, 0, 0, 0, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reports := []securityv1alpha1.TLSComplianceReport{makeReport(tt.daysFromNow)}
			summary := ComputeSummary(reports, now)

			if summary.CertExpired != tt.wantExpired {
				t.Errorf("CertExpired: got %d, want %d", summary.CertExpired, tt.wantExpired)
			}
			if summary.CertExpiring7d != tt.wantExpiring7d {
				t.Errorf("CertExpiring7d: got %d, want %d", summary.CertExpiring7d, tt.wantExpiring7d)
			}
			if summary.CertExpiring30d != tt.wantExpiring30d {
				t.Errorf("CertExpiring30d: got %d, want %d", summary.CertExpiring30d, tt.wantExpiring30d)
			}
			if summary.CertExpiring90d != tt.wantExpiring90d {
				t.Errorf("CertExpiring90d: got %d, want %d", summary.CertExpiring90d, tt.wantExpiring90d)
			}
		})
	}
}

func TestComputeSummary_FIPSDetected(t *testing.T) {
	now := time.Now()
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessTLS13Capable,
				FIPSDetected:     true,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessTLS13Capable,
				FIPSDetected:     true,
			},
		},
	}

	s := ComputeSummary(reports, now)
	if !s.FIPSDetected {
		t.Error("expected FIPSDetected to be true")
	}
}

func TestComputeSummary_FIPSNotDetected(t *testing.T) {
	now := time.Now()
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessPQCReady,
			},
		},
	}

	s := ComputeSummary(reports, now)
	if s.FIPSDetected {
		t.Error("expected FIPSDetected to be false")
	}
}

func TestWriteSummary_FIPSLine(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessTLS13Capable,
				FIPSDetected:     true,
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "FIPS Mode:") {
		t.Error("expected output to contain 'FIPS Mode:'")
	}
	if !strings.Contains(output, "ML-KEM key exchange unavailable") {
		t.Error("expected output to contain 'ML-KEM key exchange unavailable'")
	}
}

func TestWriteSummary_NoFIPSLine(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessPQCReady,
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if strings.Contains(output, "FIPS Mode:") {
		t.Error("expected output to NOT contain 'FIPS Mode:' when FIPS is not detected")
	}
}

func TestComputeSummary_FIPSMixedReports(t *testing.T) {
	now := time.Now()
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessTLS13Capable,
				FIPSDetected:     false,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessTLS13Capable,
				FIPSDetected:     true,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				PQCReadiness:     securityv1alpha1.PQCReadinessTLS13Capable,
				FIPSDetected:     false,
			},
		},
	}

	s := ComputeSummary(reports, now)
	if !s.FIPSDetected {
		t.Error("expected FIPSDetected to be true when at least one report has FIPSDetected=true")
	}
}

func TestComputeSummary_TLSAdherence(t *testing.T) {
	now := time.Now()
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				TLSAdherence:     "StrictAllComponents",
			},
		},
	}

	s := ComputeSummary(reports, now)
	if s.TLSAdherence != "StrictAllComponents" {
		t.Errorf("expected TLSAdherence=StrictAllComponents, got %q", s.TLSAdherence)
	}
}

func TestComputeSummary_TLSProfileSource(t *testing.T) {
	now := time.Now()
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				TLSProfileSource: "Override",
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				TLSProfileSource: "Cluster",
			},
		},
	}

	s := ComputeSummary(reports, now)
	if s.TLSProfileSource != "Override" {
		t.Errorf("expected first non-empty TLSProfileSource=Override, got %q", s.TLSProfileSource)
	}
}

func TestWriteSummary_TLSProfileSource(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host:       "example.com",
				Port:       443,
				SourceKind: securityv1alpha1.SourceKindService,
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				TLSProfileSource: "Override",
			},
		},
	}

	var sb strings.Builder
	if err := WriteSummary(&sb, reports); err != nil {
		t.Fatalf("WriteSummary() error = %v", err)
	}

	out := sb.String()
	if !strings.Contains(out, "Profile Source:") || !strings.Contains(out, "Override") {
		t.Errorf("summary missing profile source:\n%s", out)
	}
}

func TestComputeSummary_TLSAdherenceEmpty(t *testing.T) {
	now := time.Now()
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			},
		},
	}

	s := ComputeSummary(reports, now)
	if s.TLSAdherence != "" {
		t.Errorf("expected empty TLSAdherence, got %q", s.TLSAdherence)
	}
}

func TestWriteSummary_TLSAdherenceLine(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				TLSAdherence:     "StrictAllComponents",
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "TLS Security Profile") {
		t.Error("expected output to contain 'TLS Security Profile' section")
	}
	if !strings.Contains(output, "TLS Adherence:") {
		t.Error("expected output to contain 'TLS Adherence:'")
	}
	if !strings.Contains(output, "StrictAllComponents") {
		t.Error("expected output to contain 'StrictAllComponents'")
	}
}

func TestWriteSummary_NoAdherenceLine(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if strings.Contains(output, "TLS Security Profile") {
		t.Error("expected output to NOT contain 'TLS Security Profile' when adherence is empty")
	}
}

func TestComputeSummary_GatewayAPISourceKinds(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindHTTPRoute},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant}},
		{Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindTLSRoute},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant}},
		{Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindGRPCRoute},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant}},
		{Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindGateway},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusNonCompliant}},
	}

	s := ComputeSummary(reports, time.Now())
	if s.BySourceKind[securityv1alpha1.SourceKindHTTPRoute] != 1 {
		t.Errorf("expected 1 HTTPRoute, got %d", s.BySourceKind[securityv1alpha1.SourceKindHTTPRoute])
	}
	if s.BySourceKind[securityv1alpha1.SourceKindTLSRoute] != 1 {
		t.Errorf("expected 1 TLSRoute, got %d", s.BySourceKind[securityv1alpha1.SourceKindTLSRoute])
	}
	if s.BySourceKind[securityv1alpha1.SourceKindGRPCRoute] != 1 {
		t.Errorf("expected 1 GRPCRoute, got %d", s.BySourceKind[securityv1alpha1.SourceKindGRPCRoute])
	}
	if s.BySourceKind[securityv1alpha1.SourceKindGateway] != 1 {
		t.Errorf("expected 1 Gateway, got %d", s.BySourceKind[securityv1alpha1.SourceKindGateway])
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	output := buf.String()
	for _, kind := range []string{"HTTPRoute:", "TLSRoute:", "GRPCRoute:", "Gateway:"} {
		if !strings.Contains(output, kind) {
			t.Errorf("expected output to contain %q", kind)
		}
	}
}

func TestComputeSummary_AllNonTLS(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusNoTLS},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusPlaintextHTTP},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusClosed},
		},
	}

	s := ComputeSummary(reports, time.Now())
	if s.Total != 3 {
		t.Errorf("expected Total 3, got %d", s.Total)
	}
	if s.TLSCapable != 0 {
		t.Errorf("expected TLSCapable 0, got %d", s.TLSCapable)
	}
	if s.CompliancePercent != 0 {
		t.Errorf("expected 0%% compliance, got %f", s.CompliancePercent)
	}
	if s.ForwardSecrecyPercent != 0 {
		t.Errorf("expected 0%% forward secrecy, got %f", s.ForwardSecrecyPercent)
	}
	if s.PQCReadyPercent != 0 {
		t.Errorf("expected 0%% PQC ready, got %f", s.PQCReadyPercent)
	}
}

func TestWriteSummary_AllNonTLS_SuppressesForwardSecrecy(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusNoTLS},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusClosed},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Total Endpoints:") {
		t.Error("expected output to contain 'Total Endpoints:'")
	}
	if strings.Contains(output, "Forward Secrecy:") {
		t.Error("expected output to NOT contain 'Forward Secrecy:' when no TLS-capable endpoints exist")
	}
}

func TestComputeSummary_TLSCapableMix(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
				ForwardSecrecy:   true,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusNonCompliant,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusWarning,
				ForwardSecrecy:   true,
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusMutualTLSRequired,
			},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusNoTLS},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusTimeout},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusPending},
		},
	}

	s := ComputeSummary(reports, time.Now())
	if s.Total != 7 {
		t.Errorf("expected Total 7, got %d", s.Total)
	}
	if s.TLSCapable != 4 {
		t.Errorf("expected TLSCapable 4, got %d", s.TLSCapable)
	}
	if s.CompliancePercent != 25 {
		t.Errorf("expected 25%% compliance, got %f", s.CompliancePercent)
	}
	if s.ForwardSecrecyPercent != 50 {
		t.Errorf("expected 50%% forward secrecy, got %f", s.ForwardSecrecyPercent)
	}
}

func TestComputeSummary_GradeDistribution(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant, OverallCipherGrade: "A"},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant, OverallCipherGrade: "A"},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusWarning, OverallCipherGrade: "B"},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusNonCompliant, OverallCipherGrade: "F"},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusNoTLS},
		},
	}

	s := ComputeSummary(reports, time.Now())

	if s.ByGrade["A"] != 2 {
		t.Errorf("expected 2 grade A, got %d", s.ByGrade["A"])
	}
	if s.ByGrade["B"] != 1 {
		t.Errorf("expected 1 grade B, got %d", s.ByGrade["B"])
	}
	if s.ByGrade["F"] != 1 {
		t.Errorf("expected 1 grade F, got %d", s.ByGrade["F"])
	}
	if s.ByGrade["C"] != 0 {
		t.Errorf("expected 0 grade C, got %d", s.ByGrade["C"])
	}
	if s.ByGrade["D"] != 0 {
		t.Errorf("expected 0 grade D, got %d", s.ByGrade["D"])
	}
}

func TestComputeSummary_GradeDistribution_NoGrades(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusNoTLS},
		},
	}

	s := ComputeSummary(reports, time.Now())
	if len(s.ByGrade) != 0 {
		t.Errorf("expected empty grade map, got %v", s.ByGrade)
	}
}

func TestWriteSummary_GradeDistribution(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant, OverallCipherGrade: "A"},
		},
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusNonCompliant, OverallCipherGrade: "D"},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Cipher Grade Distribution") {
		t.Error("expected Cipher Grade Distribution section header")
	}
	if !strings.Contains(output, "A:") || !strings.Contains(output, "D:") {
		t.Error("expected grade lines for A and D")
	}
}

func TestWriteSummary_NoGradeSection(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusNoTLS},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if strings.Contains(buf.String(), "Cipher Grade Distribution") {
		t.Error("expected no grade section when no grades are present")
	}
}

func boolPtr(v bool) *bool { return &v }

func TestComputeSummary_TLSVersionsNamespacesHostnameAndOffenders(t *testing.T) {
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	soon := metav1.NewTime(now.Add(2 * 24 * time.Hour))
	later := metav1.NewTime(now.Add(40 * 24 * time.Hour))
	far := metav1.NewTime(now.Add(200 * 24 * time.Hour))

	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host: "legacy.example", Port: 443, SourceKind: securityv1alpha1.SourceKindService, SourceNamespace: "prod",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus:   securityv1alpha1.ComplianceStatusNonCompliant,
				OverallCipherGrade: "F",
				TLSVersions:        securityv1alpha1.TLSVersionSupport{SSL30: true, TLS10: true, TLS11: true, TLS12: true},
				CertificateInfo:    &securityv1alpha1.CertificateInfo{NotAfter: &soon, HostnameMatch: boolPtr(false)},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host: "ok.example", Port: 443, SourceKind: securityv1alpha1.SourceKindIngress, SourceNamespace: "prod",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus:   securityv1alpha1.ComplianceStatusCompliant,
				OverallCipherGrade: "A",
				TLSVersions:        securityv1alpha1.TLSVersionSupport{TLS12: true, TLS13: true},
				CertificateInfo:    &securityv1alpha1.CertificateInfo{NotAfter: &far, HostnameMatch: boolPtr(true)},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host: "warn.example", Port: 8443, SourceKind: securityv1alpha1.SourceKindRoute, SourceNamespace: "dev",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus:   securityv1alpha1.ComplianceStatusWarning,
				OverallCipherGrade: "C",
				TLSVersions:        securityv1alpha1.TLSVersionSupport{TLS12: true},
				CertificateInfo:    &securityv1alpha1.CertificateInfo{NotAfter: &later},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host: "plain.example", Port: 80, SourceKind: securityv1alpha1.SourceKindService, SourceNamespace: "dev",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus: securityv1alpha1.ComplianceStatusNoTLS,
			},
		},
	}

	s := ComputeSummary(reports, now)

	if s.ByTLSVersion["SSL 3.0"] != 1 {
		t.Errorf("SSL 3.0: got %d, want 1", s.ByTLSVersion["SSL 3.0"])
	}
	if s.ByTLSVersion["TLS 1.0"] != 1 {
		t.Errorf("TLS 1.0: got %d, want 1", s.ByTLSVersion["TLS 1.0"])
	}
	if s.ByTLSVersion["TLS 1.1"] != 1 {
		t.Errorf("TLS 1.1: got %d, want 1", s.ByTLSVersion["TLS 1.1"])
	}
	if s.ByTLSVersion["TLS 1.2"] != 3 {
		t.Errorf("TLS 1.2: got %d, want 3", s.ByTLSVersion["TLS 1.2"])
	}
	if s.ByTLSVersion["TLS 1.3"] != 1 {
		t.Errorf("TLS 1.3: got %d, want 1", s.ByTLSVersion["TLS 1.3"])
	}
	if s.ByNamespace["prod"] != 2 {
		t.Errorf("prod namespace: got %d, want 2", s.ByNamespace["prod"])
	}
	if s.ByNamespace["dev"] != 2 {
		t.Errorf("dev namespace: got %d, want 2", s.ByNamespace["dev"])
	}
	if s.HostnameMatch != 1 {
		t.Errorf("HostnameMatch: got %d, want 1", s.HostnameMatch)
	}
	if s.HostnameMismatch != 1 {
		t.Errorf("HostnameMismatch: got %d, want 1", s.HostnameMismatch)
	}
	if s.HostnameUnknown != 1 {
		t.Errorf("HostnameUnknown: got %d, want 1", s.HostnameUnknown)
	}
	if len(s.WorstGrades) != 2 {
		t.Fatalf("WorstGrades: got %d, want 2", len(s.WorstGrades))
	}
	if s.WorstGrades[0].Grade != "F" || s.WorstGrades[0].Host != "legacy.example" {
		t.Errorf("expected worst grade F on legacy.example, got %+v", s.WorstGrades[0])
	}
	if s.WorstGrades[1].Grade != "C" {
		t.Errorf("expected second worst grade C, got %s", s.WorstGrades[1].Grade)
	}
	if len(s.SoonestExpiry) != 3 {
		t.Fatalf("SoonestExpiry: got %d, want 3", len(s.SoonestExpiry))
	}
	if s.SoonestExpiry[0].Host != "legacy.example" {
		t.Errorf("expected soonest expiry on legacy.example, got %s", s.SoonestExpiry[0].Host)
	}
}

func TestComputeSummary_TopOffendersLimitAndEmpty(t *testing.T) {
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	reports := make([]securityv1alpha1.TLSComplianceReport, 0, 8)
	for i := range 8 {
		expiry := metav1.NewTime(now.Add(time.Duration(i+1) * 24 * time.Hour))
		reports = append(reports, securityv1alpha1.TLSComplianceReport{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host:            fmt.Sprintf("host-%d.example", i),
				Port:            443,
				SourceNamespace: "ns",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				OverallCipherGrade: "F",
				CertificateInfo:    &securityv1alpha1.CertificateInfo{NotAfter: &expiry},
			},
		})
	}

	s := ComputeSummary(reports, now)
	if len(s.WorstGrades) != topOffenderLimit {
		t.Errorf("WorstGrades len: got %d, want %d", len(s.WorstGrades), topOffenderLimit)
	}
	if len(s.SoonestExpiry) != topOffenderLimit {
		t.Errorf("SoonestExpiry len: got %d, want %d", len(s.SoonestExpiry), topOffenderLimit)
	}
	if s.SoonestExpiry[0].Host != "host-0.example" {
		t.Errorf("expected soonest host-0.example, got %s", s.SoonestExpiry[0].Host)
	}

	empty := ComputeSummary(nil, now)
	if len(empty.WorstGrades) != 0 || len(empty.SoonestExpiry) != 0 {
		t.Error("expected no offenders for empty input")
	}
	if empty.HostnameMatch != 0 || empty.HostnameMismatch != 0 || empty.HostnameUnknown != 0 {
		t.Error("expected zero hostname stats for empty input")
	}
}

func TestWriteSummary_NewSections(t *testing.T) {
	now := time.Now()
	soon := metav1.NewTime(now.Add(3 * 24 * time.Hour))
	matchFalse := false
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host: "bad.example", Port: 443, SourceKind: securityv1alpha1.SourceKindService, SourceNamespace: "prod",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus:   securityv1alpha1.ComplianceStatusNonCompliant,
				OverallCipherGrade: "D",
				TLSVersions:        securityv1alpha1.TLSVersionSupport{TLS10: true, TLS12: true},
				CertificateInfo:    &securityv1alpha1.CertificateInfo{NotAfter: &soon, HostnameMatch: &matchFalse},
			},
		},
		{
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host: "ok.example", Port: 443, SourceKind: securityv1alpha1.SourceKindService, SourceNamespace: "dev",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus:   securityv1alpha1.ComplianceStatusCompliant,
				OverallCipherGrade: "A",
				TLSVersions:        securityv1alpha1.TLSVersionSupport{TLS13: true},
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	output := buf.String()
	for _, want := range []string{
		"TLS Version Support",
		"TLS 1.0:",
		"TLS 1.2:",
		"TLS 1.3:",
		"Namespace Breakdown",
		"prod:",
		"dev:",
		"Hostname Match",
		"Mismatch:",
		"Top Offenders",
		"Worst cipher grades:",
		"Soonest cert expiry:",
		"bad.example:443",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("expected output to contain %q", want)
		}
	}
}

func TestWriteSummary_OmitsEmptyNewSections(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{
			Spec:   securityv1alpha1.TLSComplianceReportSpec{SourceKind: securityv1alpha1.SourceKindService, SourceNamespace: "ns"},
			Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusNoTLS},
		},
	}

	var buf bytes.Buffer
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	output := buf.String()
	for _, skip := range []string{"TLS Version Support", "Hostname Match", "Top Offenders"} {
		if strings.Contains(output, skip) {
			t.Errorf("expected output to omit empty section %q", skip)
		}
	}
	if !strings.Contains(output, "Namespace Breakdown") {
		t.Error("expected namespace breakdown even when other new sections are empty")
	}
}

func TestComputeSummary_CertificateTrust(t *testing.T) {
	trusted, untrusted := true, false
	reports := []securityv1alpha1.TLSComplianceReport{
		{Status: securityv1alpha1.TLSComplianceReportStatus{
			CertificateInfo: &securityv1alpha1.CertificateInfo{Trusted: &trusted},
		}},
		{Status: securityv1alpha1.TLSComplianceReportStatus{
			CertificateInfo: &securityv1alpha1.CertificateInfo{Trusted: &untrusted},
		}},
		{Status: securityv1alpha1.TLSComplianceReportStatus{
			CertificateInfo: &securityv1alpha1.CertificateInfo{},
		}},
		{},
	}

	s := ComputeSummary(reports, time.Now())
	if s.CertTrusted != 1 || s.CertUntrusted != 1 || s.CertTrustUnknown != 2 {
		t.Errorf("trust counters = trusted %d, untrusted %d, unknown %d; want 1/1/2",
			s.CertTrusted, s.CertUntrusted, s.CertTrustUnknown)
	}
}

func TestWriteSummary_CertificateTrustSection(t *testing.T) {
	trusted, untrusted := true, false
	reports := []securityv1alpha1.TLSComplianceReport{
		{Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "a"}},
		{Spec: securityv1alpha1.TLSComplianceReportSpec{Host: "b"}},
	}
	reports[0].Status.CertificateInfo = &securityv1alpha1.CertificateInfo{Trusted: &trusted}
	reports[1].Status.CertificateInfo = &securityv1alpha1.CertificateInfo{Trusted: &untrusted}

	var buf strings.Builder
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("WriteSummary() error = %v", err)
	}
	out := buf.String()
	for _, want := range []string{"Certificate Chain Trust", "Trusted:", "Untrusted:"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q\n%s", want, out)
		}
	}
}

func TestComputeSummary_PQCFullCountsAsPQCReady(t *testing.T) {
	reports := []securityv1alpha1.TLSComplianceReport{
		{Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant, PQCReadiness: securityv1alpha1.PQCReadinessPQCFull}},
		{Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant, PQCReadiness: securityv1alpha1.PQCReadinessPQCReady}},
		{Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant, PQCReadiness: securityv1alpha1.PQCReadinessTLS13Capable}},
		{Status: securityv1alpha1.TLSComplianceReportStatus{ComplianceStatus: securityv1alpha1.ComplianceStatusCompliant, PQCReadiness: securityv1alpha1.PQCReadinessTLS13Capable}},
	}
	s := ComputeSummary(reports, time.Now())
	if s.ByPQCReadiness[securityv1alpha1.PQCReadinessPQCFull] != 1 {
		t.Errorf("PQCFull count = %d, want 1", s.ByPQCReadiness[securityv1alpha1.PQCReadinessPQCFull])
	}
	if math.Abs(s.PQCReadyPercent-50) > 0.01 {
		t.Errorf("PQCReadyPercent = %.2f, want 50", s.PQCReadyPercent)
	}
}

func pqcSummaryReports() []securityv1alpha1.TLSComplianceReport {
	report := func(chain, policyStatus string) securityv1alpha1.TLSComplianceReport {
		r := makeReport(securityv1alpha1.ComplianceStatusCompliant)
		r.Status.PQCReadiness = securityv1alpha1.PQCReadinessPQCReady
		r.Status.CertificateInfo = &securityv1alpha1.CertificateInfo{ChainPQC: chain}
		r.Status.PQCPolicy = &securityv1alpha1.PQCPolicyResult{Policy: "cnsa2", Status: policyStatus}
		return r
	}
	return []securityv1alpha1.TLSComplianceReport{
		report("Full", "Compliant"),
		report("None", "Transitional"),
		report("None", "NonCompliant"),
		report("None", "NonCompliant"),
	}
}

func TestComputeSummary_PQCChainAndPolicy(t *testing.T) {
	s := ComputeSummary(pqcSummaryReports(), time.Now())
	if s.ByChainPQC["Full"] != 1 || s.ByChainPQC["None"] != 3 {
		t.Errorf("ByChainPQC = %v, want Full=1 None=3", s.ByChainPQC)
	}
	if s.PQCPolicy != "cnsa2" {
		t.Errorf("PQCPolicy = %q, want cnsa2", s.PQCPolicy)
	}
	want := map[string]int{"Compliant": 1, "Transitional": 1, "NonCompliant": 2}
	for status, n := range want {
		if s.ByPQCPolicyStatus[status] != n {
			t.Errorf("ByPQCPolicyStatus[%s] = %d, want %d", status, s.ByPQCPolicyStatus[status], n)
		}
	}
}

func TestWriteSummary_PQCPolicyBlock(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSummary(&buf, pqcSummaryReports()); err != nil {
		t.Fatalf("WriteSummary: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"PQ certificate chain Full:", "PQC Policy (cnsa2)\n------------------\n", "NonCompliant:", "Transitional:"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}

	// Without a policy the block is omitted.
	reports := pqcSummaryReports()
	for i := range reports {
		reports[i].Status.PQCPolicy = nil
	}
	buf.Reset()
	if err := WriteSummary(&buf, reports); err != nil {
		t.Fatalf("WriteSummary: %v", err)
	}
	if strings.Contains(buf.String(), "PQC Policy") {
		t.Errorf("summary should omit the PQC Policy block without a policy:\n%s", buf.String())
	}
}

func TestExport_PQCFields(t *testing.T) {
	preferred := true
	r := makeReport(securityv1alpha1.ComplianceStatusCompliant)
	r.Status.PQCKeyExchangeGroups = []string{"X25519MLKEM768", "SecP384r1MLKEM1024"}
	r.Status.PQCPreferred = &preferred
	r.Status.CertificateInfo = &securityv1alpha1.CertificateInfo{
		ChainPQC: "Partial", ChainSignatureAlgorithms: []string{"ML-DSA-87", "SHA384-RSA"},
	}
	r.Status.PQCPolicy = &securityv1alpha1.PQCPolicyResult{
		Policy: "cnsa2", Status: "NonCompliant", Reasons: []string{"a", "b"},
	}

	jr := ToJSONReports([]securityv1alpha1.TLSComplianceReport{r})[0]
	if !slices.Equal(jr.PQCKeyExchangeGroups, r.Status.PQCKeyExchangeGroups) || jr.PQCPreferred == nil || !*jr.PQCPreferred ||
		jr.ChainPQC != "Partial" || len(jr.ChainSignatureAlgs) != 2 || jr.PQCPolicy == nil || jr.PQCPolicy.Status != "NonCompliant" {
		t.Errorf("JSON report missing PQC fields: %+v", jr)
	}

	row := reportToCSVRow(&r)
	if len(row) != len(CSVHeader) {
		t.Fatalf("row has %d columns, header has %d", len(row), len(CSVHeader))
	}
	got := map[string]string{}
	for i, h := range CSVHeader {
		got[h] = row[i]
	}
	want := map[string]string{
		"PQCKeyExchangeGroups": "X25519MLKEM768,SecP384r1MLKEM1024",
		"PQCPreferred":         "true",
		"ChainPQC":             "Partial",
		"PQCPolicy":            "cnsa2",
		"PQCPolicyStatus":      "NonCompliant",
		"PQCPolicyReasons":     "a; b",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("CSV %s = %q, want %q", k, got[k], v)
		}
	}
}
