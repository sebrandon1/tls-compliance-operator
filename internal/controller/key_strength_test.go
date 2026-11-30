package controller

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
)

func TestDetermineKeyStrength(t *testing.T) {
	tests := []struct {
		name     string
		result   *tlscheck.TLSCheckResult
		expected tlscheck.KeyStrengthGrade
	}{
		{name: "nil result", result: nil, expected: tlscheck.KeyStrengthUnknown},
		{name: "nil certificate", result: &tlscheck.TLSCheckResult{}, expected: tlscheck.KeyStrengthUnknown},
		{
			name:     "RSA 1024 weak",
			result:   &tlscheck.TLSCheckResult{Certificate: &tlscheck.CertificateDetails{PublicKeyAlgorithm: "RSA", PublicKeyBits: 1024, SignatureAlgorithm: "SHA256-RSA"}},
			expected: tlscheck.KeyStrengthWeak,
		},
		{
			name:     "RSA 2048 acceptable",
			result:   &tlscheck.TLSCheckResult{Certificate: &tlscheck.CertificateDetails{PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA256-RSA"}},
			expected: tlscheck.KeyStrengthAcceptable,
		},
		{
			name:     "ECDSA 256 strong",
			result:   &tlscheck.TLSCheckResult{Certificate: &tlscheck.CertificateDetails{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256, SignatureAlgorithm: "ECDSA-SHA256"}},
			expected: tlscheck.KeyStrengthStrong,
		},
		{
			name:     "SHA1 signature weak",
			result:   &tlscheck.TLSCheckResult{Certificate: &tlscheck.CertificateDetails{PublicKeyAlgorithm: "RSA", PublicKeyBits: 4096, SignatureAlgorithm: "SHA1-RSA"}},
			expected: tlscheck.KeyStrengthWeak,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := determineKeyStrength(tt.result); got.Grade != tt.expected {
				t.Errorf("determineKeyStrength() = %q, want %q", got.Grade, tt.expected)
			}
		})
	}
}

func TestUpdateConditions_CertificateKeyStrength(t *testing.T) {
	tests := []struct {
		name           string
		strength       string
		reasons        []string
		expectedStatus metav1.ConditionStatus
		expectedReason string
	}{
		{name: "Strong", strength: "Strong", expectedStatus: metav1.ConditionTrue, expectedReason: "Strong"},
		{name: "Acceptable", strength: "Acceptable", expectedStatus: metav1.ConditionTrue, expectedReason: "Acceptable"},
		{name: "Weak", strength: "Weak", reasons: []string{"RSA key is 1024 bits (2048+ required, 3072+ recommended)"}, expectedStatus: metav1.ConditionFalse, expectedReason: "Weak"},
		{name: "Unknown", strength: "Unknown", expectedStatus: metav1.ConditionUnknown, expectedReason: "Unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &EndpointReconciler{}
			cr := &securityv1alpha1.TLSComplianceReport{}
			cr.Status.OverallKeyStrength = tt.strength
			cr.Status.KeyStrengthReasons = tt.reasons

			r.updateConditions(cr, securityv1alpha1.ComplianceStatusCompliant, &tlscheck.TLSCheckResult{})

			var found bool
			for _, c := range cr.Status.Conditions {
				if c.Type != "CertificateKeyStrength" {
					continue
				}
				found = true
				if c.Status != tt.expectedStatus {
					t.Errorf("CertificateKeyStrength status = %v, want %v", c.Status, tt.expectedStatus)
				}
				if c.Reason != tt.expectedReason {
					t.Errorf("CertificateKeyStrength reason = %q, want %q", c.Reason, tt.expectedReason)
				}
				if len(tt.reasons) > 0 && !strings.Contains(c.Message, tt.reasons[0]) {
					t.Errorf("CertificateKeyStrength message = %q, want it to contain %q", c.Message, tt.reasons[0])
				}
			}
			if !found {
				t.Error("CertificateKeyStrength condition not found")
			}
		})
	}
}

func TestEmitComplianceEvents_KeyStrength(t *testing.T) {
	tests := []struct {
		name        string
		oldStrength string
		newStrength string
		wantReason  string
		wantNone    bool
	}{
		{name: "first measurement weak emits", oldStrength: "", newStrength: "Weak", wantReason: EventReasonKeyStrengthWeak},
		{name: "weak to acceptable restores", oldStrength: "Weak", newStrength: "Acceptable", wantReason: EventReasonKeyStrengthRestored},
		{name: "acceptable to acceptable silent", oldStrength: "Acceptable", newStrength: "Acceptable", wantNone: true},
		{name: "first measurement unknown silent", oldStrength: "", newStrength: "Unknown", wantNone: true},
		{name: "strong to weak emits", oldStrength: "Strong", newStrength: "Weak", wantReason: EventReasonKeyStrengthWeak},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := events.NewFakeRecorder(10)
			r := &EndpointReconciler{Recorder: recorder}
			cr := &securityv1alpha1.TLSComplianceReport{}
			cr.Spec.Host = "example.com"
			cr.Spec.Port = 443
			cr.Status.OverallKeyStrength = tt.newStrength
			if tt.newStrength == "Weak" {
				cr.Status.KeyStrengthReasons = []string{"RSA key is 1024 bits (2048+ required, 3072+ recommended)"}
			}

			r.emitComplianceEvents(cr, "", "", tt.oldStrength, &tlscheck.TLSCheckResult{})

			events := drainEvents(recorder)
			found := false
			for _, event := range events {
				if strings.Contains(event, "KeyStrength") {
					found = true
					if tt.wantNone {
						t.Errorf("unexpected key strength event: %q", event)
					}
					if !strings.Contains(event, tt.wantReason) {
						t.Errorf("event %q does not contain reason %q", event, tt.wantReason)
					}
				}
			}
			if !tt.wantNone && !found {
				t.Errorf("expected a %s event, got none", tt.wantReason)
			}
		})
	}
}
