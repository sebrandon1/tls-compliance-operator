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

package pqcpolicy

import (
	"slices"
	"strings"
	"testing"

	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
)

func TestParsePolicy(t *testing.T) {
	tests := []struct {
		in      string
		want    Policy
		wantErr bool
	}{
		{"", PolicyNone, false},
		{"none", PolicyNone, false},
		{"cnsa2", PolicyCNSA2, false},
		{" CNSA2 ", PolicyCNSA2, false},
		{"cnsa1", "", true},
	}
	for _, tt := range tests {
		got, err := ParsePolicy(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("ParsePolicy(%q) = %q, %v; want %q, err=%v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

// cnsa2Result returns a check result that meets every CNSA 2.0 requirement;
// tests mutate one aspect at a time.
func cnsa2Result() *tlscheck.TLSCheckResult {
	return &tlscheck.TLSCheckResult{
		SupportsTLS13:     true,
		SupportedPQGroups: []string{"SecP384r1MLKEM1024", "MLKEM1024"},
		Certificate: &tlscheck.CertificateDetails{
			PublicKeyAlgorithm:       "ML-DSA-87",
			SignatureAlgorithm:       "ML-DSA-87",
			ChainSignatureAlgorithms: []string{"ML-DSA-87", "ML-DSA-87"},
		},
	}
}

func classicalCert(alg string, bits int) *tlscheck.CertificateDetails {
	return &tlscheck.CertificateDetails{
		PublicKeyAlgorithm:       alg,
		PublicKeyBits:            bits,
		ChainSignatureAlgorithms: []string{"SHA384-RSA"},
	}
}

func TestEvaluateCNSA2(t *testing.T) {
	tests := []struct {
		name        string
		mutate      func(r *tlscheck.TLSCheckResult)
		fips        bool
		wantStatus  Status
		wantReasons []string // substrings, one per expected reason, in order
	}{
		{
			name:       "fully compliant",
			mutate:     func(*tlscheck.TLSCheckResult) {},
			wantStatus: StatusCompliant,
		},
		{
			name:       "pure MLKEM1024 alone satisfies key exchange",
			mutate:     func(r *tlscheck.TLSCheckResult) { r.SupportedPQGroups = []string{"MLKEM1024"} },
			wantStatus: StatusCompliant,
		},
		{
			name:        "RSA-4096 certificate is a stopgap",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.Certificate = classicalCert("RSA", 4096) },
			wantStatus:  StatusTransitional,
			wantReasons: []string{"leaf key is RSA-4096, accepted only as a stopgap"},
		},
		{
			name:        "ECDSA P-384 certificate is a stopgap",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.Certificate = classicalCert("ECDSA", 384) },
			wantStatus:  StatusTransitional,
			wantReasons: []string{"ECDSA-384, accepted only as a stopgap"},
		},
		{
			name:        "RSA-3072 is the smallest stopgap",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.Certificate = classicalCert("RSA", 3072) },
			wantStatus:  StatusTransitional,
			wantReasons: []string{"leaf key is RSA-3072, accepted only as a stopgap"},
		},
		{
			name:        "RSA-3071 is below the stopgap",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.Certificate = classicalCert("RSA", 3071) },
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"leaf key is RSA-3071;"},
		},
		{
			name:        "ECDSA P-521 is not the CNSA stopgap curve",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.Certificate = classicalCert("ECDSA", 521) },
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"leaf key is ECDSA-521;"},
		},
		{
			name:        "unknown key algorithm",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.Certificate = classicalCert("", 0) },
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"leaf key is unknown;"},
		},
		{
			name:        "RSA-2048 certificate is not a stopgap",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.Certificate = classicalCert("RSA", 2048) },
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"leaf key is RSA-2048; CNSA 2.0 requires ML-DSA-87"},
		},
		{
			name:        "ECDSA P-256 certificate is not a stopgap",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.Certificate = classicalCert("ECDSA", 256) },
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"leaf key is ECDSA-256"},
		},
		{
			name:        "ML-DSA-65 certificate",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.Certificate.PublicKeyAlgorithm = "ML-DSA-65" },
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"leaf key is ML-DSA-65"},
		},
		{
			name: "ML-DSA-87 leaf under an RSA intermediate",
			mutate: func(r *tlscheck.TLSCheckResult) {
				r.Certificate.ChainSignatureAlgorithms = []string{"SHA384-RSA", "SHA384-RSA"}
			},
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"chain has non-ML-DSA-87 signatures (SHA384-RSA, SHA384-RSA)"},
		},
		{
			name: "ML-KEM-768 only with a stopgap certificate",
			mutate: func(r *tlscheck.TLSCheckResult) {
				r.SupportedPQGroups = []string{"X25519MLKEM768"}
				r.Certificate = classicalCert("RSA", 4096)
			},
			wantStatus: StatusNonCompliant,
			wantReasons: []string{
				"no ML-KEM-1024 key exchange (accepted: X25519MLKEM768)",
				"accepted only as a stopgap",
			},
		},
		{
			name:        "no ML-KEM under FIPS",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.SupportedPQGroups = nil },
			fips:        true,
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"no ML-KEM group accepted, FIPS mode active so ML-KEM is unavailable"},
		},
		{
			name:        "TLS 1.2 also offered",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.SupportsTLS12 = true },
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"TLS 1.2 or older is also offered"},
		},
		{
			name: "no TLS 1.3",
			mutate: func(r *tlscheck.TLSCheckResult) {
				r.SupportsTLS13 = false
				r.SupportsTLS12 = true
				r.SupportedPQGroups = nil
			},
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"TLS 1.3 is not supported", "no ML-KEM-1024 key exchange (no ML-KEM group accepted)"},
		},
		{
			name:        "no certificate",
			mutate:      func(r *tlscheck.TLSCheckResult) { r.Certificate = nil },
			wantStatus:  StatusNonCompliant,
			wantReasons: []string{"no certificate was presented"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := cnsa2Result()
			tt.mutate(result)
			got := EvaluateCNSA2(result, tt.fips)
			if got.Status != tt.wantStatus {
				t.Errorf("Status = %s, want %s (reasons %v)", got.Status, tt.wantStatus, got.Reasons)
			}
			if len(got.Reasons) != len(tt.wantReasons) {
				t.Fatalf("Reasons = %v, want %d reasons", got.Reasons, len(tt.wantReasons))
			}
			for i, want := range tt.wantReasons {
				if !strings.Contains(got.Reasons[i], want) {
					t.Errorf("Reasons[%d] = %q, want substring %q", i, got.Reasons[i], want)
				}
			}
		})
	}
}

func TestEvaluateCNSA2_ReasonsNameDeadlines(t *testing.T) {
	result := cnsa2Result()
	result.SupportedPQGroups = []string{"X25519MLKEM768"}
	result.Certificate = classicalCert("RSA", 2048)
	got := EvaluateCNSA2(result, false)
	if !slices.ContainsFunc(got.Reasons, func(r string) bool { return strings.Contains(r, "due by 2030") }) {
		t.Errorf("expected a key establishment reason naming 2030, got %v", got.Reasons)
	}
	if !slices.ContainsFunc(got.Reasons, func(r string) bool { return strings.Contains(r, "due by 2031") }) {
		t.Errorf("expected a signature reason naming 2031, got %v", got.Reasons)
	}
}
