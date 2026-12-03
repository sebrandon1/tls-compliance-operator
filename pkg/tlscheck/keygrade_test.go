package tlscheck

import (
	"strings"
	"testing"
)

func TestAssessKeyStrength(t *testing.T) {
	tests := []struct {
		name         string
		algorithm    string
		bits         int
		signatureAlg string
		wantGrade    KeyStrengthGrade
		wantReason   string // substring; empty means no reasons expected
	}{
		// RSA key-size boundaries: positive (Strong/Acceptable) and negative
		// (Weak) cases, plus unknown/zero and invalid sizes.
		{name: "RSA 512 weak", algorithm: "RSA", bits: 512, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthWeak, wantReason: "512 bits"},
		{name: "RSA 768 weak", algorithm: "RSA", bits: 768, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthWeak, wantReason: "768 bits"},
		{name: "RSA 1023 weak", algorithm: "RSA", bits: 1023, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthWeak, wantReason: "1023 bits"},
		{name: "RSA 1024 weak", algorithm: "RSA", bits: 1024, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthWeak, wantReason: "1024 bits"},
		{name: "RSA 2047 weak", algorithm: "RSA", bits: 2047, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthWeak, wantReason: "2047 bits"},
		{name: "RSA 2048 acceptable", algorithm: "RSA", bits: 2048, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthAcceptable},
		{name: "RSA 2049 acceptable", algorithm: "RSA", bits: 2049, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthAcceptable},
		{name: "RSA 3072 strong", algorithm: "RSA", bits: 3072, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthStrong},
		{name: "RSA 4096 strong", algorithm: "RSA", bits: 4096, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthStrong},
		{name: "RSA 8192 strong", algorithm: "RSA", bits: 8192, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthStrong},
		{name: "RSA zero bits unknown", algorithm: "RSA", bits: 0, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthUnknown},
		{name: "RSA negative bits unknown", algorithm: "RSA", bits: -1, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthUnknown},
		{name: "RSA weak key with strong signature", algorithm: "RSA", bits: 1024, signatureAlg: "SHA512-RSA", wantGrade: KeyStrengthWeak, wantReason: "1024 bits"},

		// RSA signature algorithms at an otherwise-Acceptable key size.
		{name: "RSA MD5 signature weak", algorithm: "RSA", bits: 2048, signatureAlg: "MD5-RSA", wantGrade: KeyStrengthWeak, wantReason: "MD5"},
		{name: "RSA SHA1 signature weak", algorithm: "RSA", bits: 2048, signatureAlg: "SHA1-RSA", wantGrade: KeyStrengthWeak, wantReason: "SHA-1"},
		{name: "RSA SHA256 signature acceptable", algorithm: "RSA", bits: 2048, signatureAlg: "SHA256-RSA", wantGrade: KeyStrengthAcceptable},
		{name: "RSA SHA384 signature acceptable", algorithm: "RSA", bits: 2048, signatureAlg: "SHA384-RSA", wantGrade: KeyStrengthAcceptable},
		{name: "RSA SHA512 signature acceptable", algorithm: "RSA", bits: 2048, signatureAlg: "SHA512-RSA", wantGrade: KeyStrengthAcceptable},
		{name: "RSA SHA256 PSS acceptable", algorithm: "RSA", bits: 2048, signatureAlg: "SHA256-RSAPSS", wantGrade: KeyStrengthAcceptable},
		{name: "RSA SHA384 PSS acceptable", algorithm: "RSA", bits: 2048, signatureAlg: "SHA384-RSAPSS", wantGrade: KeyStrengthAcceptable},
		{name: "RSA lowercase SHA1 weak", algorithm: "RSA", bits: 2048, signatureAlg: "sha1-rsa", wantGrade: KeyStrengthWeak, wantReason: "SHA-1"},
		{name: "RSA lowercase MD5 weak", algorithm: "RSA", bits: 2048, signatureAlg: "md5-rsa", wantGrade: KeyStrengthWeak, wantReason: "MD5"},
		{name: "RSA lowercase SHA512 acceptable", algorithm: "RSA", bits: 2048, signatureAlg: "sha512-rsa", wantGrade: KeyStrengthAcceptable},
		{name: "RSA unknown signature acceptable", algorithm: "RSA", bits: 2048, signatureAlg: "UnknownSignatureAlgorithm", wantGrade: KeyStrengthAcceptable},
		{name: "RSA empty signature acceptable", algorithm: "RSA", bits: 2048, signatureAlg: "", wantGrade: KeyStrengthAcceptable},
		{name: "RSA SHA-1 spelling weak", algorithm: "RSA", bits: 2048, signatureAlg: "SHA-1", wantGrade: KeyStrengthWeak, wantReason: "SHA-1"},
		{name: "RSA SHA1 bare spelling weak", algorithm: "RSA", bits: 2048, signatureAlg: "SHA1", wantGrade: KeyStrengthWeak, wantReason: "SHA-1"},
		{name: "RSA strong key with SHA1 forced weak", algorithm: "RSA", bits: 8192, signatureAlg: "SHA1-RSA", wantGrade: KeyStrengthWeak, wantReason: "SHA-1"},

		{name: "ECDSA 224 weak", algorithm: "ECDSA", bits: 224, signatureAlg: "ECDSA-SHA256", wantGrade: KeyStrengthWeak, wantReason: "224 bits"},
		{name: "ECDSA 256 strong", algorithm: "ECDSA", bits: 256, signatureAlg: "ECDSA-SHA256", wantGrade: KeyStrengthStrong},
		{name: "ECDSA 384 strong", algorithm: "ECDSA", bits: 384, signatureAlg: "ECDSA-SHA384", wantGrade: KeyStrengthStrong},
		{name: "ECDSA 521 strong", algorithm: "ECDSA", bits: 521, signatureAlg: "ECDSA-SHA512", wantGrade: KeyStrengthStrong},
		{name: "ECDSA zero bits unknown", algorithm: "ECDSA", bits: 0, signatureAlg: "ECDSA-SHA256", wantGrade: KeyStrengthUnknown},
		{name: "ECDSA negative bits unknown", algorithm: "ECDSA", bits: -1, signatureAlg: "ECDSA-SHA256", wantGrade: KeyStrengthUnknown},
		{name: "Ed25519 strong", algorithm: "Ed25519", bits: 256, signatureAlg: "Ed25519", wantGrade: KeyStrengthStrong},
		// Post-quantum keys are graded by NIST security category, not bits.
		{name: "ML-DSA-44 acceptable", algorithm: "ML-DSA-44", signatureAlg: "ML-DSA-44", wantGrade: KeyStrengthAcceptable},
		{name: "ML-DSA-65 strong", algorithm: "ML-DSA-65", signatureAlg: "ML-DSA-65", wantGrade: KeyStrengthStrong},
		{name: "ML-DSA-87 strong", algorithm: "ML-DSA-87", signatureAlg: "ML-DSA-87", wantGrade: KeyStrengthStrong},
		{name: "SLH-DSA 128 acceptable", algorithm: "SLH-DSA-SHA2-128s", signatureAlg: "SLH-DSA-SHA2-128s", wantGrade: KeyStrengthAcceptable},
		{name: "SLH-DSA 256 strong", algorithm: "SLH-DSA-SHAKE-256f", signatureAlg: "SLH-DSA-SHAKE-256f", wantGrade: KeyStrengthStrong},
		{name: "ML-DSA key with SHA-1 issuer signature weak", algorithm: "ML-DSA-87", signatureAlg: "SHA1-RSA", wantGrade: KeyStrengthWeak, wantReason: "SHA-1"},
		{name: "bare ML-DSA without parameter set unknown", algorithm: "ML-DSA", wantGrade: KeyStrengthUnknown},
		{name: "DSA unknown", algorithm: "DSA", bits: 0, signatureAlg: "DSA-SHA256", wantGrade: KeyStrengthUnknown},
		{name: "empty algorithm unknown", algorithm: "", bits: 0, signatureAlg: "", wantGrade: KeyStrengthUnknown},
		{name: "lowercase rsa algorithm", algorithm: "rsa", bits: 2048, signatureAlg: "sha256-rsa", wantGrade: KeyStrengthAcceptable},
		{name: "ECDSA SHA1 forced weak", algorithm: "ECDSA", bits: 256, signatureAlg: "ECDSA-SHA1", wantGrade: KeyStrengthWeak, wantReason: "SHA-1"},
		{name: "SHA1 with unknown key forced weak", algorithm: "DSA", bits: 0, signatureAlg: "SHA1-RSA", wantGrade: KeyStrengthWeak, wantReason: "SHA-1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := AssessKeyStrength(tt.algorithm, tt.bits, tt.signatureAlg)
			if got.Grade != tt.wantGrade {
				t.Fatalf("AssessKeyStrength(%q, %d, %q) grade = %q, want %q", tt.algorithm, tt.bits, tt.signatureAlg, got.Grade, tt.wantGrade)
			}
			if tt.wantReason == "" {
				if len(got.Reasons) != 0 {
					t.Fatalf("expected no reasons, got %v", got.Reasons)
				}
				return
			}
			if len(got.Reasons) == 0 {
				t.Fatalf("expected a reason containing %q, got none", tt.wantReason)
			}
			if !strings.Contains(strings.Join(got.Reasons, "; "), tt.wantReason) {
				t.Fatalf("reasons %v do not contain %q", got.Reasons, tt.wantReason)
			}
		})
	}
}

func TestAssessKeyStrengthAccumulatesReasons(t *testing.T) {
	got := AssessKeyStrength("RSA", 1024, "SHA1-RSA")
	if got.Grade != KeyStrengthWeak {
		t.Fatalf("grade = %q, want Weak", got.Grade)
	}
	if len(got.Reasons) != 2 {
		t.Fatalf("expected two reasons (key and signature), got %v", got.Reasons)
	}
}

func TestWeakSignatureReason(t *testing.T) {
	tests := []struct {
		signatureAlg string
		wantWeak     bool
		wantHash     string // substring expected in the reason when weak
	}{
		{signatureAlg: "MD5-RSA", wantWeak: true, wantHash: "MD5"},
		{signatureAlg: "md5-rsa", wantWeak: true, wantHash: "MD5"},
		{signatureAlg: "SHA1-RSA", wantWeak: true, wantHash: "SHA-1"},
		{signatureAlg: "sha1-rsa", wantWeak: true, wantHash: "SHA-1"},
		{signatureAlg: "ECDSA-SHA1", wantWeak: true, wantHash: "SHA-1"},
		{signatureAlg: "SHA-1", wantWeak: true, wantHash: "SHA-1"},
		{signatureAlg: "SHA1", wantWeak: true, wantHash: "SHA-1"},
		{signatureAlg: "SHA256-RSA", wantWeak: false},
		{signatureAlg: "SHA384-RSA", wantWeak: false},
		{signatureAlg: "SHA512-RSA", wantWeak: false},
		{signatureAlg: "SHA256-RSAPSS", wantWeak: false},
		{signatureAlg: "SHA384-RSAPSS", wantWeak: false},
		{signatureAlg: "Ed25519", wantWeak: false},
		{signatureAlg: "UnknownSignatureAlgorithm", wantWeak: false},
		{signatureAlg: "", wantWeak: false},
	}

	for _, tt := range tests {
		t.Run(tt.signatureAlg, func(t *testing.T) {
			reason, weak := weakSignatureReason(tt.signatureAlg)
			if weak != tt.wantWeak {
				t.Fatalf("weakSignatureReason(%q) weak = %v, want %v", tt.signatureAlg, weak, tt.wantWeak)
			}
			if !tt.wantWeak {
				if reason != "" {
					t.Fatalf("expected no reason, got %q", reason)
				}
				return
			}
			if !strings.Contains(reason, tt.wantHash) {
				t.Fatalf("reason %q does not mention %q", reason, tt.wantHash)
			}
			if !strings.Contains(reason, tt.signatureAlg) {
				t.Fatalf("reason %q does not mention the algorithm %q", reason, tt.signatureAlg)
			}
		})
	}
}
