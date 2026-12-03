package tlscheck

import (
	"fmt"
	"strings"
)

// KeyStrengthGrade is the assessed strength of a certificate's public key and
// signature algorithm.
type KeyStrengthGrade string

const (
	// KeyStrengthStrong indicates RSA >= 3072 bits, ECDSA >= 256 bits, Ed25519,
	// or a post-quantum key of NIST category 3 or higher (ML-DSA-65/87,
	// SLH-DSA-192/256).
	KeyStrengthStrong KeyStrengthGrade = "Strong"
	// KeyStrengthAcceptable indicates RSA 2048 bits or a post-quantum key below
	// NIST category 3 (ML-DSA-44, SLH-DSA-128): not a finding, but below the
	// recommended strength for long-lived certificates.
	KeyStrengthAcceptable KeyStrengthGrade = "Acceptable"
	// KeyStrengthWeak indicates RSA < 2048 bits, ECDSA < 256 bits, or an
	// MD5/SHA-1 certificate signature.
	KeyStrengthWeak KeyStrengthGrade = "Weak"
	// KeyStrengthUnknown indicates the key could not be assessed (no
	// certificate, an unsupported algorithm, or a zero bit length).
	KeyStrengthUnknown KeyStrengthGrade = "Unknown"
)

// KeyStrengthScale is the fixed order used by metrics and summary output.
var KeyStrengthScale = []KeyStrengthGrade{
	KeyStrengthStrong,
	KeyStrengthAcceptable,
	KeyStrengthWeak,
	KeyStrengthUnknown,
}

const (
	minRSAStrongBits     = 3072
	minRSAAcceptableBits = 2048
	minECDSAStrongBits   = 256
	minPQStrongCategory  = 3
)

// KeyStrengthAssessment is the assessed grade plus human-readable reasons for
// any weakness. Reasons is empty for Strong, Acceptable, and Unknown.
type KeyStrengthAssessment struct {
	Grade   KeyStrengthGrade
	Reasons []string
}

// AssessKeyStrength grades a certificate's public key and signature algorithm.
// A zero publicKeyBits value means the key size is unknown (e.g. DSA, SM2,
// Ed448) and is never treated as weak.
func AssessKeyStrength(publicKeyAlgorithm string, publicKeyBits int, signatureAlgorithm string) KeyStrengthAssessment {
	assessment := assessKey(publicKeyAlgorithm, publicKeyBits)

	if reason, weak := weakSignatureReason(signatureAlgorithm); weak {
		assessment.Grade = KeyStrengthWeak
		assessment.Reasons = append(assessment.Reasons, reason)
	}

	return assessment
}

func assessKey(publicKeyAlgorithm string, publicKeyBits int) KeyStrengthAssessment {
	switch {
	// ML-DSA and SLH-DSA carry no meaningful bit length; grade them by NIST
	// security category. Category 3 and above (ML-DSA-65/87, SLH-DSA-192/256)
	// is Strong; lower categories are Acceptable.
	case IsPQSignatureAlgorithm(publicKeyAlgorithm):
		if pqCategoryByName[publicKeyAlgorithm] >= minPQStrongCategory {
			return KeyStrengthAssessment{Grade: KeyStrengthStrong}
		}
		return KeyStrengthAssessment{Grade: KeyStrengthAcceptable}
	case strings.EqualFold(publicKeyAlgorithm, "RSA"):
		switch {
		case publicKeyBits <= 0:
			return KeyStrengthAssessment{Grade: KeyStrengthUnknown}
		case publicKeyBits >= minRSAStrongBits:
			return KeyStrengthAssessment{Grade: KeyStrengthStrong}
		case publicKeyBits >= minRSAAcceptableBits:
			return KeyStrengthAssessment{Grade: KeyStrengthAcceptable}
		default:
			return KeyStrengthAssessment{
				Grade:   KeyStrengthWeak,
				Reasons: []string{fmt.Sprintf("RSA key is %d bits (2048+ required, 3072+ recommended)", publicKeyBits)},
			}
		}
	case strings.EqualFold(publicKeyAlgorithm, "ECDSA"):
		switch {
		case publicKeyBits <= 0:
			return KeyStrengthAssessment{Grade: KeyStrengthUnknown}
		case publicKeyBits >= minECDSAStrongBits:
			return KeyStrengthAssessment{Grade: KeyStrengthStrong}
		default:
			return KeyStrengthAssessment{
				Grade:   KeyStrengthWeak,
				Reasons: []string{fmt.Sprintf("ECDSA key is %d bits (256+ required)", publicKeyBits)},
			}
		}
	// Check Ed25519 before any bit-length rule: publicKeyBits reports 256 for
	// Ed25519, which would otherwise match the ECDSA threshold.
	case strings.EqualFold(publicKeyAlgorithm, "Ed25519"):
		return KeyStrengthAssessment{Grade: KeyStrengthStrong}
	default:
		return KeyStrengthAssessment{Grade: KeyStrengthUnknown}
	}
}

// weakSignatureReason reports whether the signature algorithm uses a
// deprecated hash (MD5 or SHA-1). Go emits names such as "SHA1-RSA",
// "MD5-RSA", and "ECDSA-SHA1".
func weakSignatureReason(signatureAlgorithm string) (string, bool) {
	upper := strings.ToUpper(signatureAlgorithm)
	switch {
	case strings.Contains(upper, "MD5"):
		return fmt.Sprintf("signature algorithm %s uses a deprecated hash (MD5)", signatureAlgorithm), true
	case strings.Contains(upper, "SHA1"), strings.Contains(upper, "SHA-1"):
		return fmt.Sprintf("signature algorithm %s uses a deprecated hash (SHA-1)", signatureAlgorithm), true
	default:
		return "", false
	}
}
