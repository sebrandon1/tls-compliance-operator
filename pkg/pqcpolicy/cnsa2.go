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

// Package pqcpolicy grades TLS check results against post-quantum
// cryptography policies such as NSA's CNSA 2.0.
package pqcpolicy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
)

// Policy names a post-quantum policy the operator can grade against.
type Policy string

const (
	// PolicyNone disables policy grading.
	PolicyNone Policy = "none"
	// PolicyCNSA2 grades against NSA's Commercial National Security
	// Algorithm Suite 2.0 for TLS.
	PolicyCNSA2 Policy = "cnsa2"
)

// ParsePolicy validates a --pqc-policy value. An empty value means none.
func ParsePolicy(value string) (Policy, error) {
	switch p := Policy(strings.ToLower(strings.TrimSpace(value))); p {
	case "", PolicyNone:
		return PolicyNone, nil
	case PolicyCNSA2:
		return p, nil
	default:
		return "", fmt.Errorf("unknown PQC policy %q (want none or cnsa2)", value)
	}
}

// Status is the outcome of grading an endpoint against a policy.
type Status string

const (
	// StatusCompliant means every policy requirement is met.
	StatusCompliant Status = "Compliant"
	// StatusTransitional means post-quantum key exchange is in place but the
	// certificate still uses a classical algorithm the policy accepts as a
	// stopgap (RSA-3072+ or ECDSA P-384).
	StatusTransitional Status = "Transitional"
	// StatusNonCompliant means at least one requirement is unmet with no
	// accepted stopgap.
	StatusNonCompliant Status = "NonCompliant"
)

// Statuses lists every Status, best first.
var Statuses = []Status{StatusCompliant, StatusTransitional, StatusNonCompliant}

// Result is the graded outcome plus one reason per unmet requirement.
type Result struct {
	Status  Status
	Reasons []string
}

// Migration deadlines from the CNSA 2.0 timeline and the Dec 2, 2026
// NSA/CISA/ONCD guidance, quoted in reasons so reports say what is due when.
const (
	keyEstablishmentDeadline = "PQ key establishment due by 2030"
	signatureDeadline        = "PQ signatures due by 2031"
)

// cnsa2Groups are the key exchange groups that provide ML-KEM-1024.
var cnsa2Groups = []string{"SecP384r1MLKEM1024", "MLKEM1024"}

const (
	cnsa2SignatureAlgorithm = "ML-DSA-87"
	minStopgapRSABits       = 3072
	stopgapECDSABits        = 384
)

// EvaluateCNSA2 grades a successful TLS check against CNSA 2.0:
//
//   - TLS 1.3 only.
//   - ML-KEM-1024 key exchange (SecP384r1MLKEM1024 or MLKEM1024).
//   - An ML-DSA-87 leaf key, with ML-DSA-87 signatures across the chain.
//
// An endpoint that meets the protocol and key exchange requirements but
// presents an RSA-3072+ or ECDSA P-384 certificate is Transitional.
//
// TLS 1.3 cipher suites are not graded: Go's TLS client cannot restrict them,
// so AES-256-GCM support cannot be probed.
func EvaluateCNSA2(result *tlscheck.TLSCheckResult, fipsEnabled bool) Result {
	var reasons []string
	protocolOK, kexOK := true, true

	if !result.SupportsTLS13 {
		protocolOK = false
		reasons = append(reasons, "TLS 1.3 is not supported; CNSA 2.0 requires TLS 1.3")
	} else if result.SupportsSSL30 || result.SupportsTLS10 || result.SupportsTLS11 || result.SupportsTLS12 {
		protocolOK = false
		reasons = append(reasons, "TLS 1.2 or older is also offered; CNSA 2.0 requires TLS 1.3 only")
	}

	if !slices.ContainsFunc(result.SupportedPQGroups, func(g string) bool { return slices.Contains(cnsa2Groups, g) }) {
		kexOK = false
		reasons = append(reasons, kexReason(result.SupportedPQGroups, fipsEnabled))
	}

	authStatus, authReasons := assessCertificate(result.Certificate)
	reasons = append(reasons, authReasons...)

	switch {
	case !protocolOK || !kexOK || authStatus == StatusNonCompliant:
		return Result{Status: StatusNonCompliant, Reasons: reasons}
	case authStatus == StatusTransitional:
		return Result{Status: StatusTransitional, Reasons: reasons}
	default:
		return Result{Status: StatusCompliant}
	}
}

func kexReason(groups []string, fipsEnabled bool) string {
	accepted := "no ML-KEM group accepted"
	if len(groups) > 0 {
		accepted = "accepted: " + strings.Join(groups, ", ")
	}
	if fipsEnabled && len(groups) == 0 {
		accepted += ", FIPS mode active so ML-KEM is unavailable"
	}
	return fmt.Sprintf("no ML-KEM-1024 key exchange (%s); CNSA 2.0 requires SecP384r1MLKEM1024 or MLKEM1024, %s",
		accepted, keyEstablishmentDeadline)
}

// assessCertificate grades the presented chain. It returns Compliant for an
// ML-DSA-87 leaf with ML-DSA-87 signatures throughout, Transitional for an
// RSA-3072+ or ECDSA P-384 leaf, and NonCompliant otherwise.
func assessCertificate(cert *tlscheck.CertificateDetails) (Status, []string) {
	if cert == nil {
		return StatusNonCompliant, []string{"no certificate was presented; CNSA 2.0 requires an ML-DSA-87 certificate"}
	}

	leaf := cert.PublicKeyAlgorithm
	if leaf == cnsa2SignatureAlgorithm {
		var classical []string
		for _, alg := range cert.ChainSignatureAlgorithms {
			if alg != cnsa2SignatureAlgorithm {
				classical = append(classical, alg)
			}
		}
		if len(classical) == 0 {
			return StatusCompliant, nil
		}
		return StatusNonCompliant, []string{fmt.Sprintf(
			"chain has non-ML-DSA-87 signatures (%s); CNSA 2.0 requires ML-DSA-87 throughout, %s",
			strings.Join(classical, ", "), signatureDeadline)}
	}

	if isStopgapKey(leaf, cert.PublicKeyBits) {
		return StatusTransitional, []string{fmt.Sprintf(
			"leaf key is %s, accepted only as a stopgap; CNSA 2.0 requires ML-DSA-87, %s",
			describeKey(leaf, cert.PublicKeyBits), signatureDeadline)}
	}
	return StatusNonCompliant, []string{fmt.Sprintf(
		"leaf key is %s; CNSA 2.0 requires ML-DSA-87 (RSA-3072+ or ECDSA P-384 only as a stopgap), %s",
		describeKey(leaf, cert.PublicKeyBits), signatureDeadline)}
}

// isStopgapKey reports whether a classical key meets the CNSA 1.0 sizes the
// guidance accepts until PQ signatures are deployed.
func isStopgapKey(algorithm string, bits int) bool {
	switch {
	case strings.EqualFold(algorithm, "RSA"):
		return bits >= minStopgapRSABits
	case strings.EqualFold(algorithm, "ECDSA"):
		return bits == stopgapECDSABits
	default:
		return false
	}
}

func describeKey(algorithm string, bits int) string {
	if algorithm == "" {
		return "unknown"
	}
	if bits > 0 {
		return fmt.Sprintf("%s-%d", algorithm, bits)
	}
	return algorithm
}
