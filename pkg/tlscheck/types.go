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

package tlscheck

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"time"
)

// FailureReason classifies why a TLS check failed
type FailureReason string

const (
	// FailureReasonNone indicates the check succeeded
	FailureReasonNone FailureReason = ""
	// FailureReasonUnreachable indicates a generic network-level failure
	FailureReasonUnreachable FailureReason = "Unreachable"
	// FailureReasonTimeout indicates the connection timed out waiting for a response
	FailureReasonTimeout FailureReason = "Timeout"
	// FailureReasonClosed indicates the port is not listening (connection refused)
	FailureReasonClosed FailureReason = "Closed"
	// FailureReasonFiltered is reserved for future use — not currently produced by classifyFailure
	FailureReasonFiltered FailureReason = "Filtered"
	// FailureReasonLocalhostOnly is synthesized by the controller when the pod
	// IP probe fails and every discovered bind address for the port is
	// loopback. It is never produced by classifyFailure.
	FailureReasonLocalhostOnly FailureReason = "LocalhostOnly"
	// FailureReasonNoTLS indicates the port is open but does not speak TLS
	FailureReasonNoTLS FailureReason = "NoTLS"
	// FailureReasonPlaintextHTTP indicates the port is serving plaintext HTTP without TLS
	FailureReasonPlaintextHTTP FailureReason = "PlaintextHTTP"
	// FailureReasonMutualTLSRequired indicates the server requires a client certificate
	FailureReasonMutualTLSRequired FailureReason = "MutualTLSRequired"
)

// IsTransient returns true if the failure reason represents a transient error
// that may resolve on retry (e.g. timeout, connection refused, unreachable).
// Returns false for permanent failures (NoTLS, PlaintextHTTP, MutualTLSRequired) and success (None).
func (f FailureReason) IsTransient() bool {
	switch f {
	case FailureReasonTimeout, FailureReasonClosed, FailureReasonUnreachable, FailureReasonFiltered:
		return true
	default:
		return false
	}
}

// TLSCheckResult contains the results of a TLS endpoint check
type TLSCheckResult struct {
	// SSL/TLS version support
	SupportsSSL30 bool
	SupportsTLS10 bool
	SupportsTLS11 bool
	SupportsTLS12 bool
	SupportsTLS13 bool

	// Cipher suites per TLS version
	CipherSuites map[string][]string

	// ALPNProtocols maps TLS version to the negotiated ALPN protocol (e.g. "h2", "http/1.1")
	ALPNProtocols map[string]string

	// NegotiatedCurves maps TLS version to the negotiated key exchange curve name
	NegotiatedCurves map[string]string

	// ServerPrefersOwnCiphers indicates whether the TLS 1.2 server selected its
	// own cipher order instead of following the client's offered order.
	// A nil value means preference detection was disabled or inconclusive.
	ServerPrefersOwnCiphers *bool

	// MLKEMSupported indicates whether the endpoint accepted an ML-KEM
	// key exchange (hybrid or pure) when explicitly offered via active probing
	MLKEMSupported bool

	// SupportedPQGroups lists the post-quantum key exchange groups the
	// endpoint accepted when each was offered on its own (see PQGroups).
	SupportedPQGroups []string

	// PQPreferred reports whether the endpoint negotiates a post-quantum group
	// even when the client offers classical groups first. Nil when the
	// endpoint has no PQ support or the probe was inconclusive.
	PQPreferred *bool

	// Certificate details (from the first successful connection)
	Certificate *CertificateDetails

	// FailureReason classifies why the check failed (empty on success)
	FailureReason FailureReason

	// Check metadata
	CheckDuration time.Duration
}

// CertificateDetails contains parsed certificate information
type CertificateDetails struct {
	Issuer             string
	Subject            string
	NotBefore          time.Time
	NotAfter           time.Time
	DNSNames           []string
	IsExpired          bool
	DaysUntilExpiry    int
	HostnameMatch      bool
	ChainLength        int
	PublicKeyAlgorithm string
	PublicKeyBits      int
	SignatureAlgorithm string
	SerialNumber       string
	Fingerprint        string
	IPAddresses        []string
	// ChainPQC classifies the presented chain's use of post-quantum
	// signatures (Full, Partial or None).
	ChainPQC ChainPQC
	// ChainSignatureAlgorithms lists the signature algorithm of each presented
	// certificate, leaf first.
	ChainSignatureAlgorithms []string
	// Trusted reports whether the chain verified against the configured trust
	// roots. Nil means trust verification was not requested.
	Trusted *bool
	// TrustError explains why chain verification failed; empty when trusted.
	TrustError string
}

// ParseCertificate extracts CertificateDetails from an x509 certificate.
// The hostname parameter is used to check if the certificate is valid for the tested endpoint.
func ParseCertificate(cert *x509.Certificate, hostname string) *CertificateDetails {
	now := time.Now()
	daysUntilExpiry := int(cert.NotAfter.Sub(now).Hours() / 24)

	hostnameMatch := cert.VerifyHostname(hostname) == nil
	if !hostnameMatch {
		// Kubernetes services are reachable by short name (name.namespace) but certs
		// typically have the FQDN SANs (.svc, .svc.cluster.local). Try those suffixes
		// before declaring a mismatch.
		for _, suffix := range []string{".svc", ".svc.cluster.local"} {
			if cert.VerifyHostname(hostname+suffix) == nil {
				hostnameMatch = true
				break
			}
		}
	}

	return &CertificateDetails{
		Issuer:             cert.Issuer.String(),
		Subject:            cert.Subject.String(),
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		DNSNames:           cert.DNSNames,
		IsExpired:          now.After(cert.NotAfter),
		DaysUntilExpiry:    daysUntilExpiry,
		HostnameMatch:      hostnameMatch,
		PublicKeyAlgorithm: publicKeyAlgorithmName(cert),
		PublicKeyBits:      publicKeyBits(cert),
		SignatureAlgorithm: signatureAlgorithmName(cert),
		SerialNumber:       certSerialHex(cert),
		Fingerprint:        certFingerprintSHA256(cert),
		IPAddresses:        certIPAddresses(cert),
	}
}

func certSerialHex(cert *x509.Certificate) string {
	if cert.SerialNumber == nil {
		return ""
	}
	return cert.SerialNumber.Text(16)
}

func certFingerprintSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func certIPAddresses(cert *x509.Certificate) []string {
	if len(cert.IPAddresses) == 0 {
		return nil
	}
	out := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func publicKeyBits(cert *x509.Certificate) int {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen()
	case *ecdsa.PublicKey:
		return key.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 256
	default:
		return 0
	}
}
