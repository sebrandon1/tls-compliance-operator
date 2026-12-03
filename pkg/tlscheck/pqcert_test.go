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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

// issueCert creates a certificate for pub signed by signer. A nil parent makes
// it self-signed.
func issueCert(t *testing.T, cn string, isCA bool, pub crypto.PublicKey, signer crypto.Signer, parent *x509.Certificate) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		t.Fatalf("create %s certificate: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse %s certificate: %v", cn, err)
	}
	return cert
}

func newMLDSAKey(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("generate ML-DSA key: %v", err)
	}
	return key
}

func newECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	return key
}

func TestAnalyzeChain(t *testing.T) {
	pqCAKey := newMLDSAKey(t, mldsa.MLDSA87())
	pqCA := issueCert(t, "pq-ca", true, pqCAKey.PublicKey(), pqCAKey, nil)
	ecCAKey := newECDSAKey(t)
	ecCA := issueCert(t, "ec-ca", true, &ecCAKey.PublicKey, ecCAKey, nil)

	pqLeafKey := newMLDSAKey(t, mldsa.MLDSA65())
	ecLeafKey := newECDSAKey(t)

	tests := []struct {
		name        string
		chain       []*x509.Certificate
		wantPQC     ChainPQC
		wantSigAlgs []string
	}{
		{
			name:        "ML-DSA leaf issued by ML-DSA CA",
			chain:       []*x509.Certificate{issueCert(t, "leaf", false, pqLeafKey.PublicKey(), pqCAKey, pqCA), pqCA},
			wantPQC:     ChainPQCFull,
			wantSigAlgs: []string{"ML-DSA-87", "ML-DSA-87"},
		},
		{
			name:        "classical leaf issued by ML-DSA CA",
			chain:       []*x509.Certificate{issueCert(t, "leaf", false, &ecLeafKey.PublicKey, pqCAKey, pqCA)},
			wantPQC:     ChainPQCPartial,
			wantSigAlgs: []string{"ML-DSA-87"},
		},
		{
			name:        "ML-DSA leaf issued by ECDSA CA",
			chain:       []*x509.Certificate{issueCert(t, "leaf", false, pqLeafKey.PublicKey(), ecCAKey, ecCA), ecCA},
			wantPQC:     ChainPQCPartial,
			wantSigAlgs: []string{"ECDSA-SHA256", "ECDSA-SHA256"},
		},
		{
			name:        "classical chain",
			chain:       []*x509.Certificate{issueCert(t, "leaf", false, &ecLeafKey.PublicKey, ecCAKey, ecCA), ecCA},
			wantPQC:     ChainPQCNone,
			wantSigAlgs: []string{"ECDSA-SHA256", "ECDSA-SHA256"},
		},
		{
			name:    "empty chain",
			chain:   nil,
			wantPQC: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotPQC, gotSigAlgs := analyzeChain(tt.chain)
			if gotPQC != tt.wantPQC {
				t.Errorf("ChainPQC = %q, want %q", gotPQC, tt.wantPQC)
			}
			if !slices.Equal(gotSigAlgs, tt.wantSigAlgs) {
				t.Errorf("signature algorithms = %v, want %v", gotSigAlgs, tt.wantSigAlgs)
			}
		})
	}
}

func TestPublicKeyAlgorithmName_MLDSA(t *testing.T) {
	key := newMLDSAKey(t, mldsa.MLDSA44())
	cert := issueCert(t, "leaf", false, key.PublicKey(), key, nil)
	if got := publicKeyAlgorithmName(cert); got != "ML-DSA-44" {
		t.Errorf("publicKeyAlgorithmName() = %q, want ML-DSA-44", got)
	}
	details := ParseCertificate(cert, "127.0.0.1")
	if details.PublicKeyAlgorithm != "ML-DSA-44" || details.SignatureAlgorithm != "ML-DSA-44" {
		t.Errorf("ParseCertificate() algorithms = %q/%q, want ML-DSA-44/ML-DSA-44",
			details.PublicKeyAlgorithm, details.SignatureAlgorithm)
	}
}

// SLH-DSA is not parsed by crypto/x509, so the names come from the raw OIDs.
// These tests marshal just the structures the parsers read.
func TestPQNamesFromRawOIDs(t *testing.T) {
	slhSHAKE256f := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}
	rsaOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}

	spki := func(oid asn1.ObjectIdentifier) []byte {
		der, err := asn1.Marshal(subjectPublicKeyInfo{
			Algorithm: algorithmIdentifier{Algorithm: oid},
			PublicKey: asn1.BitString{Bytes: []byte{0}, BitLength: 8},
		})
		if err != nil {
			t.Fatalf("marshal SPKI: %v", err)
		}
		return der
	}
	certDER := func(oid asn1.ObjectIdentifier) []byte {
		der, err := asn1.Marshal(certificateOuter{
			TBSCertificate:     asn1.RawValue{FullBytes: []byte{0x30, 0x00}},
			SignatureAlgorithm: algorithmIdentifier{Algorithm: oid},
			SignatureValue:     asn1.BitString{Bytes: []byte{0}, BitLength: 8},
		})
		if err != nil {
			t.Fatalf("marshal certificate: %v", err)
		}
		return der
	}

	if got := pqNameFromSPKI(spki(slhSHAKE256f)); got != "SLH-DSA-SHAKE-256f" {
		t.Errorf("pqNameFromSPKI(SLH-DSA) = %q", got)
	}
	if got := pqNameFromSPKI(spki(rsaOID)); got != "" {
		t.Errorf("pqNameFromSPKI(RSA) = %q, want empty", got)
	}
	if got := pqNameFromCertificate(certDER(slhSHAKE256f)); got != "SLH-DSA-SHAKE-256f" {
		t.Errorf("pqNameFromCertificate(SLH-DSA) = %q", got)
	}
	if got := pqNameFromCertificate(certDER(rsaOID)); got != "" {
		t.Errorf("pqNameFromCertificate(RSA) = %q, want empty", got)
	}
	if got := pqNameFromSPKI([]byte{0xff}); got != "" {
		t.Errorf("pqNameFromSPKI(garbage) = %q, want empty", got)
	}
	if got := pqNameFromCertificate(nil); got != "" {
		t.Errorf("pqNameFromCertificate(nil) = %q, want empty", got)
	}
}

func TestIsPQSignatureAlgorithm(t *testing.T) {
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-256f"} {
		if !IsPQSignatureAlgorithm(name) {
			t.Errorf("IsPQSignatureAlgorithm(%q) = false", name)
		}
	}
	for _, name := range []string{"ML-DSA", "ECDSA", "SHA256-RSA", "Ed25519", ""} {
		if IsPQSignatureAlgorithm(name) {
			t.Errorf("IsPQSignatureAlgorithm(%q) = true", name)
		}
	}
}

// TestCheckEndpoint_MLDSACertificate runs a real TLS 1.3 handshake against a
// server presenting a self-signed ML-DSA-87 certificate.
func TestCheckEndpoint_MLDSACertificate(t *testing.T) {
	key := newMLDSAKey(t, mldsa.MLDSA87())
	cert := issueCert(t, "localhost", false, key.PublicKey(), key, nil)
	host, port, cleanup := startTLSServerWithConfig(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	})
	defer cleanup()

	result, err := NewTLSChecker(2*time.Second).CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.Certificate == nil {
		t.Fatal("expected certificate details")
	}
	got := result.Certificate
	if got.PublicKeyAlgorithm != "ML-DSA-87" || got.SignatureAlgorithm != "ML-DSA-87" {
		t.Errorf("algorithms = %q/%q, want ML-DSA-87/ML-DSA-87", got.PublicKeyAlgorithm, got.SignatureAlgorithm)
	}
	if got.ChainPQC != ChainPQCFull {
		t.Errorf("ChainPQC = %q, want Full", got.ChainPQC)
	}
	if grade := AssessKeyStrength(got.PublicKeyAlgorithm, got.PublicKeyBits, got.SignatureAlgorithm).Grade; grade != KeyStrengthStrong {
		t.Errorf("key strength = %s, want Strong", grade)
	}
}

func TestCheckEndpoint_ClassicalCertificateChainPQCNone(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServer(t, cert, tls.VersionTLS12, tls.VersionTLS13)
	defer cleanup()

	result, err := NewTLSChecker(2*time.Second).CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.Certificate == nil || result.Certificate.ChainPQC != ChainPQCNone {
		t.Fatalf("ChainPQC = %v, want None", result.Certificate)
	}
	if !slices.Equal(result.Certificate.ChainSignatureAlgorithms, []string{"ECDSA-SHA256"}) {
		t.Errorf("ChainSignatureAlgorithms = %v", result.Certificate.ChainSignatureAlgorithms)
	}
}

func TestParsePeerChain_Empty(t *testing.T) {
	if got := parsePeerChain(nil, "example.com"); got != nil {
		t.Errorf("parsePeerChain(nil) = %+v, want nil", got)
	}
}

// TestCheckEndpoint_STARTTLS_MLDSACertificate checks that STARTTLS probes share
// chain parsing with direct TLS probes, so a PQ chain is classified there too.
func TestCheckEndpoint_STARTTLS_MLDSACertificate(t *testing.T) {
	key := newMLDSAKey(t, mldsa.MLDSA87())
	cert := issueCert(t, "localhost", false, key.PublicKey(), key, nil)
	host, port, cleanup := startSTARTTLSServer(t, starttlsProtocolSMTP,
		tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key})
	defer cleanup()

	checker := checkerWithSTARTTLSOverride(3*time.Second, port, starttlsProtocolSMTP)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.Certificate == nil {
		t.Fatal("expected certificate details from the STARTTLS handshake")
	}
	got := result.Certificate
	if got.ChainPQC != ChainPQCFull || got.ChainLength != 1 {
		t.Errorf("ChainPQC/ChainLength = %q/%d, want Full/1", got.ChainPQC, got.ChainLength)
	}
	if !slices.Equal(got.ChainSignatureAlgorithms, []string{"ML-DSA-87"}) {
		t.Errorf("ChainSignatureAlgorithms = %v, want [ML-DSA-87]", got.ChainSignatureAlgorithms)
	}
}
