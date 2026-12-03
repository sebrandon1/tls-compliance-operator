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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/sebrandon1/tls-compliance-operator/pkg/hostvalidation"
)

// generateTestCert creates a self-signed certificate for testing
func generateTestCert(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test Org"},
			CommonName:   "localhost",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	parsedCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}, parsedCert
}

// startTLSServer starts a TLS server with the given min/max TLS versions
// startSilentServer accepts connections, reads whatever the client sends, and
// never replies. Each accepted connection signals on the returned channel once
// its first read completes. Connections are held until the test ends.
func startSilentServer(t *testing.T) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	t.Cleanup(func() {
		close(release)
		_ = ln.Close()
	})

	received := make(chan struct{}, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 1024)
				_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				_, _ = conn.Read(buf)
				select {
				case received <- struct{}{}:
				default:
				}
				<-release
			}()
		}
	}()
	return ln.Addr().String(), received
}

func startTLSServer(t *testing.T, cert tls.Certificate, minVersion, maxVersion uint16) (string, int, func()) {
	return startTLSServerWithCurves(t, cert, minVersion, maxVersion, nil)
}

// startTLSServerWithCurves starts a TLS server with explicit curve preferences
func startTLSServerWithCurves(t *testing.T, cert tls.Certificate, minVersion, maxVersion uint16, curves []tls.CurveID) (string, int, func()) {
	t.Helper()
	return startTLSServerWithConfig(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       minVersion,
		MaxVersion:       maxVersion,
		CurvePreferences: curves,
	})
}

// startTLSServerWithConfig starts a TLS listener that completes one handshake
// per connection and returns its host, port and a cleanup function.
func startTLSServerWithConfig(t *testing.T, tlsConfig *tls.Config) (string, int, func()) {
	t.Helper()

	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	if err != nil {
		t.Fatalf("failed to start TLS listener: %v", err)
	}

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			tlsConn, ok := conn.(*tls.Conn)
			if ok {
				_ = tlsConn.Handshake()
			}
			_ = conn.Close()
		}
	}()

	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() { _ = listener.Close() }
}

func TestTLSChecker_CheckEndpoint_RestrictedDial(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServer(t, cert, tls.VersionTLS12, tls.VersionTLS13)
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)

	if _, err := checker.CheckEndpoint(context.Background(), host, port); err != nil {
		t.Fatalf("unrestricted CheckEndpoint() error = %v", err)
	}

	// "localhost" exercises the post-resolution check, not just literal IPs.
	for _, h := range []string{host, "localhost"} {
		result, err := checker.CheckEndpoint(WithRestrictedDial(context.Background()), h, port)
		if !errors.Is(err, hostvalidation.ErrReservedAddress) {
			t.Fatalf("restricted CheckEndpoint(%s) error = %v, want ErrReservedAddress", h, err)
		}
		if result == nil || result.FailureReason != FailureReasonUnreachable {
			t.Errorf("restricted CheckEndpoint(%s) result = %+v, want FailureReasonUnreachable", h, result)
		}
		if result != nil && (result.SupportsTLS12 || result.SupportsTLS13) {
			t.Errorf("restricted CheckEndpoint(%s) completed a TLS handshake", h)
		}
	}
}

func TestTLSChecker_CheckEndpoint_TLS12Only(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServer(t, cert, tls.VersionTLS12, tls.VersionTLS12)
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}

	if !result.SupportsTLS12 {
		t.Error("expected TLS 1.2 to be supported")
	}
	if result.SupportsTLS10 {
		t.Error("expected TLS 1.0 to not be supported")
	}
	if result.SupportsTLS11 {
		t.Error("expected TLS 1.1 to not be supported")
	}
	if result.SupportsTLS13 {
		t.Error("expected TLS 1.3 to not be supported")
	}
	if result.Certificate == nil {
		t.Error("expected certificate info to be populated")
	}
	if result.Certificate != nil && result.Certificate.Subject == "" {
		t.Error("expected certificate subject to be populated")
	}
}

func TestTLSChecker_CheckEndpoint_TLS12And13(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServer(t, cert, tls.VersionTLS12, tls.VersionTLS13)
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}

	if !result.SupportsTLS12 {
		t.Error("expected TLS 1.2 to be supported")
	}
	if !result.SupportsTLS13 {
		t.Error("expected TLS 1.3 to be supported")
	}
	if result.SupportsTLS10 {
		t.Error("expected TLS 1.0 to not be supported")
	}
	if result.SupportsTLS11 {
		t.Error("expected TLS 1.1 to not be supported")
	}
	if len(result.NegotiatedCurves) == 0 {
		t.Error("expected negotiated curves to be populated")
	}
}

func TestTLSChecker_CheckEndpoint_Closed(t *testing.T) {
	checker := NewTLSChecker(500 * time.Millisecond)
	// Use a port that's not listening — should get connection refused (Closed)
	result, err := checker.CheckEndpoint(context.Background(), "127.0.0.1", 1)
	if err == nil {
		t.Error("expected error for closed endpoint")
	}
	if result == nil {
		t.Fatal("expected non-nil result even on error")
	}
	if result.FailureReason != FailureReasonClosed {
		t.Errorf("expected FailureReason=%q, got %q", FailureReasonClosed, result.FailureReason)
	}
}

func TestTLSChecker_CheckEndpoint_PlaintextHTTP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start plain TCP listener: %v", err)
	}
	defer func() { _ = listener.Close() }()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 1024)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
			_ = conn.Close()
		}
	}()

	addr := listener.Addr().(*net.TCPAddr)
	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), addr.IP.String(), addr.Port)
	if err == nil {
		t.Error("expected error for plaintext HTTP endpoint")
	}
	if result == nil {
		t.Fatal("expected non-nil result even on error")
	}
	if result.FailureReason != FailureReasonPlaintextHTTP {
		t.Errorf("expected FailureReason=%q, got %q", FailureReasonPlaintextHTTP, result.FailureReason)
	}
}

func TestTLSChecker_CheckEndpoint_NoTLS_NonHTTP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start plain TCP listener: %v", err)
	}
	defer func() { _ = listener.Close() }()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("\x00\x01\x02BINARY PROTOCOL\r\n"))
			_ = conn.Close()
		}
	}()

	addr := listener.Addr().(*net.TCPAddr)
	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), addr.IP.String(), addr.Port)
	if err == nil {
		t.Error("expected error for non-TLS endpoint")
	}
	if result == nil {
		t.Fatal("expected non-nil result even on error")
	}
	if result.FailureReason != FailureReasonNoTLS {
		t.Errorf("expected FailureReason=%q, got %q", FailureReasonNoTLS, result.FailureReason)
	}
}

func TestClassifyFailure(t *testing.T) {
	tests := []struct {
		name     string
		errors   []error
		expected FailureReason
	}{
		{
			name:     "no errors",
			errors:   nil,
			expected: FailureReasonUnreachable,
		},
		{
			name:     "connection refused - Closed",
			errors:   []error{connRefusedErr()},
			expected: FailureReasonClosed,
		},
		{
			name:     "timeout via net.Error - Timeout",
			errors:   []error{timeoutErr()},
			expected: FailureReasonTimeout,
		},
		{
			name:     "not TLS - RecordHeaderError",
			errors:   []error{tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}},
			expected: FailureReasonNoTLS,
		},
		{
			name:     "certificate required alert",
			errors:   []error{fmt.Errorf("remote error: %w", tls.AlertError(116))},
			expected: FailureReasonMutualTLSRequired,
		},
		{
			name:     "bad certificate alert",
			errors:   []error{fmt.Errorf("remote error: %w", tls.AlertError(42))},
			expected: FailureReasonMutualTLSRequired,
		},
		{
			name: "mTLS takes priority over NoTLS",
			errors: []error{
				tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"},
				fmt.Errorf("remote error: %w", tls.AlertError(116)),
			},
			expected: FailureReasonMutualTLSRequired,
		},
		{
			name: "mTLS takes priority over Closed",
			errors: []error{
				connRefusedErr(),
				fmt.Errorf("remote error: %w", tls.AlertError(116)),
			},
			expected: FailureReasonMutualTLSRequired,
		},
		{
			name: "NoTLS takes priority over Closed",
			errors: []error{
				connRefusedErr(),
				tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"},
			},
			expected: FailureReasonNoTLS,
		},
		{
			name: "Closed takes priority over Timeout",
			errors: []error{
				timeoutErr(),
				connRefusedErr(),
			},
			expected: FailureReasonClosed,
		},
		{
			name:     "unknown error falls through to Unreachable",
			errors:   []error{errors.New("some unknown network error")},
			expected: FailureReasonUnreachable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyFailure(tt.errors)
			if got != tt.expected {
				t.Errorf("classifyFailure() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestTLSChecker_CheckEndpoint_ContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	checker := NewTLSChecker(2 * time.Second)
	_, err := checker.CheckEndpoint(ctx, "127.0.0.1", 443)
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestTLSChecker_CipherSuites(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServer(t, cert, tls.VersionTLS12, tls.VersionTLS13)
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}

	if len(result.CipherSuites) == 0 {
		t.Error("expected cipher suites to be populated")
	}
}

func TestRateLimitedChecker(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServer(t, cert, tls.VersionTLS12, tls.VersionTLS13)
	defer cleanup()

	baseChecker := NewTLSChecker(2 * time.Second)
	checker := NewRateLimitedChecker(baseChecker, 100.0, 10)

	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("RateLimitedChecker.CheckEndpoint() error = %v", err)
	}
	if !result.SupportsTLS12 {
		t.Error("expected TLS 1.2 to be supported through rate limited checker")
	}
}

func TestParseCertificate(t *testing.T) {
	_, cert := generateTestCert(t)

	details := ParseCertificate(cert, "localhost")
	if details.Subject == "" {
		t.Error("expected subject to be populated")
	}
	if details.Issuer == "" {
		t.Error("expected issuer to be populated")
	}
	if details.IsExpired {
		t.Error("expected certificate to not be expired")
	}
	if details.DaysUntilExpiry < 0 {
		t.Error("expected positive days until expiry")
	}
	if len(details.DNSNames) == 0 {
		t.Error("expected DNS names to be populated")
	}
	if details.PublicKeyAlgorithm == "" {
		t.Error("expected public key algorithm to be populated")
	}
	if details.PublicKeyBits <= 0 {
		t.Errorf("expected positive public key bits, got %d", details.PublicKeyBits)
	}
	if details.SignatureAlgorithm == "" {
		t.Error("expected signature algorithm to be populated")
	}
	if details.SerialNumber != "1" {
		t.Errorf("serial = %q, want 1", details.SerialNumber)
	}
	if len(details.Fingerprint) != 64 {
		t.Errorf("fingerprint length = %d, want 64 hex chars", len(details.Fingerprint))
	}
	sum := sha256.Sum256(cert.Raw)
	if details.Fingerprint != hex.EncodeToString(sum[:]) {
		t.Errorf("fingerprint mismatch: got %s", details.Fingerprint)
	}
	if len(details.IPAddresses) != 1 || details.IPAddresses[0] != "127.0.0.1" {
		t.Errorf("IPAddresses = %v, want [127.0.0.1]", details.IPAddresses)
	}
}

func TestParseCertificate_CustomSerialAndIPv6SAN(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	serial := new(big.Int)
	serial.SetString("deadbeef", 16)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ip-only"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("2001:db8::1")},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	details := ParseCertificate(parsed, "2001:db8::1")
	if details.SerialNumber != "deadbeef" {
		t.Errorf("serial = %q, want deadbeef", details.SerialNumber)
	}
	sum := sha256.Sum256(parsed.Raw)
	if details.Fingerprint != hex.EncodeToString(sum[:]) {
		t.Errorf("fingerprint mismatch")
	}
	if len(details.IPAddresses) != 1 || details.IPAddresses[0] != "2001:db8::1" {
		t.Errorf("IPAddresses = %v, want [2001:db8::1]", details.IPAddresses)
	}
}

func TestParseCertificate_KubernetesSuffixMatch(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "api.openshift-apiserver.svc",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames: []string{
			"api.openshift-apiserver.svc",
			"api.openshift-apiserver.svc.cluster.local",
		},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	parsedCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	tests := []struct {
		name     string
		hostname string
		want     bool
	}{
		{"exact .svc match", "api.openshift-apiserver.svc", true},
		{"exact .svc.cluster.local match", "api.openshift-apiserver.svc.cluster.local", true},
		{"short name with suffix fallback", "api.openshift-apiserver", true},
		{"unrelated hostname", "other-service.default", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			details := ParseCertificate(parsedCert, tt.hostname)
			if details.HostnameMatch != tt.want {
				t.Errorf("ParseCertificate(%q).HostnameMatch = %v, want %v", tt.hostname, details.HostnameMatch, tt.want)
			}
		})
	}
}

func TestTLSChecker_ProbeMLKEM_Supported(t *testing.T) {
	cert, _ := generateTestCert(t)
	// Default CurvePreferences in Go 1.24+ include X25519MLKEM768
	host, port, cleanup := startTLSServer(t, cert, tls.VersionTLS13, tls.VersionTLS13)
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}

	if !result.SupportsTLS13 {
		t.Fatal("expected TLS 1.3 to be supported")
	}
	if !result.MLKEMSupported {
		t.Error("expected MLKEMSupported to be true (server uses Go defaults which include X25519MLKEM768)")
	}
}

func TestTLSChecker_ProbeMLKEM_NotSupported(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCurves(t, cert, tls.VersionTLS13, tls.VersionTLS13,
		[]tls.CurveID{tls.X25519, tls.CurveP256})
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}

	if !result.SupportsTLS13 {
		t.Fatal("expected TLS 1.3 to be supported")
	}
	if result.MLKEMSupported {
		t.Error("expected MLKEMSupported to be false (server only allows classical curves)")
	}
}

func TestTLSChecker_ProbeMLKEM_SecP256r1Only(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCurves(t, cert, tls.VersionTLS13, tls.VersionTLS13,
		[]tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256})
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}

	if !result.SupportsTLS13 {
		t.Fatal("expected TLS 1.3 to be supported")
	}
	if !result.MLKEMSupported {
		t.Error("expected MLKEMSupported to be true (server supports SecP256r1MLKEM768)")
	}
}

func TestTLSChecker_ProbeMLKEM_SecP384r1Only(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCurves(t, cert, tls.VersionTLS13, tls.VersionTLS13,
		[]tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384})
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}

	if !result.SupportsTLS13 {
		t.Fatal("expected TLS 1.3 to be supported")
	}
	if !result.MLKEMSupported {
		t.Error("expected MLKEMSupported to be true (server supports SecP384r1MLKEM1024)")
	}
}

func TestTLSChecker_ProbeMLKEM_TLS12Only(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServer(t, cert, tls.VersionTLS12, tls.VersionTLS12)
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}

	if result.MLKEMSupported {
		t.Error("expected MLKEMSupported to be false (TLS 1.2 only, probe should be skipped)")
	}
}

func TestNewTLSChecker_DefaultTimeout(t *testing.T) {
	checker := NewTLSChecker(0)
	if checker.Timeout != DefaultTimeout {
		t.Errorf("expected default timeout %v, got %v", DefaultTimeout, checker.Timeout)
	}
}

func TestTLSChecker_CertificateExpiry(t *testing.T) {
	cert, parsedCert := generateTestCert(t)
	_ = parsedCert

	host, port, cleanup := startTLSServer(t, cert, tls.VersionTLS12, tls.VersionTLS12)
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}

	if result.Certificate == nil {
		t.Fatal("expected certificate info to be populated")
	}

	if result.Certificate.IsExpired {
		t.Error("expected test certificate to not be expired")
	}

	// Test certificate is valid for 24 hours
	if result.Certificate.DaysUntilExpiry > 1 {
		t.Errorf("expected days until expiry to be 0 or 1, got %d", result.Certificate.DaysUntilExpiry)
	}
}

func generateCACert(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create CA certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse CA certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: key}, parsed
}

func TestTLSChecker_ClientCert_mTLSEndpoint(t *testing.T) {
	caCert, caParsed := generateCACert(t)

	caPool := x509.NewCertPool()
	caPool.AddCert(caParsed)

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{caCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}

	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	if err != nil {
		t.Fatalf("failed to start mTLS listener: %v", err)
	}
	defer func() { _ = listener.Close() }()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			tlsConn, ok := conn.(*tls.Conn)
			if ok {
				_ = tlsConn.Handshake()
			}
			_ = conn.Close()
		}
	}()

	addr := listener.Addr().(*net.TCPAddr)

	// Without client cert — should fail (the exact classification depends
	// on the TLS alert the server sends; we just verify it fails)
	checker := NewTLSChecker(2 * time.Second)
	_, err = checker.CheckEndpoint(context.Background(), addr.IP.String(), addr.Port)
	if err == nil {
		t.Fatal("expected error without client cert")
	}

	// With client cert — should succeed and report full TLS details
	checkerWithCert := NewTLSChecker(2 * time.Second)
	checkerWithCert.ClientCert = &caCert
	result, err := checkerWithCert.CheckEndpoint(context.Background(), addr.IP.String(), addr.Port)
	if err != nil {
		t.Fatalf("expected success with client cert, got error: %v", err)
	}
	if !result.SupportsTLS12 {
		t.Error("expected TLS 1.2 to be supported with client cert")
	}
	if result.Certificate == nil {
		t.Error("expected server certificate info to be populated")
	}
	if len(result.CipherSuites) == 0 {
		t.Error("expected cipher suites to be populated with client cert")
	}
}

func startTLSServerWithCipherSuites(t *testing.T, cert tls.Certificate, version uint16, cipherSuites []uint16) (string, int, func()) { //nolint:unparam // version is parameterized for reuse
	t.Helper()
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   version,
		MaxVersion:   version,
		CipherSuites: cipherSuites,
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	if err != nil {
		t.Fatalf("failed to start TLS listener: %v", err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if tlsConn, ok := conn.(*tls.Conn); ok {
				_ = tlsConn.Handshake()
			}
			_ = conn.Close()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() { _ = listener.Close() }
}

func startTLSServerWithCipherPreference(t *testing.T, cert tls.Certificate, cipherSuites []uint16) (string, int, func()) {
	t.Helper()
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: cipherSuites,
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	if err != nil {
		t.Fatalf("failed to start TLS listener: %v", err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if tlsConn, ok := conn.(*tls.Conn); ok {
				_ = tlsConn.Handshake()
			}
			_ = conn.Close()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() { _ = listener.Close() }
}

func TestTLSChecker_EnumerateCiphers_MultipleSuites(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCipherSuites(t, cert, tls.VersionTLS12, []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	})
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	suites := result.CipherSuites["TLS 1.2"]
	if len(suites) < 2 {
		t.Errorf("expected at least 2 cipher suites, got %d: %v", len(suites), suites)
	}
}

func TestTLSChecker_DetectCipherPreference_ServerOrder(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCipherPreference(t, cert, []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	})
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	checker.DetectCipherPreference = true
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.ServerPrefersOwnCiphers == nil || !*result.ServerPrefersOwnCiphers {
		t.Errorf("ServerPrefersOwnCiphers = %v, want true", result.ServerPrefersOwnCiphers)
	}
}

func TestClassifyCipherPreference(t *testing.T) {
	const firstID, secondID = 1, 2
	first := true
	second := false
	unknown := (*bool)(nil)
	tests := []struct {
		name string
		got  *bool
		want *bool
	}{
		{name: "server order", got: classifyCipherPreference(firstID, firstID, firstID, secondID), want: &first},
		{name: "client order", got: classifyCipherPreference(firstID, secondID, firstID, secondID), want: &second},
		{name: "inconclusive", got: classifyCipherPreference(secondID, firstID, firstID, secondID), want: unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got == nil || tt.want == nil {
				if tt.got != nil || tt.want != nil {
					t.Errorf("classifyCipherPreference() = %v, want %v", tt.got, tt.want)
				}
				return
			}
			if *tt.got != *tt.want {
				t.Errorf("classifyCipherPreference() = %v, want %v", *tt.got, *tt.want)
			}
		})
	}
}

func TestTLSChecker_DetectCipherPreference_Disabled(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCipherSuites(t, cert, tls.VersionTLS12, []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	})
	defer cleanup()

	result, err := NewTLSChecker(2*time.Second).CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.ServerPrefersOwnCiphers != nil {
		t.Errorf("ServerPrefersOwnCiphers = %v, want nil when disabled", result.ServerPrefersOwnCiphers)
	}
}

func TestTLSChecker_DetectCipherPreference_InconclusiveWithOneCipher(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCipherSuites(t, cert, tls.VersionTLS12, []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	})
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	checker.DetectCipherPreference = true
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.ServerPrefersOwnCiphers != nil {
		t.Errorf("ServerPrefersOwnCiphers = %v, want nil with one cipher", result.ServerPrefersOwnCiphers)
	}
}

func TestTLSChecker_EnumerateCiphers_Disabled(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCipherSuites(t, cert, tls.VersionTLS12, []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	})
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	checker.EnumerateCiphers = false
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	suites := result.CipherSuites["TLS 1.2"]
	if len(suites) != 1 {
		t.Errorf("expected 1 cipher suite with enumeration disabled, got %d: %v", len(suites), suites)
	}
}

func TestEnumerateCiphers_IterationCap(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCipherSuites(t, cert, tls.VersionTLS12, []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	})
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	suites := result.CipherSuites["TLS 1.2"]
	if len(suites) > maxCipherIterations+1 {
		t.Errorf("cipher enumeration exceeded cap: got %d suites, max allowed %d",
			len(suites), maxCipherIterations+1)
	}
}

func TestEnumerateCiphers_ContextCancellation(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCipherSuites(t, cert, tls.VersionTLS12, []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	})
	defer cleanup()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	checker := NewTLSChecker(2 * time.Second)
	_, err := checker.CheckEndpoint(ctx, host, port)
	if err == nil {
		t.Fatal("expected error from cancelled context, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestTLSChecker_ParallelProbes_ReducesLatency(t *testing.T) {
	timeout := 500 * time.Millisecond
	checker := NewTLSChecker(timeout)

	start := time.Now()
	// Port 1 is connection-refused (fast fail), but all probes run concurrently
	_, _ = checker.CheckEndpoint(context.Background(), "127.0.0.1", 1)
	elapsed := time.Since(start)

	// With sequential probes: 5 × timeout = 2.5s minimum
	// With parallel probes: ~1× timeout = 500ms
	// Allow 2× timeout as generous upper bound
	maxExpected := 2 * timeout
	if elapsed > maxExpected {
		t.Errorf("parallel probes took %v, expected less than %v (sequential would be ~%v)",
			elapsed, maxExpected, 5*timeout)
	}
}

func connRefusedErr() error {
	return &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Addr: &net.TCPAddr{
			IP:   net.IPv4(10, 0, 0, 1),
			Port: 443,
		},
		Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED},
	}
}

func timeoutErr() error {
	return &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Addr: &net.TCPAddr{
			IP:   net.IPv4(10, 0, 0, 1),
			Port: 443,
		},
		Err: &net.DNSError{IsTimeout: true},
	}
}

func TestProbeDeadline(t *testing.T) {
	const timeout = time.Second

	t.Run("no context deadline", func(t *testing.T) {
		before := time.Now()
		got := probeDeadline(context.Background(), timeout)
		if got.Before(before.Add(timeout)) || got.After(time.Now().Add(timeout)) {
			t.Errorf("got %v, want about now+%v", got, timeout)
		}
	})

	t.Run("earlier context deadline wins", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		ctxDeadline, _ := ctx.Deadline()
		if got := probeDeadline(ctx, timeout); !got.Equal(ctxDeadline) {
			t.Errorf("got %v, want context deadline %v", got, ctxDeadline)
		}
	})

	t.Run("later context deadline is capped by timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		got := probeDeadline(ctx, timeout)
		if got.After(time.Now().Add(timeout)) {
			t.Errorf("got %v, want no later than now+%v", got, timeout)
		}
	})
}

// generateServerCertSignedBy issues a leaf certificate for ip signed by ca.
func generateServerCertSignedBy(t *testing.T, ca tls.Certificate, caParsed *x509.Certificate, ip net.IP) tls.Certificate {
	t.Helper()

	caKey, ok := ca.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("CA private key is not ECDSA")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate server key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: ip.String()},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{ip},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caParsed, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("failed to sign server certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestTLSChecker_TrustVerification(t *testing.T) {
	caCert, caParsed := generateCACert(t)
	serverCert := generateServerCertSignedBy(t, caCert, caParsed, net.ParseIP("127.0.0.1"))
	host, port, cleanup := startTLSServer(t, serverCert, tls.VersionTLS12, 0)
	defer cleanup()

	trustedPool := x509.NewCertPool()
	trustedPool.AddCert(caParsed)

	checker := NewTLSChecker(2 * time.Second)
	checker.TrustRoots = trustedPool

	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.Certificate == nil || result.Certificate.Trusted == nil {
		t.Fatal("expected trust verification to be recorded")
	}
	if !*result.Certificate.Trusted {
		t.Errorf("expected a chain signed by the configured CA to be trusted, got error %q",
			result.Certificate.TrustError)
	}
	if result.Certificate.TrustError != "" {
		t.Errorf("expected no trust error, got %q", result.Certificate.TrustError)
	}
}

func TestTLSChecker_TrustVerification_RejectsUnknownCA(t *testing.T) {
	caCert, caParsed := generateCACert(t)
	serverCert := generateServerCertSignedBy(t, caCert, caParsed, net.ParseIP("127.0.0.1"))
	host, port, cleanup := startTLSServer(t, serverCert, tls.VersionTLS12, 0)
	defer cleanup()

	_, otherParsed := generateCACert(t)
	wrongPool := x509.NewCertPool()
	wrongPool.AddCert(otherParsed)

	checker := NewTLSChecker(2 * time.Second)
	checker.TrustRoots = wrongPool

	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.Certificate == nil || result.Certificate.Trusted == nil {
		t.Fatal("expected trust verification to be recorded")
	}
	if *result.Certificate.Trusted {
		t.Error("expected a chain from an unknown CA to be untrusted")
	}
	if result.Certificate.TrustError == "" {
		t.Error("expected a trust error for an unknown CA")
	}
}

func TestTLSChecker_TrustVerification_DisabledByDefault(t *testing.T) {
	caCert, caParsed := generateCACert(t)
	serverCert := generateServerCertSignedBy(t, caCert, caParsed, net.ParseIP("127.0.0.1"))
	host, port, cleanup := startTLSServer(t, serverCert, tls.VersionTLS12, 0)
	defer cleanup()

	result, err := NewTLSChecker(2*time.Second).
		CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.Certificate == nil {
		t.Fatal("expected certificate details")
	}
	if result.Certificate.Trusted != nil {
		t.Error("expected trust verification to be absent without --ca-cert")
	}
}

func TestTLSChecker_ProbePQGroups(t *testing.T) {
	tests := []struct {
		name          string
		serverCurves  []tls.CurveID
		wantGroups    []string
		wantPreferred *bool
	}{
		{
			name:          "classical only",
			serverCurves:  []tls.CurveID{tls.X25519, tls.CurveP256},
			wantGroups:    nil,
			wantPreferred: nil,
		},
		{
			name:          "pure MLKEM1024 only",
			serverCurves:  []tls.CurveID{tls.MLKEM1024},
			wantGroups:    []string{"MLKEM1024"},
			wantPreferred: new(true),
		},
		{
			name:          "CNSA 2.0 hybrid and pure",
			serverCurves:  []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.CurveP384},
			wantGroups:    []string{"SecP384r1MLKEM1024", "MLKEM1024"},
			wantPreferred: new(true),
		},
		{
			name:          "all PQ groups, PQ preferred",
			serverCurves:  []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519},
			wantGroups:    []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"},
			wantPreferred: new(true),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert, _ := generateTestCert(t)
			host, port, cleanup := startTLSServerWithCurves(t, cert, tls.VersionTLS13, tls.VersionTLS13, tt.serverCurves)
			defer cleanup()

			result, err := NewTLSChecker(2*time.Second).CheckEndpoint(context.Background(), host, port)
			if err != nil {
				t.Fatalf("CheckEndpoint() error = %v", err)
			}
			if !slices.Equal(result.SupportedPQGroups, tt.wantGroups) {
				t.Errorf("SupportedPQGroups = %v, want %v", result.SupportedPQGroups, tt.wantGroups)
			}
			// Regression: a server that only accepts pure MLKEM1024 must still
			// be detected as TLS 1.3, not reported as having no TLS.
			if !result.SupportsTLS13 {
				t.Error("expected SupportsTLS13 = true")
			}
			if result.MLKEMSupported != (len(tt.wantGroups) > 0) {
				t.Errorf("MLKEMSupported = %v, want %v", result.MLKEMSupported, len(tt.wantGroups) > 0)
			}
			switch {
			case tt.wantPreferred == nil && result.PQPreferred != nil:
				t.Errorf("PQPreferred = %v, want nil", *result.PQPreferred)
			case tt.wantPreferred != nil && result.PQPreferred == nil:
				t.Errorf("PQPreferred = nil, want %v", *tt.wantPreferred)
			case tt.wantPreferred != nil && *result.PQPreferred != *tt.wantPreferred:
				t.Errorf("PQPreferred = %v, want %v", *result.PQPreferred, *tt.wantPreferred)
			}
		})
	}
}

// TestTLSChecker_PQPreference_ClassicalPreferred simulates a server that
// supports X25519MLKEM768 but picks X25519 whenever the client offers it. Go's
// own server ignores CurvePreferences order, so GetConfigForClient narrows the
// groups per ClientHello instead.
func TestTLSChecker_PQPreference_ClassicalPreferred(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithConfig(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			curves := []tls.CurveID{tls.X25519MLKEM768}
			if slices.Contains(hello.SupportedCurves, tls.X25519) {
				curves = []tls.CurveID{tls.X25519}
			}
			return &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: curves,
			}, nil
		},
	})
	defer cleanup()

	result, err := NewTLSChecker(2*time.Second).CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if !slices.Equal(result.SupportedPQGroups, []string{"X25519MLKEM768"}) {
		t.Errorf("SupportedPQGroups = %v, want [X25519MLKEM768]", result.SupportedPQGroups)
	}
	if result.PQPreferred == nil || *result.PQPreferred {
		t.Errorf("PQPreferred = %v, want false", result.PQPreferred)
	}
}

func TestTLSChecker_ProbePQGroups_Unreachable(t *testing.T) {
	// A closed port fails every handshake, so no group is reported.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()

	if got := NewTLSChecker(time.Second).probePQGroups(context.Background(), addr, "127.0.0.1", "", nil); got != nil {
		t.Errorf("probePQGroups() = %v, want nil", got)
	}
}

func TestTLSChecker_TLS13Handshake_STARTTLSFailures(t *testing.T) {
	upgradeOK := func(net.Conn) error { return nil }

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()

	open, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = open.Close() })
	go func() {
		for {
			conn, err := open.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	tests := []struct {
		name    string
		addr    string
		upgrade func(net.Conn) error
	}{
		{name: "dial fails", addr: closedAddr, upgrade: upgradeOK},
		{name: "upgrade fails", addr: open.Addr().String(), upgrade: func(net.Conn) error { return errors.New("no STARTTLS") }},
		{name: "handshake fails", addr: open.Addr().String(), upgrade: upgradeOK},
	}
	c := NewTLSChecker(time.Second)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, ok := c.tls13Handshake(context.Background(), tt.addr, "127.0.0.1", PQGroups[:1], tt.upgrade); ok {
				t.Error("tls13Handshake() ok = true, want false")
			}
		})
	}
}

func TestTLSChecker_ProbePQGroups_WithClientCert(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startTLSServerWithCurves(t, cert, tls.VersionTLS13, tls.VersionTLS13,
		[]tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384})
	defer cleanup()

	checker := NewTLSChecker(2 * time.Second)
	checker.ClientCert = &cert
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if !slices.Equal(result.SupportedPQGroups, []string{"SecP384r1MLKEM1024"}) {
		t.Errorf("SupportedPQGroups = %v, want [SecP384r1MLKEM1024]", result.SupportedPQGroups)
	}
}
