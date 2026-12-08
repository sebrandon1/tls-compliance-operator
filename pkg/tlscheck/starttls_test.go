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
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"time"
)

// startSTARTTLSServer starts a fake STARTTLS server for the given protocol,
// returning host, port, and a cleanup function. The server performs the
// cleartext upgrade handshake and then serves TLS using cert.
func startSTARTTLSServer(t *testing.T, proto starttlsProtocol, cert tls.Certificate) (string, int, func()) {
	t.Helper()
	return startSTARTTLSServerFunc(t, func(conn net.Conn) { serveSTARTTLS(conn, proto, cert) })
}

// startSTARTTLSServerFunc starts a fake STARTTLS server that hands every
// accepted connection to serve, for cases the per-protocol handlers cannot
// express.
func startSTARTTLSServerFunc(t *testing.T, serve func(net.Conn)) (string, int, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()

	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() { _ = listener.Close() }
}

func serveSTARTTLS(conn net.Conn, proto starttlsProtocol, cert tls.Certificate) {
	defer conn.Close()
	switch proto {
	case starttlsProtocolSMTP:
		serveSMTP(conn, cert)
	case starttlsProtocolIMAP:
		serveIMAP(conn, cert)
	case starttlsProtocolLDAP:
		serveLDAP(conn, cert)
	case starttlsProtocolPostgres:
		servePostgres(conn, cert)
	case starttlsProtocolMySQL:
		serveMySQL(conn, cert)
	case starttlsProtocolPOP3:
		servePOP3(conn, cert)
	case starttlsProtocolLMTP:
		serveLMTP(conn, cert)
	case starttlsProtocolXMPP, starttlsProtocolXMPPServer:
		serveXMPP(conn, cert)
	case starttlsProtocolNNTP:
		serveNNTP(conn, cert)
	case starttlsProtocolSieve:
		serveSieve(conn, cert)
	case starttlsProtocolFTP:
		serveFTP(conn, cert)
	}
}

// tlsServerUpgrade hands conn to a TLS server and completes the handshake.
func tlsServerUpgrade(conn net.Conn, cert tls.Certificate) {
	upgraded := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	_ = upgraded.Handshake()
}

func serveMySQL(conn net.Conn, cert tls.Certificate) {
	// Initial handshake: 4-byte header, then protocol version 10 and filler.
	payload := []byte{0x0a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}
	header := []byte{byte(len(payload)), 0, 0, 0}
	_, _ = conn.Write(header)
	_, _ = conn.Write(payload)

	// Consume the SSLRequest (4-byte header + 32-byte payload).
	request := make([]byte, 36)
	_, _ = io.ReadFull(conn, request)
	tlsServerUpgrade(conn, cert)
}

func servePOP3(conn net.Conn, cert tls.Certificate) {
	fmt.Fprintf(conn, "+OK POP3 ready\r\n")
	r := bufio.NewReader(conn)
	_, _ = r.ReadString('\n') // consume STLS
	fmt.Fprintf(conn, "+OK Begin TLS negotiation\r\n")
	tlsServerUpgrade(conn, cert)
}

func serveLMTP(conn net.Conn, cert tls.Certificate) {
	fmt.Fprintf(conn, "220 test.example.com LMTP\r\n")
	r := bufio.NewReader(conn)
	_, _ = r.ReadString('\n') // consume LHLO
	fmt.Fprintf(conn, "250-test.example.com\r\n250-STARTTLS\r\n250 OK\r\n")
	_, _ = r.ReadString('\n') // consume STARTTLS
	fmt.Fprintf(conn, "220 Go ahead\r\n")
	tlsServerUpgrade(conn, cert)
}

func serveXMPP(conn net.Conn, cert tls.Certificate) {
	r := bufio.NewReader(conn)
	_, _ = r.ReadString('>') // consume the stream header
	fmt.Fprintf(conn, "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"+
		"</stream:features>")
	_, _ = r.ReadString('>') // consume the starttls request
	fmt.Fprintf(conn, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
	tlsServerUpgrade(conn, cert)
}

func serveNNTP(conn net.Conn, cert tls.Certificate) {
	fmt.Fprintf(conn, "200 NNTP ready\r\n")
	r := bufio.NewReader(conn)
	_, _ = r.ReadString('\n') // consume STARTTLS
	fmt.Fprintf(conn, "382 Continue with TLS\r\n")
	tlsServerUpgrade(conn, cert)
}

func serveSieve(conn net.Conn, cert tls.Certificate) {
	fmt.Fprintf(conn, "OK Sieve ready\r\n")
	r := bufio.NewReader(conn)
	_, _ = r.ReadString('\n') // consume STARTTLS
	fmt.Fprintf(conn, "OK Begin TLS negotiation\r\n")
	tlsServerUpgrade(conn, cert)
}

func serveFTP(conn net.Conn, cert tls.Certificate) {
	fmt.Fprintf(conn, "220 FTP ready\r\n")
	r := bufio.NewReader(conn)
	_, _ = r.ReadString('\n') // consume AUTH TLS
	fmt.Fprintf(conn, "234 Proceed with negotiation\r\n")
	tlsServerUpgrade(conn, cert)
}

func serveSMTP(conn net.Conn, cert tls.Certificate) {
	fmt.Fprintf(conn, "220 test.example.com ESMTP\r\n")
	r := bufio.NewReader(conn)
	_, _ = r.ReadString('\n') // consume EHLO
	fmt.Fprintf(conn, "250-test.example.com\r\n250-STARTTLS\r\n250 OK\r\n")
	_, _ = r.ReadString('\n') // consume STARTTLS
	fmt.Fprintf(conn, "220 Go ahead\r\n")
	upgradedConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	_ = upgradedConn.Handshake()
}

func serveIMAP(conn net.Conn, cert tls.Certificate) {
	fmt.Fprintf(conn, "* OK IMAP4rev1 Service Ready\r\n")
	r := bufio.NewReader(conn)
	_, _ = r.ReadString('\n') // consume STARTTLS
	fmt.Fprintf(conn, "a001 OK Begin TLS negotiation\r\n")
	upgradedConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	_ = upgradedConn.Handshake()
}

func serveLDAP(conn net.Conn, cert tls.Certificate) {
	// Read the StartTLS ExtendedRequest (31 bytes).
	buf := make([]byte, 64)
	_, _ = conn.Read(buf)
	// Send a minimal ExtendedResponse with resultCode = success (0).
	resp := []byte{
		0x30, 0x0c, // SEQUENCE (LDAPMessage), 12 bytes
		0x02, 0x01, 0x01, // INTEGER 1 (messageID)
		0x78, 0x07, // [APPLICATION 24] (extendedResp), 7 bytes
		0x0a, 0x01, 0x00, // ENUMERATED 0 (success)
		0x04, 0x00, // OCTET STRING "" (matchedDN)
		0x04, 0x00, // OCTET STRING "" (diagnosticMessage)
	}
	_, _ = conn.Write(resp)
	upgradedConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	_ = upgradedConn.Handshake()
}

func servePostgres(conn net.Conn, cert tls.Certificate) {
	// Read the 8-byte SSLRequest.
	buf := make([]byte, 8)
	_, _ = conn.Read(buf)
	// Send 'S' to indicate SSL is supported.
	_, _ = conn.Write([]byte{'S'})
	upgradedConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	_ = upgradedConn.Handshake()
}

// startSTARTTLSRefusedServer starts a server that rejects the STARTTLS upgrade
// but speaks plaintext on the socket (simulates a non-TLS-capable server).
func startSTARTTLSRefusedServer(t *testing.T, proto starttlsProtocol) (string, int, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go refuseSTARTTLS(conn, proto)
		}
	}()

	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() { _ = listener.Close() }
}

func refuseSTARTTLS(conn net.Conn, proto starttlsProtocol) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	switch proto {
	case starttlsProtocolSMTP:
		fmt.Fprintf(conn, "220 test.example.com ESMTP\r\n")
		_, _ = r.ReadString('\n') // consume EHLO
		// Advertise no STARTTLS capability.
		fmt.Fprintf(conn, "250-test.example.com\r\n250 OK\r\n")
	case starttlsProtocolIMAP:
		fmt.Fprintf(conn, "* OK IMAP4rev1 Service Ready\r\n")
		_, _ = r.ReadString('\n') // consume STARTTLS
		fmt.Fprintf(conn, "a001 NO STARTTLS not supported\r\n")
	case starttlsProtocolLDAP:
		buf := make([]byte, 64)
		_, _ = conn.Read(buf)
		// resultCode = unavailable (52 = 0x34): send a failure ExtendedResponse.
		resp := []byte{
			0x30, 0x0c,
			0x02, 0x01, 0x01,
			0x78, 0x07,
			0x0a, 0x01, 0x34,
			0x04, 0x00,
			0x04, 0x00,
		}
		_, _ = conn.Write(resp)
	case starttlsProtocolPostgres:
		buf := make([]byte, 8)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte{'N'})
	}
}

// checkerWithSTARTTLSOverride returns a TLSChecker that treats fakePort as
// speaking the given STARTTLS protocol, so CheckEndpoint exercises the full flow.
func checkerWithSTARTTLSOverride(timeout time.Duration, fakePort int, proto starttlsProtocol) *TLSChecker {
	c := NewTLSChecker(timeout)
	c.starttlsOverride = map[int]starttlsProtocol{fakePort: proto}
	return c
}

// --- Integration tests via CheckEndpoint ---

func TestCheckEndpoint_STARTTLS_SMTP(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startSTARTTLSServer(t, starttlsProtocolSMTP, cert)
	defer cleanup()

	checker := checkerWithSTARTTLSOverride(3*time.Second, port, starttlsProtocolSMTP)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.FailureReason != FailureReasonNone {
		t.Errorf("want FailureReasonNone, got %q", result.FailureReason)
	}
	if !result.SupportsTLS12 && !result.SupportsTLS13 {
		t.Error("expected TLS 1.2 or 1.3 support via STARTTLS")
	}
}

func TestCheckEndpoint_STARTTLS_IMAP(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startSTARTTLSServer(t, starttlsProtocolIMAP, cert)
	defer cleanup()

	checker := checkerWithSTARTTLSOverride(3*time.Second, port, starttlsProtocolIMAP)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.FailureReason != FailureReasonNone {
		t.Errorf("want FailureReasonNone, got %q", result.FailureReason)
	}
	if !result.SupportsTLS12 && !result.SupportsTLS13 {
		t.Error("expected TLS 1.2 or 1.3 support via STARTTLS")
	}
}

func TestCheckEndpoint_STARTTLS_LDAP(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startSTARTTLSServer(t, starttlsProtocolLDAP, cert)
	defer cleanup()

	checker := checkerWithSTARTTLSOverride(3*time.Second, port, starttlsProtocolLDAP)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.FailureReason != FailureReasonNone {
		t.Errorf("want FailureReasonNone, got %q", result.FailureReason)
	}
	if !result.SupportsTLS12 && !result.SupportsTLS13 {
		t.Error("expected TLS 1.2 or 1.3 support via STARTTLS")
	}
}

func TestCheckEndpoint_STARTTLS_Postgres(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startSTARTTLSServer(t, starttlsProtocolPostgres, cert)
	defer cleanup()

	checker := checkerWithSTARTTLSOverride(3*time.Second, port, starttlsProtocolPostgres)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.FailureReason != FailureReasonNone {
		t.Errorf("want FailureReasonNone, got %q", result.FailureReason)
	}
	if !result.SupportsTLS12 && !result.SupportsTLS13 {
		t.Error("expected TLS 1.2 or 1.3 support via STARTTLS")
	}
}

func TestCheckEndpoint_STARTTLS_TrustVerification(t *testing.T) {
	caCert, caParsed := generateCACert(t)
	serverCert := generateServerCertSignedBy(t, caCert, caParsed, net.ParseIP("127.0.0.1"))
	host, port, cleanup := startSTARTTLSServer(t, starttlsProtocolSMTP, serverCert)
	defer cleanup()

	trustedPool := x509.NewCertPool()
	trustedPool.AddCert(caParsed)

	checker := checkerWithSTARTTLSOverride(3*time.Second, port, starttlsProtocolSMTP)
	checker.TrustRoots = trustedPool

	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.Certificate == nil || result.Certificate.Trusted == nil {
		t.Fatal("expected trust verification to be recorded for a STARTTLS endpoint")
	}
	if !*result.Certificate.Trusted {
		t.Errorf("expected a chain signed by the configured CA to be trusted, got error %q",
			result.Certificate.TrustError)
	}
	if result.Certificate.TrustError != "" {
		t.Errorf("expected no trust error, got %q", result.Certificate.TrustError)
	}
}

func TestCheckEndpoint_STARTTLS_TrustVerification_RejectsUnknownCA(t *testing.T) {
	caCert, caParsed := generateCACert(t)
	serverCert := generateServerCertSignedBy(t, caCert, caParsed, net.ParseIP("127.0.0.1"))
	host, port, cleanup := startSTARTTLSServer(t, starttlsProtocolIMAP, serverCert)
	defer cleanup()

	_, otherParsed := generateCACert(t)
	wrongPool := x509.NewCertPool()
	wrongPool.AddCert(otherParsed)

	checker := checkerWithSTARTTLSOverride(3*time.Second, port, starttlsProtocolIMAP)
	checker.TrustRoots = wrongPool

	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.Certificate == nil || result.Certificate.Trusted == nil {
		t.Fatal("expected trust verification to be recorded for a STARTTLS endpoint")
	}
	if *result.Certificate.Trusted {
		t.Error("expected a chain from an unknown CA to be untrusted")
	}
	if result.Certificate.TrustError == "" {
		t.Error("expected a non-empty trust error for an unknown CA")
	}
}

func TestCheckEndpoint_STARTTLS_NoTrustRootsLeavesVerdictUnset(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startSTARTTLSServer(t, starttlsProtocolPostgres, cert)
	defer cleanup()

	checker := checkerWithSTARTTLSOverride(3*time.Second, port, starttlsProtocolPostgres)

	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if result.Certificate == nil {
		t.Fatal("expected a certificate to be recorded")
	}
	if result.Certificate.Trusted != nil {
		t.Errorf("expected no trust verdict without --ca-cert, got %v", *result.Certificate.Trusted)
	}
}

func TestCheckEndpoint_STARTTLS_UpgradeRefused(t *testing.T) {
	tests := []struct {
		name  string
		proto starttlsProtocol
	}{
		{"smtp", starttlsProtocolSMTP},
		{"imap", starttlsProtocolIMAP},
		{"ldap", starttlsProtocolLDAP},
		{"postgres", starttlsProtocolPostgres},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, port, cleanup := startSTARTTLSRefusedServer(t, tt.proto)
			defer cleanup()

			checker := checkerWithSTARTTLSOverride(3*time.Second, port, tt.proto)
			result, err := checker.CheckEndpoint(context.Background(), host, port)
			if err == nil {
				t.Fatal("expected error for refused STARTTLS")
			}
			if result.FailureReason == FailureReasonNone {
				t.Error("expected non-zero failure reason for refused STARTTLS")
			}
		})
	}
}

func TestCheckEndpoint_STARTTLS_UnknownPort(t *testing.T) {
	// Server that sends binary garbage; no STARTTLS override registered.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("\x00\x01BINARY\r\n"))
			conn.Close()
		}
	}()

	addr := listener.Addr().(*net.TCPAddr)
	checker := NewTLSChecker(2 * time.Second)
	result, err := checker.CheckEndpoint(context.Background(), addr.IP.String(), addr.Port)
	if err == nil {
		t.Fatal("expected error")
	}
	if result.FailureReason != FailureReasonNoTLS {
		t.Errorf("want FailureReasonNoTLS, got %q", result.FailureReason)
	}
}

func TestCheckEndpoint_STARTTLS_Timeout(t *testing.T) {
	// Silent server: accepts and does nothing.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// Hold the connection open without sending anything.
			time.Sleep(10 * time.Second)
			conn.Close()
		}
	}()

	addr := listener.Addr().(*net.TCPAddr)
	checker := checkerWithSTARTTLSOverride(200*time.Millisecond, addr.Port, starttlsProtocolSMTP)
	result, _ := checker.CheckEndpoint(context.Background(), addr.IP.String(), addr.Port)
	if result.FailureReason != FailureReasonTimeout {
		t.Errorf("want FailureReasonTimeout, got %q", result.FailureReason)
	}
}

func TestTrySTARTTLSVersion_ContextCancelledDuringUpgrade(t *testing.T) {
	// Silent server: the SMTP greeting never arrives, so the upgrade blocks on read.
	addr, received := startSilentServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	checker := NewTLSChecker(5 * time.Second)
	type probeOutcome struct {
		supported bool
		cipherID  uint16
		err       error
	}
	outcomeCh := make(chan probeOutcome, 1)
	go func() {
		supported, cipherID, _, _, _, _, _, err := checker.trySTARTTLSVersion(
			ctx, addr, "127.0.0.1", starttlsProtocolSMTP, tls.VersionTLS12)
		outcomeCh <- probeOutcome{supported: supported, cipherID: cipherID, err: err}
	}()

	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("probe did not connect")
	}

	cancel()
	select {
	case got := <-outcomeCh:
		if !errors.Is(got.err, context.Canceled) {
			t.Errorf("want context.Canceled, got %v", got.err)
		}
		if got.supported || got.cipherID != 0 {
			t.Errorf("cancelled probe reported supported=%v cipherID=%#x", got.supported, got.cipherID)
		}
	case <-time.After(time.Second):
		t.Fatal("STARTTLS upgrade did not return promptly after context cancellation")
	}
}

func TestTrySTARTTLSVersion_SilentServerHonorsTimeout(t *testing.T) {
	addr, _ := startSilentServer(t)

	// A long context deadline must not extend the per-probe timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	checker := NewTLSChecker(200 * time.Millisecond)

	start := time.Now()
	supported, _, _, _, _, _, _, err := checker.trySTARTTLSVersion(
		ctx, addr, "127.0.0.1", starttlsProtocolSMTP, tls.VersionTLS12)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("probe took %v, want it bounded by the 200ms probe timeout", elapsed)
	}
	if supported {
		t.Error("expected supported=false for a silent server")
	}
	if err == nil || ctx.Err() != nil {
		t.Errorf("want a per-probe timeout error with ctx still live, got err=%v ctxErr=%v", err, ctx.Err())
	}
}

// --- Unit tests for upgradeSTARTTLS per protocol ---

func TestUpgradeSTARTTLS_SMTP(t *testing.T) {
	cert, _ := generateTestCert(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		serveSMTP(conn, cert)
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := upgradeSTARTTLS(conn, starttlsProtocolSMTP); err != nil {
		t.Fatalf("SMTP upgrade failed: %v", err)
	}
}

func TestUpgradeSTARTTLS_IMAP(t *testing.T) {
	cert, _ := generateTestCert(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		serveIMAP(conn, cert)
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := upgradeSTARTTLS(conn, starttlsProtocolIMAP); err != nil {
		t.Fatalf("IMAP upgrade failed: %v", err)
	}
}

func TestUpgradeSTARTTLS_LDAP(t *testing.T) {
	cert, _ := generateTestCert(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		serveLDAP(conn, cert)
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := upgradeSTARTTLS(conn, starttlsProtocolLDAP); err != nil {
		t.Fatalf("LDAP upgrade failed: %v", err)
	}
}

func TestUpgradeSTARTTLS_Postgres(t *testing.T) {
	cert, _ := generateTestCert(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		servePostgres(conn, cert)
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := upgradeSTARTTLS(conn, starttlsProtocolPostgres); err != nil {
		t.Fatalf("Postgres upgrade failed: %v", err)
	}
}

func TestUpgradeSTARTTLS_PostgresRefused(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 8)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte{'N'})
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := upgradeSTARTTLS(conn, starttlsProtocolPostgres); err == nil {
		t.Fatal("expected error when postgres refuses SSL")
	}
}

func TestLDAPResultSuccess(t *testing.T) {
	tests := []struct {
		name string
		buf  []byte
		want bool
	}{
		{
			name: "success code zero",
			buf:  []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
			want: true,
		},
		{
			name: "non-zero result code",
			buf:  []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x34, 0x04, 0x00, 0x04, 0x00},
			want: false,
		},
		{
			name: "empty",
			buf:  []byte{},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ldapResultSuccess(tt.buf); got != tt.want {
				t.Errorf("ldapResultSuccess(%x) = %v, want %v", tt.buf, got, tt.want)
			}
		})
	}
}

// TestUpgradeSTARTTLS_UnknownProtocol covers the default branch in upgradeSTARTTLS.
func TestUpgradeSTARTTLS_UnknownProtocol(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	// upgradeSTARTTLS returns immediately for unknown protocols — no I/O needed.
	if err := upgradeSTARTTLS(client, starttlsProtocol(99)); err == nil {
		t.Fatal("expected error for unknown protocol, got nil")
	}
}

// TestExpectSMTP220_WrongCode covers the "unexpected smtp response" branch.
func TestExpectSMTP220_WrongCode(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	go func() {
		defer server.Close()
		fmt.Fprint(server, "550 Error\r\n")
	}()

	r := bufio.NewReader(client)
	if err := expectSMTP220(r); err == nil {
		t.Fatal("expected error when server sends wrong SMTP code, got nil")
	}
}

// TestExpectSMTP220_ShortResponse covers the len(line) < 4 branch.
func TestExpectSMTP220_ShortResponse(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	go func() {
		defer server.Close()
		fmt.Fprint(server, "OK\n")
	}()

	r := bufio.NewReader(client)
	if err := expectSMTP220(r); err == nil {
		t.Fatal("expected error for short SMTP response, got nil")
	}
}

// TestUpgradeSMTP_STARTTLSRejected covers the smtp: starttls response error path:
// server advertises STARTTLS but then rejects the STARTTLS command with 454.
func TestUpgradeSMTP_STARTTLSRejected(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		fmt.Fprint(conn, "220 test.example.com ESMTP\r\n")
		_, _ = r.ReadString('\n')
		fmt.Fprint(conn, "250-test.example.com\r\n250-STARTTLS\r\n250 OK\r\n")
		_, _ = r.ReadString('\n')
		fmt.Fprint(conn, "454 TLS not available\r\n")
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := upgradeSTARTTLS(conn, starttlsProtocolSMTP); err == nil {
		t.Fatal("expected error when STARTTLS command is rejected with 454, got nil")
	}
}

// TestUpgradeIMAP_BadGreeting covers the imap: unexpected greeting branch.
func TestUpgradeIMAP_BadGreeting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "* BAD Server not ready\r\n")
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := upgradeSTARTTLS(conn, starttlsProtocolIMAP); err == nil {
		t.Fatal("expected error for unexpected IMAP greeting, got nil")
	}
}

func TestUpgradeSTARTTLS_SSLRequest(t *testing.T) {
	// Verify the Postgres SSLRequest bytes are correct:
	// length = 8, magic = 80877103 (0x04D2162F).
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	received := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 8)
		n, _ := conn.Read(buf)
		received <- buf[:n]
		_, _ = conn.Write([]byte{'N'})
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = upgradeSTARTTLS(conn, starttlsProtocolPostgres)
	conn.Close()

	msg := <-received
	if len(msg) != 8 {
		t.Fatalf("expected 8-byte SSLRequest, got %d bytes", len(msg))
	}
	length := binary.BigEndian.Uint32(msg[0:4])
	magic := binary.BigEndian.Uint32(msg[4:8])
	if length != 8 {
		t.Errorf("SSLRequest length = %d, want 8", length)
	}
	if magic != 80877103 {
		t.Errorf("SSLRequest magic = %d, want 80877103", magic)
	}
}

func TestCheckEndpoint_STARTTLS_NewProtocols(t *testing.T) {
	protocols := []struct {
		name  string
		proto starttlsProtocol
	}{
		{"mysql", starttlsProtocolMySQL},
		{"pop3", starttlsProtocolPOP3},
		{"lmtp", starttlsProtocolLMTP},
		{"xmpp", starttlsProtocolXMPP},
		{"xmpp-server", starttlsProtocolXMPPServer},
		{"nntp", starttlsProtocolNNTP},
		{"sieve", starttlsProtocolSieve},
		{"ftp", starttlsProtocolFTP},
	}

	for _, tt := range protocols {
		t.Run(tt.name, func(t *testing.T) {
			cert, _ := generateTestCert(t)
			host, port, cleanup := startSTARTTLSServer(t, tt.proto, cert)
			defer cleanup()

			checker := checkerWithSTARTTLSOverride(3*time.Second, port, tt.proto)
			result, err := checker.CheckEndpoint(context.Background(), host, port)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if result.FailureReason != FailureReasonNone {
				t.Errorf("want FailureReasonNone, got %q", result.FailureReason)
			}
			if !result.SupportsTLS12 && !result.SupportsTLS13 {
				t.Error("expected TLS 1.2 or 1.3 support via STARTTLS")
			}
		})
	}
}

func TestSTARTTLSPortSet(t *testing.T) {
	got := STARTTLSPortSet(nil)
	if len(got) != len(defaultSTARTTLSPorts) {
		t.Errorf("built-in set has %d ports, want %d", len(got), len(defaultSTARTTLSPorts))
	}
	for port := range defaultSTARTTLSPorts {
		if !got[int32(port)] {
			t.Errorf("built-in port %d missing", port)
		}
	}

	got = STARTTLSPortSet(map[int]string{2525: "smtp", 587: "smtp"})
	if !got[2525] || !got[587] || len(got) != len(defaultSTARTTLSPorts)+1 {
		t.Errorf("with overrides: got %d ports (2525=%v), want built-ins plus 2525", len(got), got[2525])
	}
}

func TestParseSTARTTLSPorts(t *testing.T) {
	tests := []struct {
		name    string
		spec    string
		want    map[int]string
		wantErr bool
	}{
		{
			name: "single protocol and port",
			spec: "mysql=3306",
			want: map[int]string{3306: "mysql"},
		},
		{
			name: "multiple ports for one protocol",
			spec: "mysql=3306:3307",
			want: map[int]string{3306: "mysql", 3307: "mysql"},
		},
		{
			name: "multiple protocols",
			spec: "smtp=2525,ftp=2121",
			want: map[int]string{2525: "smtp", 2121: "ftp"},
		},
		{
			name: "later entry overrides an earlier port",
			spec: "smtp=2525,imap=2525",
			want: map[int]string{2525: "imap"},
		},
		{
			name: "case and whitespace are normalized",
			spec: " MySQL = 3306 ",
			want: map[int]string{3306: "mysql"},
		},
		{name: "unknown protocol", spec: "gopher=70", wantErr: true},
		{name: "missing separator", spec: "mysql", wantErr: true},
		{name: "port out of range", spec: "mysql=70000", wantErr: true},
		{name: "non-numeric port", spec: "mysql=abc", wantErr: true},
		{name: "empty spec", spec: " , ", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseSTARTTLSPorts(tt.spec)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseSTARTTLSPorts(%q) = %v, want error", tt.spec, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for port, name := range tt.want {
				if got[port] != name {
					t.Errorf("port %d = %q, want %q", port, got[port], name)
				}
			}
		})
	}
}

func TestResolveSTARTTLS_FlagOverrideBeatsDefault(t *testing.T) {
	c := NewTLSChecker(time.Second)
	c.STARTTLSPorts = map[int]string{3306: "ftp"}

	proto, ok := c.resolveSTARTTLS(3306)
	if !ok || proto != starttlsProtocolFTP {
		t.Errorf("resolveSTARTTLS(3306) = %v, %v; want the flag override (ftp)", proto, ok)
	}

	// An unmapped port still uses the built-in table.
	if proto, ok := c.resolveSTARTTLS(5432); !ok || proto != starttlsProtocolPostgres {
		t.Errorf("resolveSTARTTLS(5432) = %v, %v; want the default postgres", proto, ok)
	}
}

// TestCheckEndpoint_STARTTLS_PQGroups checks that PQ group enumeration runs
// over STARTTLS-upgraded connections, so ML-KEM support and the groups that
// policies such as CNSA 2.0 grade are reported for STARTTLS endpoints too.
func TestCheckEndpoint_STARTTLS_PQGroups(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startSTARTTLSServer(t, starttlsProtocolSMTP, cert)
	defer cleanup()

	result, err := checkerWithSTARTTLSOverride(3*time.Second, port, starttlsProtocolSMTP).CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckEndpoint() error = %v", err)
	}
	if !result.SupportsTLS13 {
		t.Fatal("expected TLS 1.3 over STARTTLS")
	}
	if !result.MLKEMSupported {
		t.Error("MLKEMSupported = false, want true over STARTTLS")
	}
	for _, want := range []string{"X25519MLKEM768", "SecP384r1MLKEM1024"} {
		if !slices.Contains(result.SupportedPQGroups, want) {
			t.Errorf("SupportedPQGroups = %v, want it to contain %s", result.SupportedPQGroups, want)
		}
	}
	if result.PQPreferred == nil || !*result.PQPreferred {
		t.Errorf("PQPreferred = %v, want true", result.PQPreferred)
	}
}

// serveXMPPStrict is the XMPP handler for a server that only answers a real
// stream header. serveXMPP keys on a single '>' byte, which a TLS ClientHello
// can contain by chance and then gets a plaintext reply; this one waits for
// the "<stream:stream" text, which a ClientHello cannot carry, so the plain TLS
// probes always time out and only STARTTLS can succeed. That is the shape of a
// real XMPP server, which speaks only after the client opens a stream.
func serveXMPPStrict(conn net.Conn, cert tls.Certificate) {
	defer conn.Close()

	r := bufio.NewReader(conn)
	if !readThrough(r, "<stream:stream") {
		return
	}
	_, _ = r.ReadString('>') // rest of the stream header
	fmt.Fprintf(conn, "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"+
		"</stream:features>")
	_, _ = r.ReadString('>') // consume the starttls request
	fmt.Fprintf(conn, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
	tlsServerUpgrade(conn, cert)
}

// readThrough reads until marker has been seen, returning false when the
// connection ends or the byte budget runs out first.
func readThrough(r *bufio.Reader, marker string) bool {
	window := make([]byte, 0, len(marker))
	for read := 0; read < 8192; read++ {
		b, err := r.ReadByte()
		if err != nil {
			return false
		}
		window = append(window, b)
		if len(window) > len(marker) {
			window = window[1:]
		}
		if string(window) == marker {
			return true
		}
	}
	return false
}

// TestCheckEndpoint_STARTTLSFallbackAfterTimeout covers a server that greets
// nothing until the client opens a stream: every plain TLS probe times out, so
// the endpoint is classified Timeout, and STARTTLS still has to be attempted.
// Before the fallback accepted FailureReasonTimeout, these endpoints were
// reported as failed checks without ever being probed (an XMPP server is a real
// example), which also made TestCheckEndpoint_STARTTLS_NewProtocols/xmpp flake.
func TestCheckEndpoint_STARTTLSFallbackAfterTimeout(t *testing.T) {
	cert, _ := generateTestCert(t)
	host, port, cleanup := startSTARTTLSServerFunc(t, func(conn net.Conn) {
		serveXMPPStrict(conn, cert)
	})
	defer cleanup()

	checker := checkerWithSTARTTLSOverride(300*time.Millisecond, port, starttlsProtocolXMPP)
	result, err := checker.CheckEndpoint(context.Background(), host, port)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.FailureReason != FailureReasonNone {
		t.Errorf("want FailureReasonNone after STARTTLS, got %q", result.FailureReason)
	}
	if !result.SupportsTLS12 && !result.SupportsTLS13 {
		t.Error("expected TLS 1.2 or 1.3 support via STARTTLS")
	}
}
