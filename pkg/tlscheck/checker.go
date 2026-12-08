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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"

	"github.com/sebrandon1/tls-compliance-operator/pkg/hostvalidation"
)

// Checker defines the interface for TLS endpoint checking
type Checker interface {
	CheckEndpoint(ctx context.Context, host string, port int) (*TLSCheckResult, error)
}

// DefaultTimeout is the default timeout for individual TLS connection attempts
const DefaultTimeout = 5 * time.Second

// probeDeadline returns the socket deadline for a single probe: the earlier of
// now+timeout and the context deadline, if any.
func probeDeadline(ctx context.Context, timeout time.Duration) time.Time {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

type restrictedDialKey struct{}

// WithRestrictedDial returns a context whose probes refuse to connect to
// reserved or internal addresses (see hostvalidation.DialControl). Use it for
// user-specified hosts; cluster-internal endpoints are expected to be private.
func WithRestrictedDial(ctx context.Context) context.Context {
	return context.WithValue(ctx, restrictedDialKey{}, true)
}

// netDialer returns the dialer every probe uses, enforcing WithRestrictedDial.
func (c *TLSChecker) netDialer(ctx context.Context) *net.Dialer {
	d := &net.Dialer{Timeout: c.Timeout}
	if restricted, _ := ctx.Value(restrictedDialKey{}).(bool); restricted {
		d.Control = hostvalidation.DialControl
	}
	return d
}

// dialProbe dials addr for a raw-socket probe. The connection's deadline is
// bounded by the per-probe timeout rather than the (possibly much longer) ctx
// deadline, and the connection is closed if ctx is cancelled so blocking reads
// return promptly. Call stop to detach the cancellation hook.
func (c *TLSChecker) dialProbe(ctx context.Context, addr string) (conn net.Conn, stop func() bool, err error) {
	conn, err = c.netDialer(ctx).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	stop = context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	_ = conn.SetDeadline(probeDeadline(ctx, c.Timeout))
	return conn, stop, nil
}

// maxCipherIterations caps the number of TLS connections made during cipher
// enumeration to prevent pathological cases against servers supporting many suites.
const maxCipherIterations = 20

// DefaultALPNProtos is the list of ALPN protocols offered during TLS probing.
var DefaultALPNProtos = []string{"h2", "http/1.1"}

// TLSChecker implements Checker using Go's crypto/tls
type TLSChecker struct {
	Timeout          time.Duration
	ClientCert       *tls.Certificate
	EnumerateCiphers bool
	// DetectCipherPreference probes whether a TLS 1.2 server chooses its own
	// cipher order instead of following the client's offered order.
	DetectCipherPreference bool
	// TrustRoots, when non-nil, makes each successful check additionally verify
	// the server certificate chain against these roots and record the verdict
	// on the certificate details. Probing stays non-verifying by default: the
	// operator reports capabilities, not trust.
	TrustRoots *x509.CertPool
	// STARTTLSPorts overrides the built-in STARTTLS port map, keyed by port
	// and valued by protocol name (see ParseSTARTTLSPorts).
	STARTTLSPorts map[int]string
	// starttlsOverride maps port numbers to STARTTLS protocols; used in tests
	// to register arbitrary ports without modifying the built-in port map.
	starttlsOverride map[int]starttlsProtocol
}

// NewTLSChecker creates a new TLSChecker with the given timeout
func NewTLSChecker(timeout time.Duration) *TLSChecker {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &TLSChecker{Timeout: timeout, EnumerateCiphers: true}
}

// tlsVersionInfo maps TLS version constants to their string names
var tlsVersionInfo = []struct {
	version uint16
	name    string
	field   func(*TLSCheckResult, bool)
}{
	{tls.VersionTLS10, "TLS 1.0", func(r *TLSCheckResult, v bool) { r.SupportsTLS10 = v }},
	{tls.VersionTLS11, "TLS 1.1", func(r *TLSCheckResult, v bool) { r.SupportsTLS11 = v }},
	{tls.VersionTLS12, "TLS 1.2", func(r *TLSCheckResult, v bool) { r.SupportsTLS12 = v }},
	{tls.VersionTLS13, "TLS 1.3", func(r *TLSCheckResult, v bool) { r.SupportsTLS13 = v }},
}

// versionProbeResult holds the outcome of a single TLS version probe.
type versionProbeResult struct {
	name                    string
	supported               bool
	cipherID                uint16
	cipherSuite             string
	curveName               string
	alpnProto               string
	cert                    *CertificateDetails
	err                     error
	cipherSuites            []string
	serverPrefersOwnCiphers *bool
	peerCerts               []*x509.Certificate
}

// verifyPeerChain validates the chain the server presented during one of the
// capability probes against roots, including the hostname. The probe handshake
// is non-verifying by design, so the decision is made here with the chain that
// handshake already captured: no second connection is needed and no TLS
// behavior changes.
func verifyPeerChain(peerCerts []*x509.Certificate, roots *x509.CertPool, host string) (bool, string) {
	if len(peerCerts) == 0 {
		return false, "server presented no certificate"
	}

	intermediates := x509.NewCertPool()
	for _, cert := range peerCerts[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := peerCerts[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       host,
	}); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// CheckEndpoint checks the TLS configuration of an endpoint.
// TLS version probes and the SSLv3 probe run concurrently to minimize
// wall-clock time for unreachable hosts (1× timeout instead of 5×).
func (c *TLSChecker) CheckEndpoint(ctx context.Context, host string, port int) (*TLSCheckResult, error) {
	start := time.Now()
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	c, allowedVersions := c.withOverrides(ctx)

	probeResults := make([]versionProbeResult, len(tlsVersionInfo))
	var ssl30Supported bool

	g, gctx := errgroup.WithContext(ctx)

	for i, vi := range tlsVersionInfo {
		if allowedVersions != nil && !allowedVersions[vi.version] {
			continue
		}
		g.Go(func() error {
			pr := &probeResults[i]
			pr.name = vi.name
			pr.supported, pr.cipherID, pr.cipherSuite, pr.curveName, pr.alpnProto, pr.cert, pr.peerCerts, pr.err =
				c.tryTLSVersion(gctx, addr, host, vi.version)
			if pr.supported && pr.err == nil && pr.cipherSuite != "" && c.EnumerateCiphers && vi.version < tls.VersionTLS13 {
				pr.cipherSuites = c.enumerateCiphers(gctx, addr, host, vi.version, pr.cipherID)
				if c.DetectCipherPreference && vi.version == tls.VersionTLS12 {
					pr.serverPrefersOwnCiphers = c.detectCipherPreference(gctx, addr, host, pr.cipherSuites)
				}
			}
			return nil
		})
	}

	// A version restriction means "probe only these versions", so the SSLv3
	// probe is skipped too: SSL 3.0 is not part of the restrictable set.
	if allowedVersions == nil {
		g.Go(func() error {
			ssl30Supported = c.ProbeSSL30(gctx, addr)
			return nil
		})
	}

	_ = g.Wait()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	result := &TLSCheckResult{
		CipherSuites:     make(map[string][]string),
		ALPNProtocols:    make(map[string]string),
		NegotiatedCurves: make(map[string]string),
		SupportsSSL30:    ssl30Supported,
	}

	anySuccess := false
	var lastErrors []error

	for i := range probeResults {
		pr := &probeResults[i]
		tlsVersionInfo[i].field(result, pr.supported)

		if pr.supported && pr.err == nil {
			anySuccess = true
			if len(pr.cipherSuites) > 0 {
				result.CipherSuites[pr.name] = pr.cipherSuites
			} else if pr.cipherSuite != "" {
				result.CipherSuites[pr.name] = []string{pr.cipherSuite}
			}
			if pr.alpnProto != "" {
				result.ALPNProtocols[pr.name] = pr.alpnProto
			}
			if pr.curveName != "" {
				result.NegotiatedCurves[pr.name] = pr.curveName
			}
			if pr.serverPrefersOwnCiphers != nil {
				result.ServerPrefersOwnCiphers = pr.serverPrefersOwnCiphers
			}
			if pr.cert != nil && result.Certificate == nil {
				result.Certificate = pr.cert
				if c.TrustRoots != nil {
					trusted, trustErr := verifyPeerChain(pr.peerCerts, c.TrustRoots, host)
					result.Certificate.Trusted = &trusted
					result.Certificate.TrustError = trustErr
				}
			}
		} else if pr.supported && pr.err != nil {
			anySuccess = true
			lastErrors = append(lastErrors, pr.err)
		} else if pr.err != nil {
			lastErrors = append(lastErrors, pr.err)
		}
	}

	c.detectPQGroups(ctx, result, addr, host, nil)

	result.CheckDuration = time.Since(start)

	if !anySuccess {
		for _, err := range lastErrors {
			if errors.Is(err, hostvalidation.ErrReservedAddress) {
				result.FailureReason = FailureReasonUnreachable
				return result, fmt.Errorf("endpoint %s not probed: %w", addr, err)
			}
		}
		result.FailureReason = classifyFailure(lastErrors)
		if result.FailureReason == FailureReasonNoTLS && c.probeHTTP(ctx, addr, host) {
			result.FailureReason = FailureReasonPlaintextHTTP
			return result, fmt.Errorf("endpoint %s is serving plaintext HTTP without TLS", addr)
		}
		// Servers that speak last send nothing in reply to a TLS ClientHello:
		// Postgres and LDAP do not greet, and an XMPP server waits for a stream
		// header. Depending on the server that surfaces as Unreachable (it
		// closes at once) or Timeout (it stays silent until the probe
		// deadline), so attempt STARTTLS for either when the port uses it.
		if result.FailureReason == FailureReasonNoTLS ||
			result.FailureReason == FailureReasonUnreachable ||
			result.FailureReason == FailureReasonTimeout {
			if proto, ok := c.resolveSTARTTLS(port); ok {
				if starttlsResult := c.probeSTARTTLS(ctx, addr, host, proto); starttlsResult != nil {
					starttlsResult.CheckDuration = time.Since(start)
					return starttlsResult, nil
				}
			}
		}
		return result, fmt.Errorf("could not establish TLS connection to %s on any TLS version", addr)
	}

	if len(lastErrors) > 0 && classifyFailure(lastErrors) == FailureReasonMutualTLSRequired {
		result.FailureReason = FailureReasonMutualTLSRequired
		return result, fmt.Errorf("endpoint %s requires mutual TLS (client certificate)", addr)
	}

	return result, nil
}

// TLS alert codes for mTLS detection.
const (
	alertBadCertificate      tls.AlertError = 42
	alertCertificateRequired tls.AlertError = 116
)

// classifyFailure analyzes TLS connection errors to determine the failure category.
// Priority order: mTLS > NoTLS > Closed > Timeout > Filtered > Unreachable.
func classifyFailure(errs []error) FailureReason {
	if len(errs) == 0 {
		return FailureReasonUnreachable
	}

	var hasNoTLS, hasMTLS, hasTimeout, hasClosed bool

	for _, err := range errs {
		if isMTLSError(err) {
			hasMTLS = true
		}

		var recordErr tls.RecordHeaderError
		if errors.As(err, &recordErr) {
			hasNoTLS = true
		}

		if errors.Is(err, syscall.ECONNREFUSED) {
			hasClosed = true
		}

		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			hasTimeout = true
		}
	}

	if hasMTLS {
		return FailureReasonMutualTLSRequired
	}
	if hasNoTLS {
		return FailureReasonNoTLS
	}
	if hasClosed {
		return FailureReasonClosed
	}
	if hasTimeout {
		return FailureReasonTimeout
	}

	return FailureReasonUnreachable
}

func isMTLSError(err error) bool {
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return alertErr == alertBadCertificate || alertErr == alertCertificateRequired
	}
	return false
}

// tryTLSVersion attempts to connect with a specific TLS version
func (c *TLSChecker) tryTLSVersion(
	ctx context.Context, addr, serverName string, version uint16,
) (supported bool, cipherSuiteID uint16, cipherSuite string, curveName string, alpnProto string,
	cert *CertificateDetails, peerCerts []*x509.Certificate, err error) {
	dialer := &tls.Dialer{
		NetDialer: c.netDialer(ctx),
		Config: &tls.Config{
			MinVersion:         version,
			MaxVersion:         version,
			InsecureSkipVerify: true,
			ServerName:         serverName,
			NextProtos:         DefaultALPNProtos,
		},
	}
	if c.ClientCert != nil {
		dialer.Config.Certificates = []tls.Certificate{*c.ClientCert}
	}
	if version == tls.VersionTLS13 {
		dialer.Config.CurvePreferences = allKeyExchangeGroups
	}

	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if isMTLSError(err) {
			return true, 0, "", "", "", nil, nil, err
		}
		return false, 0, "", "", "", nil, nil, err
	}
	defer rawConn.Close()
	conn, ok := rawConn.(*tls.Conn)
	if !ok {
		return false, 0, "", "", "", nil, nil, fmt.Errorf("unexpected connection type from TLS dialer")
	}
	state := conn.ConnectionState()
	cipherSuiteName := tls.CipherSuiteName(state.CipherSuite)

	// Get negotiated curve name (zero value means RSA key exchange, no curve)
	var curve string
	if state.CurveID != 0 {
		curve = state.CurveID.String()
	}

	certDetails := parsePeerChain(state.PeerCertificates, serverName)

	return true, state.CipherSuite, cipherSuiteName, curve, state.NegotiatedProtocol, certDetails, state.PeerCertificates, nil
}

func (c *TLSChecker) enumerateCiphers(ctx context.Context, addr, serverName string, version, firstCipherID uint16) []string {
	allSuites := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	discovered := []string{tls.CipherSuiteName(firstCipherID)}
	seenIDs := map[uint16]bool{firstCipherID: true}
	dialer := c.netDialer(ctx)

	for range maxCipherIterations {
		select {
		case <-ctx.Done():
			return discovered
		default:
		}

		var remaining []uint16
		for _, cs := range allSuites {
			if !seenIDs[cs.ID] {
				remaining = append(remaining, cs.ID)
			}
		}
		if len(remaining) == 0 {
			break
		}

		tlsConfig := &tls.Config{
			MinVersion:         version,
			MaxVersion:         version,
			InsecureSkipVerify: true,
			ServerName:         serverName,
			CipherSuites:       remaining,
		}
		if c.ClientCert != nil {
			tlsConfig.Certificates = []tls.Certificate{*c.ClientCert}
		}

		conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsConfig)
		if err != nil {
			break
		}

		state := conn.ConnectionState()
		conn.Close()
		if seenIDs[state.CipherSuite] {
			break
		}
		seenIDs[state.CipherSuite] = true
		discovered = append(discovered, tls.CipherSuiteName(state.CipherSuite))
	}

	return discovered
}

// detectCipherPreference compares the server's selection when the first two
// discovered cipher suites are offered in opposite orders. TLS 1.2 servers
// that prefer their own order select the same suite in both handshakes, while
// client-order servers select the first offered suite each time.
func (c *TLSChecker) detectCipherPreference(ctx context.Context, addr, serverName string, cipherNames []string) *bool {
	if len(cipherNames) < 2 {
		return nil
	}

	var firstID, secondID uint16
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		switch tls.CipherSuiteName(suite.ID) {
		case cipherNames[0]:
			firstID = suite.ID
		case cipherNames[1]:
			secondID = suite.ID
		}
	}
	if firstID == 0 || secondID == 0 {
		return nil
	}

	negotiate := func(cipherSuites []uint16) (uint16, error) {
		dialer := &tls.Dialer{
			NetDialer: c.netDialer(ctx),
			Config: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				MaxVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true, // lgtm[go/disabled-certificate-check]
				ServerName:         serverName,
				CipherSuites:       cipherSuites, // lgtm[go/insecure-tls]
			},
		}
		if c.ClientCert != nil {
			dialer.Config.Certificates = []tls.Certificate{*c.ClientCert}
		}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return 0, err
		}
		defer conn.Close()
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			return 0, fmt.Errorf("unexpected connection type from TLS dialer")
		}
		return tlsConn.ConnectionState().CipherSuite, nil
	}

	first, err := negotiate([]uint16{firstID, secondID})
	if err != nil {
		return nil
	}
	second, err := negotiate([]uint16{secondID, firstID})
	if err != nil {
		return nil
	}
	return classifyCipherPreference(first, second, firstID, secondID)
}

func classifyCipherPreference(first, second, firstID, secondID uint16) *bool {
	if first == second {
		value := true
		return &value
	}
	if first == firstID && second == secondID {
		value := false
		return &value
	}
	return nil
}

// allKeyExchangeGroups enables every group Go supports, including pure
// MLKEM1024, which Go leaves disabled by default. Without it a server that
// only accepts MLKEM1024 would fail the TLS 1.3 probe entirely.
var allKeyExchangeGroups = append(slices.Clone(PQGroups), tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521)

// tls13Handshake performs a TLS 1.3 handshake offering only the given key
// exchange groups, in order, and returns the negotiated group. ok is false when
// the handshake fails, which includes the server accepting none of the groups.
func (c *TLSChecker) tls13Handshake(ctx context.Context, addr, serverName string, curves []tls.CurveID, upgrade func(net.Conn) error) (tls.CurveID, bool) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   curves,
		InsecureSkipVerify: true,
		ServerName:         serverName,
	}
	if c.ClientCert != nil {
		cfg.Certificates = []tls.Certificate{*c.ClientCert}
	}

	if upgrade == nil {
		dialer := &tls.Dialer{NetDialer: c.netDialer(ctx), Config: cfg}
		rawConn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return 0, false
		}
		defer rawConn.Close()
		conn, ok := rawConn.(*tls.Conn)
		if !ok {
			return 0, false
		}
		return conn.ConnectionState().CurveID, true
	}

	rawConn, stopCancel, err := c.dialProbe(ctx, addr)
	if err != nil {
		return 0, false
	}
	upgradeErr := upgrade(rawConn)
	stopCancel()
	if upgradeErr != nil {
		_ = rawConn.Close()
		return 0, false
	}
	conn := tls.Client(rawConn, cfg)
	defer conn.Close()
	if err := conn.HandshakeContext(ctx); err != nil {
		return 0, false
	}
	return conn.ConnectionState().CurveID, true
}

// detectPQGroups records which post-quantum groups a TLS 1.3 endpoint accepts,
// whether ML-KEM is supported, and whether the server prefers a PQ group.
// upgrade, when set, runs the STARTTLS exchange on each probe connection.
func (c *TLSChecker) detectPQGroups(ctx context.Context, result *TLSCheckResult, addr, host string, upgrade func(net.Conn) error) {
	if !result.SupportsTLS13 || ctx.Err() != nil {
		return
	}
	negotiated := result.NegotiatedCurves["TLS 1.3"]
	result.SupportedPQGroups = c.probePQGroups(ctx, addr, host, negotiated, upgrade)
	result.MLKEMSupported = len(result.SupportedPQGroups) > 0
	if result.MLKEMSupported && negotiated != "" {
		// The TLS 1.3 probe offers every PQ and classical group at once, as
		// a modern client does, so its negotiated group shows whether the
		// server prefers post-quantum key exchange.
		preferred := IsPQGroup(negotiated)
		result.PQPreferred = &preferred
	}
}

// probePQGroups offers each post-quantum group in PQGroups on its own, in
// parallel, and returns the names of the groups the server accepted, in
// PQGroups order. negotiated is the group the TLS 1.3 probe already agreed on;
// it is known to be accepted and is not probed again. upgrade is passed to
// tls13Handshake for STARTTLS endpoints.
func (c *TLSChecker) probePQGroups(ctx context.Context, addr, serverName, negotiated string, upgrade func(net.Conn) error) []string {
	accepted := make([]bool, len(PQGroups))
	var wg sync.WaitGroup
	for i, group := range PQGroups {
		if group.String() == negotiated {
			accepted[i] = true
			continue
		}
		wg.Go(func() {
			got, ok := c.tls13Handshake(ctx, addr, serverName, []tls.CurveID{group}, upgrade)
			accepted[i] = ok && got == group
		})
	}
	wg.Wait()

	var groups []string
	for i, group := range PQGroups {
		if accepted[i] {
			groups = append(groups, group.String())
		}
	}
	return groups
}

// RateLimitedChecker wraps a Checker with rate limiting
type RateLimitedChecker struct {
	checker Checker
	limiter *rate.Limiter
}

// NewRateLimitedChecker creates a new RateLimitedChecker
func NewRateLimitedChecker(checker Checker, ratePerSecond float64, burst int) *RateLimitedChecker {
	return &RateLimitedChecker{
		checker: checker,
		limiter: rate.NewLimiter(rate.Limit(ratePerSecond), burst),
	}
}

// CheckEndpoint rate-limits and then delegates to the wrapped checker
func (r *RateLimitedChecker) CheckEndpoint(ctx context.Context, host string, port int) (*TLSCheckResult, error) {
	if err := r.limiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate limiter wait failed: %w", err)
	}
	return r.checker.CheckEndpoint(ctx, host, port)
}
