package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

var tlsVersionMap = map[string]uint16{
	"1.0": tls.VersionTLS10,
	"1.1": tls.VersionTLS11,
	"1.2": tls.VersionTLS12,
	"1.3": tls.VersionTLS13,
}

func main() {
	cfg := loadConfig()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"status":       "ok",
			"tls_enabled":  cfg.tlsEnabled,
			"min_version":  cfg.minVersion,
			"max_version":  cfg.maxVersion,
			"mtls":         cfg.mtlsRequired,
			"port":         cfg.port,
			"cert_expired": cfg.certExpired,
			"cert_cn":      cfg.certCN,
		})
	})

	addr := net.JoinHostPort(cfg.listenAddr, strconv.Itoa(cfg.port))

	if !cfg.tlsEnabled {
		log.Printf("Serving plain HTTP on %s", addr)
		log.Fatal(http.ListenAndServe(addr, mux))
		return
	}

	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		log.Fatalf("Failed to build TLS config: %v", err)
	}

	if cfg.starttlsProtocol != "" {
		log.Printf("Serving %s STARTTLS on %s (min=%s max=%s)", cfg.starttlsProtocol, addr, cfg.minVersion, cfg.maxVersion)
		log.Fatal(serveSTARTTLS(addr, cfg.starttlsProtocol, tlsCfg))
		return
	}

	server := &http.Server{
		Addr:      addr,
		Handler:   mux,
		TLSConfig: tlsCfg,
	}

	log.Printf("Serving TLS on %s (min=%s max=%s mtls=%v expired=%v cn=%s)", addr, cfg.minVersion, cfg.maxVersion, cfg.mtlsRequired, cfg.certExpired, cfg.certCN)
	log.Fatal(server.ListenAndServeTLS("", ""))
}

type config struct {
	starttlsProtocol string
	minVersion       string
	maxVersion       string
	tlsEnabled       bool
	mtlsRequired     bool
	disableMLKEM     bool
	kexGroups        string
	certKeyType      string
	certChain        string
	port             int
	listenAddr       string
	certExpired      bool
	certExpiryHours  int
	certCN           string
}

func loadConfig() config {
	cfg := config{
		minVersion:       envOrDefault("TLS_MIN_VERSION", "1.2"),
		maxVersion:       envOrDefault("TLS_MAX_VERSION", "1.3"),
		tlsEnabled:       envOrDefault("TLS_ENABLED", "true") == "true",
		mtlsRequired:     envOrDefault("MTLS_REQUIRED", "false") == "true",
		disableMLKEM:     envOrDefault("DISABLE_MLKEM", "false") == "true",
		kexGroups:        os.Getenv("KEX_GROUPS"),
		certKeyType:      envOrDefault("CERT_KEY_TYPE", "ecdsa"),
		certChain:        os.Getenv("CERT_CHAIN"),
		certExpired:      envOrDefault("CERT_EXPIRED", "false") == "true",
		certCN:           envOrDefault("CERT_CN", "tls-test-server"),
		starttlsProtocol: envOrDefault("STARTTLS_PROTOCOL", ""),
		listenAddr:       os.Getenv("LISTEN_ADDR"),
	}

	if h := os.Getenv("CERT_EXPIRY_HOURS"); h != "" {
		v, err := strconv.Atoi(h)
		if err != nil {
			log.Fatalf("Invalid CERT_EXPIRY_HOURS: %s", h)
		}
		cfg.certExpiryHours = v
	}

	portStr := os.Getenv("LISTEN_PORT")
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil {
			log.Fatalf("Invalid LISTEN_PORT: %s", portStr)
		}
		cfg.port = p
	} else if cfg.tlsEnabled {
		cfg.port = 8443
	} else {
		cfg.port = 8080
	}

	return cfg
}

func envOrDefault(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

func buildTLSConfig(cfg config) (*tls.Config, error) {
	minVer, ok := tlsVersionMap[cfg.minVersion]
	if !ok {
		return nil, fmt.Errorf("unknown TLS min version: %s", cfg.minVersion)
	}
	maxVer, ok := tlsVersionMap[cfg.maxVersion]
	if !ok {
		return nil, fmt.Errorf("unknown TLS max version: %s", cfg.maxVersion)
	}

	serverCert, err := generateSelfSignedCert(cfg)
	if err != nil {
		return nil, fmt.Errorf("generating server cert: %w", err)
	}

	tlsCfg := &tls.Config{
		MinVersion:   minVer,
		MaxVersion:   maxVer,
		Certificates: []tls.Certificate{serverCert},
	}

	if cfg.disableMLKEM {
		tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	}

	if cfg.kexGroups != "" {
		curves, err := parseKexGroups(cfg.kexGroups)
		if err != nil {
			return nil, err
		}
		tlsCfg.CurvePreferences = curves
	}

	if cfg.mtlsRequired {
		clientCA, err := generateCA("client-ca")
		if err != nil {
			return nil, fmt.Errorf("generating client CA: %w", err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(clientCA.cert)
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return tlsCfg, nil
}

type caBundle struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func generateCA(cn string) (*caBundle, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	return &caBundle{cert: cert, key: key}, nil
}

func generateSelfSignedCert(cfg config) (tls.Certificate, error) {
	sans := []string{
		"localhost",
		"*.parity-test.svc.cluster.local",
		"*.parity-test.svc",
	}

	notBefore := time.Now().Add(-1 * time.Hour)
	notAfter := time.Now().Add(10 * 365 * 24 * time.Hour)

	if cfg.certExpired {
		notBefore = time.Now().Add(-48 * time.Hour)
		notAfter = time.Now().Add(-1 * time.Hour)
	} else if cfg.certExpiryHours > 0 {
		notAfter = time.Now().Add(time.Duration(cfg.certExpiryHours) * time.Hour)
	}

	template := &x509.Certificate{
		SerialNumber: newSerial(),
		Subject:      pkix.Name{CommonName: cfg.certCN},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}

	for _, san := range sans {
		if ip := net.ParseIP(san); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, san)
		}
	}

	// Also add any IPs from SAN_IPS env var (for pod IP coverage)
	if extraIPs := os.Getenv("SAN_IPS"); extraIPs != "" {
		for _, ipStr := range strings.Split(extraIPs, ",") {
			if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
				template.IPAddresses = append(template.IPAddresses, ip)
			}
		}
	}

	if cfg.certChain != "" {
		return caIssuedCert(template, cfg.certChain)
	}
	key, err := newKey(cfg.certKeyType)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("CERT_KEY_TYPE: %w", err)
	}
	template.KeyUsage = leafKeyUsage(key)
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("creating %s certificate: %w", cfg.certKeyType, err)
	}
	return tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: key}, nil
}

// caIssuedCert issues a leaf for template from a fresh CA, as set by a
// CERT_CHAIN value of the form "<ca key type>/<leaf key type>" (for example
// "mldsa87/ecdsa"). The server presents leaf and CA, so mixing a PQ and a
// classical key type yields a Partial post-quantum chain.
func caIssuedCert(template *x509.Certificate, chain string) (tls.Certificate, error) {
	caType, leafType, ok := strings.Cut(chain, "/")
	if !ok || caType == "" || leafType == "" {
		return tls.Certificate{}, fmt.Errorf("invalid CERT_CHAIN %q: want <ca key type>/<leaf key type>", chain)
	}
	caKey, err := newKey(caType)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("CERT_CHAIN CA: %w", err)
	}
	leafKey, err := newKey(leafType)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("CERT_CHAIN leaf: %w", err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               pkix.Name{CommonName: template.Subject.CommonName + "-ca"},
		NotBefore:             template.NotBefore,
		NotAfter:              template.NotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("creating %s CA certificate: %w", caType, err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, err
	}

	template.KeyUsage = leafKeyUsage(leafKey)
	leafDER, err := x509.CreateCertificate(rand.Reader, template, caCert, leafKey.Public(), caKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("creating %s leaf certificate: %w", leafType, err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}, nil
}

// newKey generates a private key for a CERT_KEY_TYPE or CERT_CHAIN key type.
func newKey(keyType string) (crypto.Signer, error) {
	if params, ok := mldsaKeyTypes[keyType]; ok {
		key, err := mldsa.GenerateKey(params())
		if err != nil {
			return nil, fmt.Errorf("generating %s key: %w", keyType, err)
		}
		return key, nil
	}
	if bits, ok := rsaKeyTypes[keyType]; ok {
		return rsa.GenerateKey(rand.Reader, bits)
	}
	if curve, ok := ecdsaKeyTypes[keyType]; ok {
		return ecdsa.GenerateKey(curve(), rand.Reader)
	}
	return nil, fmt.Errorf("unknown key type: %s", keyType)
}

// leafKeyUsage returns the key usage for a server certificate. ML-DSA keys
// only sign; RSA and ECDSA keep KeyEncipherment as before.
func leafKeyUsage(key crypto.Signer) x509.KeyUsage {
	if _, ok := key.(*mldsa.PrivateKey); ok {
		return x509.KeyUsageDigitalSignature
	}
	return x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
}

func newSerial() *big.Int {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		log.Fatalf("Failed to generate serial: %v", err)
	}
	return serial
}

// kexGroupMap maps KEX_GROUPS names to Go key exchange group IDs.
var kexGroupMap = map[string]tls.CurveID{
	"X25519":             tls.X25519,
	"P256":               tls.CurveP256,
	"P384":               tls.CurveP384,
	"P521":               tls.CurveP521,
	"X25519MLKEM768":     tls.X25519MLKEM768,
	"SecP256r1MLKEM768":  tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
	"MLKEM1024":          tls.MLKEM1024,
}

// parseKexGroups parses a comma-separated KEX_GROUPS value, such as
// "SecP384r1MLKEM1024,MLKEM1024", into the groups the server accepts.
func parseKexGroups(value string) ([]tls.CurveID, error) {
	var curves []tls.CurveID
	for name := range strings.SplitSeq(value, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		id, ok := kexGroupMap[name]
		if !ok {
			return nil, fmt.Errorf("unknown KEX_GROUPS entry: %s", name)
		}
		curves = append(curves, id)
	}
	if len(curves) == 0 {
		return nil, fmt.Errorf("KEX_GROUPS is set but lists no groups")
	}
	return curves, nil
}

// ecdsaKeyTypes maps CERT_KEY_TYPE values to ECDSA curves. An empty value is
// the default P-256.
var ecdsaKeyTypes = map[string]func() elliptic.Curve{
	"":           elliptic.P256,
	"ecdsa":      elliptic.P256,
	"ecdsa-p384": elliptic.P384,
}

// rsaKeyTypes maps CERT_KEY_TYPE values to RSA modulus sizes.
var rsaKeyTypes = map[string]int{
	"rsa-2048": 2048,
	"rsa-3072": 3072,
}

// mldsaKeyTypes maps CERT_KEY_TYPE values to ML-DSA parameter sets.
var mldsaKeyTypes = map[string]func() mldsa.Parameters{
	"mldsa44": mldsa.MLDSA44,
	"mldsa65": mldsa.MLDSA65,
	"mldsa87": mldsa.MLDSA87,
}
