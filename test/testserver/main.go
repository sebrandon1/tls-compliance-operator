package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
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

	if params, ok := mldsaKeyTypes[cfg.certKeyType]; ok {
		return selfSignedMLDSA(template, params)
	}
	curve, ok := ecdsaKeyTypes[cfg.certKeyType]
	if !ok {
		return tls.Certificate{}, fmt.Errorf("unknown CERT_KEY_TYPE: %s", cfg.certKeyType)
	}
	key, err := ecdsa.GenerateKey(curve(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return tls.X509KeyPair(certPEM, keyPEM)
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

// mldsaKeyTypes maps CERT_KEY_TYPE values to ML-DSA parameter sets.
var mldsaKeyTypes = map[string]func() mldsa.Parameters{
	"mldsa44": mldsa.MLDSA44,
	"mldsa65": mldsa.MLDSA65,
	"mldsa87": mldsa.MLDSA87,
}

// selfSignedMLDSA issues a self-signed certificate for template with a fresh
// ML-DSA key, so the whole presented chain is post-quantum.
func selfSignedMLDSA(template *x509.Certificate, params func() mldsa.Parameters) (tls.Certificate, error) {
	key, err := mldsa.GenerateKey(params())
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generating ML-DSA key: %w", err)
	}
	// ML-DSA keys sign; they cannot encipher keys.
	template.KeyUsage = x509.KeyUsageDigitalSignature
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey(), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("creating ML-DSA certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: key}, nil
}
