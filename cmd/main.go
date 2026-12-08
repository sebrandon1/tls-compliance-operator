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

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	corev1 "k8s.io/api/core/v1"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/internal/controller"
	"github.com/sebrandon1/tls-compliance-operator/internal/metrics"
	"github.com/sebrandon1/tls-compliance-operator/internal/notify"
	"github.com/sebrandon1/tls-compliance-operator/pkg/endpoint"
	"github.com/sebrandon1/tls-compliance-operator/pkg/export"
	"github.com/sebrandon1/tls-compliance-operator/pkg/fips"
	"github.com/sebrandon1/tls-compliance-operator/pkg/policy"
	"github.com/sebrandon1/tls-compliance-operator/pkg/pqcpolicy"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlsprofile"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(securityv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

type operatorConfig struct {
	metricsAddr     string
	metricsCertPath string
	metricsCertName string
	metricsCertKey  string
	webhookCertPath string
	webhookCertName string
	webhookCertKey  string
	probeAddr       string

	enableLeaderElection bool
	secureMetrics        bool
	enableHTTP2          bool

	scanInterval           time.Duration
	cleanupInterval        time.Duration
	tlsCheckTimeout        time.Duration
	rateLimit              float64
	rateBurst              int
	includeNamespaces      string
	excludeNamespaces      string
	certExpiryWarningDays  int
	profileRefreshInterval time.Duration
	tlsProfileType         string
	customProfile          string
	policyConfigMap        string
	workers                int
	maxRetries             int
	retryBackoff           time.Duration
	maxBackoff             time.Duration
	extraTLSPortsStr       string
	scanAllPorts           bool
	discoverListeningPorts bool
	scanHostPortsStr       string
	clientCertPath         string
	clientKeyPath          string
	caCertPath             string
	notifyWebhooks         stringList
	notifyTimeout          time.Duration
	notifyRetries          int
	starttlsPortsStr       string
	starttlsPorts          map[int]string
	discoverSTARTTLSPorts  bool
	enumerateCiphers       bool
	detectCipherPreference bool
	namespaceRateLimitsStr string
	metricsPerEndpoint     bool
	reportRetentionDays    int
	maxHistoryEntries      int
	logFormat              string
	runOnce                bool
	dryRun                 bool
	requirePQC             bool
	pqcPolicy              string
	requirePQCPolicy       bool
	allowTransitional      bool
	expectedGroups         string
	groupsMode             string
	failOnGroupMismatch    bool
	outputFormat           string
	outputFile             string
	shutdownDrainTimeout   time.Duration
	scanWindowStart        string
	scanWindowEnd          string
	scanWindowTimezone     string

	zapOpts zap.Options
}

// stringList collects a repeatable string flag. Values containing commas are
// split so a single env var can configure several entries at once.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(value string) error {
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

// registerOperatorFlags registers every operator flag on fs. It is separate from
// parseFlags so tests can enumerate the operator flags without parsing os.Args.
// When adding a flag, also add it to envFlagMapping and to docs/configuration.md;
// cmd/docs_drift_test.go fails otherwise.
func registerOperatorFlags(fs *flag.FlagSet, cfg *operatorConfig) {
	fs.StringVar(&cfg.metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	fs.StringVar(&cfg.probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	fs.BoolVar(&cfg.enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	fs.BoolVar(&cfg.secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	fs.StringVar(&cfg.webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	fs.StringVar(&cfg.webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	fs.StringVar(&cfg.webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	fs.StringVar(&cfg.metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	fs.StringVar(&cfg.metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	fs.StringVar(&cfg.metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	fs.BoolVar(&cfg.enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")

	fs.DurationVar(&cfg.scanInterval, "scan-interval", 1*time.Hour,
		"Interval for periodic TLS endpoint rescans")
	fs.DurationVar(&cfg.cleanupInterval, "cleanup-interval", 5*time.Minute,
		"Interval for cleaning up stale TLSComplianceReport resources")
	fs.DurationVar(&cfg.tlsCheckTimeout, "tls-check-timeout", 5*time.Second,
		"Timeout for individual TLS connection attempts")
	fs.Float64Var(&cfg.rateLimit, "rate-limit", 10.0,
		"Rate limit for TLS checks per second")
	fs.IntVar(&cfg.rateBurst, "rate-burst", 20,
		"Burst size for TLS check rate limiting")
	fs.StringVar(&cfg.includeNamespaces, "include-namespaces", "",
		"Comma-separated list of namespaces to exclusively monitor (overrides exclude-namespaces)")
	fs.StringVar(&cfg.excludeNamespaces, "exclude-namespaces", "",
		"Comma-separated list of namespaces to exclude from TLS monitoring")
	fs.IntVar(&cfg.certExpiryWarningDays, "cert-expiry-warning-days", 30,
		"Number of days before certificate expiry to emit a warning")
	fs.DurationVar(&cfg.profileRefreshInterval, "profile-refresh-interval", 5*time.Minute,
		"Interval for refreshing OpenShift TLS security profile configuration (OpenShift only)")
	fs.StringVar(&cfg.tlsProfileType, "tls-profile-type", "",
		"Force a built-in TLS security profile (Old, Intermediate, Modern) and skip reading OpenShift config; for HyperShift")
	fs.StringVar(&cfg.customProfile, "custom-profile", "",
		"Name of a TLSSecurityProfile CR to evaluate every endpoint against, in addition to the component profiles")
	fs.StringVar(&cfg.policyConfigMap, "policy-configmap", "",
		"ConfigMap (namespace/name) holding a policy.yaml that maps endpoints to component profiles and exemptions")
	fs.IntVar(&cfg.workers, "workers", 5,
		"Number of concurrent workers for periodic TLS scans (1-50)")
	fs.IntVar(&cfg.maxRetries, "max-retries", 3,
		"Maximum number of retries for transient TLS check failures (0-10)")
	fs.DurationVar(&cfg.retryBackoff, "retry-backoff", 30*time.Second,
		"Base backoff duration between retries (exponential: base * 2^attempt)")
	fs.DurationVar(&cfg.maxBackoff, "max-backoff", 5*time.Minute,
		"Maximum backoff duration between retries (caps exponential growth)")
	fs.StringVar(&cfg.extraTLSPortsStr, "extra-tls-ports", "",
		"Comma-separated list of additional port numbers to treat as TLS endpoints (e.g., 9443,6380,5671)")
	fs.StringVar(&cfg.starttlsPortsStr, "starttls-ports", "",
		"Override STARTTLS port mappings as proto=port[:port][,proto=port...] "+
			"(protocols: smtp, imap, ldap, postgres, mysql, pop3, lmtp, xmpp, xmpp-server, nntp, sieve, ftp)")
	fs.BoolVar(&cfg.discoverSTARTTLSPorts, "discover-starttls-ports", true,
		"Treat STARTTLS ports (the built-in map plus --starttls-ports) as TLS ports during endpoint discovery")
	fs.StringVar(&cfg.scanHostPortsStr, "scan-host-ports", "",
		"Scan the node's own LISTEN sockets in this range at 127.0.0.1 (start-end, e.g. 2000-30000); requires hostPID")
	fs.BoolVar(&cfg.scanAllPorts, "scan-all-ports", false,
		"Scan all declared TCP ports on pods and services, not just known TLS ports")
	fs.BoolVar(&cfg.discoverListeningPorts, "discover-listening-ports", false,
		"Exec into pods to discover undeclared listening TLS ports from /proc/net/tcp; requires pods/exec RBAC")
	fs.StringVar(&cfg.clientCertPath, "client-cert", "",
		"Path to a PEM-encoded client certificate for mTLS endpoint probing")
	fs.StringVar(&cfg.clientKeyPath, "client-key", "",
		"Path to a PEM-encoded client private key for mTLS endpoint probing")
	fs.StringVar(&cfg.caCertPath, "ca-cert", "",
		"Path to a PEM-encoded CA bundle. When set, each checked endpoint's certificate chain "+
			"is also verified against this bundle and the result recorded on the report")
	fs.Var(&cfg.notifyWebhooks, "notify-webhook",
		"Webhook URL to POST compliance status changes to (repeatable; comma-separated values on one flag are accepted)")
	fs.DurationVar(&cfg.notifyTimeout, "notify-timeout", 5*time.Second,
		"Timeout for a single webhook delivery attempt")
	fs.IntVar(&cfg.notifyRetries, "notify-retries", 2,
		"Extra webhook delivery attempts after a failure (0-10)")
	fs.BoolVar(&cfg.enumerateCiphers, "enumerate-ciphers", true,
		"Enumerate all supported cipher suites per TLS version (disable for faster scans)")
	fs.BoolVar(&cfg.detectCipherPreference, "detect-cipher-preference", false,
		"Detect whether TLS 1.2 endpoints prefer their own cipher order")
	fs.StringVar(&cfg.namespaceRateLimitsStr, "namespace-rate-limits", "",
		"Per-namespace TLS check rate limits (e.g., production=2.0,staging=10.0)")
	fs.BoolVar(&cfg.metricsPerEndpoint, "metrics-per-endpoint", false,
		"Emit per-endpoint Prometheus metrics (high cardinality; leave off on large clusters)")
	fs.IntVar(&cfg.reportRetentionDays, "report-retention-days", 0,
		"Delete TLSComplianceReport CRs with no activity for this many days (0 = disabled)")
	fs.IntVar(&cfg.maxHistoryEntries, "max-history-entries", 10,
		"Maximum number of historical scan results to keep per report (1-100)")
	fs.StringVar(&cfg.logFormat, "log-format", "text",
		"Log output format: text or json")
	fs.BoolVar(&cfg.dryRun, "dry-run", false,
		"Discover endpoints and print them without creating reports, events, or metrics; implies --run-once")
	fs.BoolVar(&cfg.runOnce, "run-once", false,
		"Perform a single scan of all endpoints and exit (0=compliant, 1=non-compliant, 2=error)")
	fs.BoolVar(&cfg.requirePQC, "require-pqc", false,
		"With --run-once, exit 1 unless every scannable endpoint is PQCReady or PQCFull (TLS 1.3 with ML-KEM); unscannable endpoints are skipped")
	fs.StringVar(&cfg.pqcPolicy, "pqc-policy", "none",
		"Post-quantum policy to grade each report against: none or cnsa2 (NSA CNSA 2.0: TLS 1.3 only, ML-KEM-1024, ML-DSA-87)")
	fs.BoolVar(&cfg.requirePQCPolicy, "require-pqc-policy", false,
		"With --run-once, exit 1 when any scannable endpoint is graded NonCompliant by --pqc-policy (requires --pqc-policy; unscannable endpoints are skipped)")
	fs.BoolVar(&cfg.allowTransitional, "allow-transitional", true,
		"With --require-pqc-policy, treat Transitional endpoints as passing; set false to fail on them too")
	fs.StringVar(&cfg.expectedGroups, "expected-groups", "",
		"Comma-separated TLS groups every scannable endpoint must advertise (e.g. X25519MLKEM768,X25519)")
	fs.StringVar(&cfg.groupsMode, "expected-groups-mode", "contains",
		"How --expected-groups is compared: contains (subset) or exact (set equality)")
	fs.BoolVar(&cfg.failOnGroupMismatch, "fail-on-group-mismatch", false,
		"With --run-once, exit 1 when the advertised groups do not satisfy --expected-groups")
	fs.StringVar(&cfg.outputFormat, "output-format", "",
		"Write scan results in this format (csv, json, yaml, junit, markdown, html, sarif); defaults to stdout")
	fs.StringVar(&cfg.outputFile, "output-file", "",
		"Path to write scan results (requires --output-format)")
	fs.DurationVar(&cfg.shutdownDrainTimeout, "shutdown-drain-timeout", 30*time.Second,
		"How long to wait for in-flight TLS checks to complete on shutdown before forcing exit")
	fs.StringVar(&cfg.scanWindowStart, "scan-window-start", "",
		"Start of daily scan window in HH:MM format (empty = no window restriction; requires --scan-window-end)")
	fs.StringVar(&cfg.scanWindowEnd, "scan-window-end", "",
		"End of daily scan window in HH:MM format (empty = no window restriction; requires --scan-window-start)")
	fs.StringVar(&cfg.scanWindowTimezone, "scan-window-timezone", "UTC",
		"IANA timezone for --scan-window-start/--scan-window-end (e.g. America/New_York)")
}

func parseFlags() *operatorConfig {
	cfg := &operatorConfig{}

	registerOperatorFlags(flag.CommandLine, cfg)

	cfg.zapOpts = zap.Options{Development: true}
	cfg.zapOpts.BindFlags(flag.CommandLine)
	flag.Parse()

	envOverrides := resolveEnvConfig(flag.CommandLine, os.LookupEnv)

	if cfg.logFormat != "text" && cfg.logFormat != "json" {
		fmt.Fprintf(os.Stderr, "invalid --log-format value, must be text or json, got %q\n", cfg.logFormat)
		os.Exit(1)
	}

	if cfg.logFormat == "json" {
		cfg.zapOpts.Development = false
	}
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&cfg.zapOpts)))

	for _, msg := range envOverrides {
		setupLog.Info(msg)
	}

	return cfg
}

func validateConfig(cfg *operatorConfig) {
	for _, raw := range cfg.notifyWebhooks {
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			setupLog.Error(nil, "invalid --notify-webhook URL: must be an absolute http(s) URL", "url", raw)
			os.Exit(1)
		}
	}
	if cfg.notifyTimeout <= 0 {
		setupLog.Error(nil, "--notify-timeout must be greater than zero")
		os.Exit(1)
	}
	if cfg.notifyRetries < 0 || cfg.notifyRetries > 10 {
		setupLog.Error(nil, "--notify-retries must be between 0 and 10")
		os.Exit(1)
	}
	if cfg.starttlsPortsStr != "" {
		overrides, err := tlscheck.ParseSTARTTLSPorts(cfg.starttlsPortsStr)
		if err != nil {
			setupLog.Error(err, "invalid --starttls-ports value")
			os.Exit(1)
		}
		cfg.starttlsPorts = overrides
		setupLog.Info("STARTTLS port overrides configured", "mappings", cfg.starttlsPortsStr)
	}

	var extraPorts map[int32]bool
	if cfg.extraTLSPortsStr != "" {
		ports, err := parsePortList(cfg.extraTLSPortsStr)
		if err != nil {
			setupLog.Error(err, "invalid --extra-tls-ports value")
			os.Exit(1)
		}
		extraPorts = ports
		setupLog.Info("extra TLS ports configured", "ports", cfg.extraTLSPortsStr)
	}
	endpoint.SetExtraTLSPorts(discoveryTLSPorts(extraPorts, cfg.discoverSTARTTLSPorts, cfg.starttlsPorts))

	endpoint.SetScanAllPorts(cfg.scanAllPorts)
	if cfg.scanAllPorts {
		setupLog.Info("scan-all-ports enabled: all declared TCP ports on pods and services will be scanned")
	}
	if cfg.discoverListeningPorts {
		setupLog.Info("listening-port discovery enabled: pods are exec'd to read /proc/net/tcp")
	}

	if (cfg.scanWindowStart == "") != (cfg.scanWindowEnd == "") {
		setupLog.Error(nil, "both --scan-window-start and --scan-window-end must be set together")
		os.Exit(1)
	}
	if cfg.scanWindowStart != "" {
		if cfg.scanWindowStart == cfg.scanWindowEnd {
			setupLog.Error(nil, "--scan-window-start and --scan-window-end must differ")
			os.Exit(1)
		}
		if _, err := time.Parse(controller.ScanWindowTimeFormat, cfg.scanWindowStart); err != nil {
			setupLog.Error(err, "invalid --scan-window-start, expected HH:MM")
			os.Exit(1)
		}
		if _, err := time.Parse(controller.ScanWindowTimeFormat, cfg.scanWindowEnd); err != nil {
			setupLog.Error(err, "invalid --scan-window-end, expected HH:MM")
			os.Exit(1)
		}
		if _, err := time.LoadLocation(cfg.scanWindowTimezone); err != nil {
			setupLog.Error(err, "invalid --scan-window-timezone")
			os.Exit(1)
		}
		setupLog.Info("scan window configured",
			"start", cfg.scanWindowStart,
			"end", cfg.scanWindowEnd,
			"timezone", cfg.scanWindowTimezone,
		)
	}

	if _, err := pqcpolicy.ParsePolicy(cfg.pqcPolicy); err != nil {
		setupLog.Error(err, "invalid --pqc-policy")
		os.Exit(1)
	}

	if _, err := export.ParseGroupsMode(cfg.groupsMode); err != nil {
		setupLog.Error(err, "invalid --expected-groups-mode")
		os.Exit(1)
	}

	warnings, err := checkConfig(cfg)
	for _, w := range warnings {
		setupLog.Info(w)
	}
	if err != nil {
		setupLog.Error(err, "invalid configuration")
		os.Exit(1)
	}
}

func checkConfig(cfg *operatorConfig) (warnings []string, _ error) {
	if cfg.workers < 1 || cfg.workers > 50 {
		return nil, fmt.Errorf("invalid --workers value, must be between 1 and 50, got %d", cfg.workers)
	}

	if cfg.maxRetries < 0 || cfg.maxRetries > 10 {
		return nil, fmt.Errorf("invalid --max-retries value, must be between 0 and 10, got %d", cfg.maxRetries)
	}

	if cfg.reportRetentionDays < 0 || cfg.reportRetentionDays > 3650 {
		return nil, fmt.Errorf("invalid --report-retention-days value, must be between 0 and 3650, got %d", cfg.reportRetentionDays)
	}

	if cfg.maxHistoryEntries < 1 || cfg.maxHistoryEntries > 100 {
		return nil, fmt.Errorf("invalid --max-history-entries value, must be between 1 and 100, got %d", cfg.maxHistoryEntries)
	}

	if cfg.outputFormat != "" {
		switch cfg.outputFormat {
		case "csv", "json", "yaml", "junit", "markdown", "html", "sarif":
		default:
			return nil, fmt.Errorf("invalid --output-format value %q, must be csv, json, yaml, junit, markdown, html, or sarif", cfg.outputFormat)
		}
	}
	if cfg.outputFile != "" && cfg.outputFormat == "" {
		return nil, fmt.Errorf("--output-file requires --output-format to be set")
	}

	if cfg.rateLimit <= 0 {
		return nil, fmt.Errorf("invalid --rate-limit value, must be positive, got %v", cfg.rateLimit)
	}

	if cfg.rateBurst < 1 || cfg.rateBurst > 1000 {
		return nil, fmt.Errorf("invalid --rate-burst value, must be between 1 and 1000, got %d", cfg.rateBurst)
	}

	// These intervals are handed to time.NewTicker, which panics on a
	// non-positive duration; an unrecovered panic in the ticker goroutine
	// terminates the manager.
	if cfg.scanInterval <= 0 {
		return nil, fmt.Errorf("invalid --scan-interval value %s: must be greater than zero", cfg.scanInterval)
	}

	if cfg.cleanupInterval <= 0 {
		return nil, fmt.Errorf("invalid --cleanup-interval value %s: must be greater than zero", cfg.cleanupInterval)
	}

	if cfg.profileRefreshInterval <= 0 {
		return nil, fmt.Errorf("invalid --profile-refresh-interval value %s: must be greater than zero", cfg.profileRefreshInterval)
	}

	included := controller.ParseNamespaceList(cfg.includeNamespaces)
	excluded := controller.ParseNamespaceList(cfg.excludeNamespaces)
	if cfg.includeNamespaces != "" && len(included) == 0 {
		warnings = append(warnings, fmt.Sprintf("WARNING: --include-namespaces %q contains no namespace names and is ignored", cfg.includeNamespaces))
	}
	if cfg.excludeNamespaces != "" && len(excluded) == 0 {
		warnings = append(warnings, fmt.Sprintf("WARNING: --exclude-namespaces %q contains no namespace names and is ignored", cfg.excludeNamespaces))
	}
	if len(included) > 0 && len(excluded) > 0 {
		warnings = append(warnings, "WARNING: both --include-namespaces and --exclude-namespaces are set; --include-namespaces takes precedence")
	}

	if float64(cfg.workers) > cfg.rateLimit*10 {
		warnings = append(warnings, fmt.Sprintf("WARNING: --workers (%d) is much higher than --rate-limit (%.1f); most workers will be idle", cfg.workers, cfg.rateLimit))
	}

	if cfg.scanHostPortsStr != "" {
		if _, err := endpoint.ParsePortRange(cfg.scanHostPortsStr); err != nil {
			return warnings, fmt.Errorf("invalid --scan-host-ports: %w", err)
		}
	}

	if cfg.scanWindowStart != "" && cfg.scanWindowEnd != "" {
		if length, err := controller.ScanWindowLength(cfg.scanWindowStart, cfg.scanWindowEnd); err == nil && cfg.scanInterval > length {
			warnings = append(warnings, fmt.Sprintf("WARNING: --scan-interval (%s) is longer than the scan window (%s); periodic scans will run once at window open via catch-up", cfg.scanInterval, length))
		}
	}

	if cfg.requirePQC && !cfg.runOnce {
		warnings = append(warnings, "WARNING: --require-pqc only affects the --run-once exit code; it is ignored in periodic mode")
	}

	if cfg.requirePQCPolicy {
		policy, err := pqcpolicy.ParsePolicy(cfg.pqcPolicy)
		if err != nil {
			return warnings, fmt.Errorf("--require-pqc-policy requires a valid --pqc-policy: %w", err)
		}
		if policy == pqcpolicy.PolicyNone {
			return warnings, fmt.Errorf("--require-pqc-policy requires --pqc-policy to be set (e.g. --pqc-policy=cnsa2)")
		}
		if !cfg.runOnce {
			warnings = append(warnings, "WARNING: --require-pqc-policy only affects the --run-once exit code; it is ignored in periodic mode")
		}
	} else if !cfg.allowTransitional {
		warnings = append(warnings, "WARNING: --allow-transitional only affects --require-pqc-policy; it is ignored")
	}

	if cfg.tlsProfileType != "" {
		if err := tlsprofile.ValidateProfileType(cfg.tlsProfileType); err != nil {
			return nil, fmt.Errorf("invalid --tls-profile-type: %w", err)
		}
	}

	if cfg.policyConfigMap != "" && !strings.Contains(cfg.policyConfigMap, "/") {
		return warnings, fmt.Errorf("--policy-configmap must be namespace/name, got %q", cfg.policyConfigMap)
	}

	if cfg.clientCertPath != "" && cfg.clientKeyPath == "" {
		return warnings, fmt.Errorf("--client-cert requires --client-key to also be set")
	}
	if cfg.clientKeyPath != "" && cfg.clientCertPath == "" {
		return warnings, fmt.Errorf("--client-key requires --client-cert to also be set")
	}

	return warnings, nil
}

func buildTLSOpts(cfg *operatorConfig) []func(*tls.Config) {
	var tlsOpts []func(*tls.Config)

	// Disabling http/2 prevents the HTTP/2 Stream Cancellation and Rapid Reset CVEs.
	// https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// https://github.com/advisories/GHSA-4374-p667-p6c8
	if !cfg.enableHTTP2 {
		tlsOpts = append(tlsOpts, func(c *tls.Config) {
			setupLog.Info("disabling http/2")
			c.NextProtos = []string{"http/1.1"}
		})
	}

	return tlsOpts
}

func setupManager(ctx context.Context, cfg *operatorConfig) (ctrl.Manager, *controller.EndpointReconciler) {
	tlsOpts := buildTLSOpts(cfg)

	webhookServerOptions := webhook.Options{
		TLSOpts: tlsOpts,
	}
	if len(cfg.webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", cfg.webhookCertPath, "webhook-cert-name", cfg.webhookCertName, "webhook-cert-key", cfg.webhookCertKey)
		webhookServerOptions.CertDir = cfg.webhookCertPath
		webhookServerOptions.CertName = cfg.webhookCertName
		webhookServerOptions.KeyName = cfg.webhookCertKey
	}

	metricsServerOptions := metricsserver.Options{
		BindAddress:   cfg.metricsAddr,
		SecureServing: cfg.secureMetrics,
		TLSOpts:       tlsOpts,
	}
	if cfg.secureMetrics {
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}
	if len(cfg.metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", cfg.metricsCertPath, "metrics-cert-name", cfg.metricsCertName, "metrics-cert-key", cfg.metricsCertKey)
		metricsServerOptions.CertDir = cfg.metricsCertPath
		metricsServerOptions.CertName = cfg.metricsCertName
		metricsServerOptions.KeyName = cfg.metricsCertKey
	}

	mgrOpts := ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhook.NewServer(webhookServerOptions),
		HealthProbeBindAddress: cfg.probeAddr,
		LeaderElection:         cfg.enableLeaderElection,
		LeaderElectionID:       "tls-compliance.telco.openshift.io",
	}
	if cfg.runOnce {
		mgrOpts.LeaderElection = false
		mgrOpts.HealthProbeBindAddress = "0"
		mgrOpts.Metrics.BindAddress = "0"
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), mgrOpts)
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	restMapper := mgr.GetRESTMapper()

	routeAPIAvailable := false
	_, err = restMapper.RESTMapping(schema.GroupKind{
		Group: "route.openshift.io",
		Kind:  "Route",
	}, "v1")
	if err == nil {
		routeAPIAvailable = true
		setupLog.Info("OpenShift Route API detected, enabling Route monitoring")
	} else {
		setupLog.Info("OpenShift Route API not detected, skipping Route monitoring")
	}

	var gatewayGVKs []schema.GroupVersionKind
	for _, gvk := range []struct {
		group    string
		versions []string
		kind     string
	}{
		{"gateway.networking.k8s.io", []string{"v1"}, "HTTPRoute"},
		{"gateway.networking.k8s.io", []string{"v1", "v1alpha2"}, "TLSRoute"},
		{"gateway.networking.k8s.io", []string{"v1", "v1alpha2"}, "GRPCRoute"},
		{"gateway.networking.k8s.io", []string{"v1"}, "Gateway"},
	} {
		for _, version := range gvk.versions {
			_, err = restMapper.RESTMapping(schema.GroupKind{Group: gvk.group, Kind: gvk.kind}, version)
			if err == nil {
				gatewayGVKs = append(gatewayGVKs, schema.GroupVersionKind{Group: gvk.group, Version: version, Kind: gvk.kind})
				setupLog.Info("Gateway API resource detected", "kind", gvk.kind, "version", version)
				break
			}
		}
	}
	if len(gatewayGVKs) == 0 {
		setupLog.Info("Gateway API not detected, skipping Gateway resource monitoring")
	}

	var profileFetcher *tlsprofile.Fetcher
	if cfg.tlsProfileType != "" {
		// Override mode: the APIServer CR may not be visible (HyperShift), so
		// apply the named built-in profile and never touch the cluster config.
		profileFetcher, err = tlsprofile.NewStaticFetcher(tlsprofile.ProfileType(cfg.tlsProfileType))
		if err != nil {
			setupLog.Error(err, "invalid --tls-profile-type")
			os.Exit(1)
		}
		setupLog.Info("TLS security profile override enabled, skipping OpenShift config reads",
			"profileType", cfg.tlsProfileType)
	} else {
		_, err = restMapper.RESTMapping(schema.GroupKind{
			Group: "config.openshift.io",
			Kind:  "APIServer",
		}, "v1")
		if err == nil {
			setupLog.Info("OpenShift Config API detected, enabling TLS security profile monitoring")
			profileFetcher = tlsprofile.NewFetcher(mgr.GetClient())

			// Fetch profiles synchronously, before the manager (and therefore the
			// first scan) starts. In --run-once mode this is the only fetch; in
			// manager mode StartPeriodicRefresh only re-fetches on later ticks.
			// A failure here is non-fatal: scanning continues without profile data.
			profileFetcher.RefreshAll(ctx)
		} else {
			setupLog.Info("OpenShift Config API not detected, skipping TLS security profile monitoring")
		}
	}

	fipsEnabled := fips.Detect()
	if fipsEnabled {
		setupLog.Info("FIPS mode detected, ML-KEM key exchange is unavailable")
	} else {
		setupLog.Info("FIPS mode not detected")
	}
	metrics.RecordFIPSMode(fipsEnabled)

	includedNS := controller.ParseNamespaceList(cfg.includeNamespaces)
	excludedNS := controller.ParseNamespaceList(cfg.excludeNamespaces)

	baseChecker := tlscheck.NewTLSChecker(cfg.tlsCheckTimeout)
	baseChecker.EnumerateCiphers = cfg.enumerateCiphers
	baseChecker.DetectCipherPreference = cfg.detectCipherPreference
	baseChecker.STARTTLSPorts = cfg.starttlsPorts
	if cfg.clientCertPath != "" && cfg.clientKeyPath != "" {
		clientCert, err := tls.LoadX509KeyPair(cfg.clientCertPath, cfg.clientKeyPath)
		if err != nil {
			setupLog.Error(err, "failed to load client certificate for mTLS probing")
			os.Exit(1)
		}
		baseChecker.ClientCert = &clientCert
		setupLog.Info("mTLS client certificate configured for endpoint probing",
			"certPath", cfg.clientCertPath)
	}
	if cfg.caCertPath != "" {
		pemBundle, err := os.ReadFile(cfg.caCertPath)
		if err != nil {
			setupLog.Error(err, "failed to read --ca-cert bundle")
			os.Exit(1)
		}
		trustRoots := x509.NewCertPool()
		if !trustRoots.AppendCertsFromPEM(pemBundle) {
			setupLog.Error(nil, "--ca-cert bundle contains no PEM certificates", "path", cfg.caCertPath)
			os.Exit(1)
		}
		baseChecker.TrustRoots = trustRoots
		setupLog.Info("certificate trust verification enabled", "caCertPath", cfg.caCertPath)
	}
	checker := tlscheck.NewRateLimitedChecker(baseChecker, cfg.rateLimit, cfg.rateBurst)

	setupLog.Info("TLS checker configured",
		"timeout", cfg.tlsCheckTimeout,
		"rateLimit", cfg.rateLimit,
		"rateBurst", cfg.rateBurst,
		"scanInterval", cfg.scanInterval,
		"cleanupInterval", cfg.cleanupInterval,
		"certExpiryWarningDays", cfg.certExpiryWarningDays,
		"includeNamespaces", includedNS,
		"excludeNamespaces", excludedNS,
		"workers", cfg.workers,
		"maxRetries", cfg.maxRetries,
		"retryBackoff", cfg.retryBackoff)

	var nsLimiters map[string]*rate.Limiter
	var defaultNSLimiter *rate.Limiter
	if cfg.namespaceRateLimitsStr != "" {
		nsLimiters = make(map[string]*rate.Limiter)
		for _, entry := range strings.Split(cfg.namespaceRateLimitsStr, ",") {
			parts := strings.SplitN(strings.TrimSpace(entry), "=", 2)
			if len(parts) != 2 {
				setupLog.Error(nil, "invalid --namespace-rate-limits entry", "entry", entry)
				os.Exit(1)
			}
			rateVal, err := strconv.ParseFloat(parts[1], 64)
			if err != nil {
				setupLog.Error(err, "invalid rate in --namespace-rate-limits", "namespace", parts[0])
				os.Exit(1)
			}
			nsLimiters[parts[0]] = rate.NewLimiter(rate.Limit(rateVal), int(rateVal)+1)
		}
		defaultNSLimiter = rate.NewLimiter(rate.Limit(cfg.rateLimit), cfg.rateBurst)
		setupLog.Info("per-namespace rate limits configured", "namespaces", cfg.namespaceRateLimitsStr)
	}

	var notifier *notify.Notifier
	if len(cfg.notifyWebhooks) > 0 {
		notifier = notify.NewNotifier(cfg.notifyWebhooks, cfg.notifyTimeout, cfg.notifyRetries)
		setupLog.Info("compliance webhook notifications enabled",
			"webhooks", len(cfg.notifyWebhooks), "timeout", cfg.notifyTimeout, "retries", cfg.notifyRetries)
	}

	var customProfile *tlsprofile.Profile
	if cfg.customProfile != "" {
		var profileCR securityv1alpha1.TLSSecurityProfile
		if err := mgr.GetAPIReader().Get(ctx, client.ObjectKey{Name: cfg.customProfile}, &profileCR); err != nil {
			setupLog.Error(err, "failed to load --custom-profile", "name", cfg.customProfile)
			os.Exit(1)
		}
		resolved, err := tlsprofile.ProfileFromSpec(profileCR.Spec.MinTLSVersion, profileCR.Spec.Ciphers, profileCR.Spec.Groups)
		if err != nil {
			setupLog.Error(err, "invalid --custom-profile", "name", cfg.customProfile)
			os.Exit(1)
		}
		customProfile = &resolved
		setupLog.Info("custom TLS security profile enabled", "name", cfg.customProfile,
			"minTLSVersion", resolved.MinTLSVersion)
	}

	var policyStore *policy.Store
	var policyKey client.ObjectKey
	var policyData string
	if cfg.policyConfigMap != "" {
		namespace, name, _ := strings.Cut(cfg.policyConfigMap, "/")
		policyKey = client.ObjectKey{Namespace: namespace, Name: name}
		var policyCM corev1.ConfigMap
		if err := mgr.GetAPIReader().Get(ctx, policyKey, &policyCM); err != nil {
			setupLog.Error(err, "failed to load --policy-configmap", "configMap", cfg.policyConfigMap)
			os.Exit(1)
		}
		policyData = policyCM.Data["policy.yaml"]
		compiled, err := policy.Compile([]byte(policyData))
		if err != nil {
			setupLog.Error(err, "invalid policy", "configMap", cfg.policyConfigMap)
			os.Exit(1)
		}
		for _, warning := range compiled.Warnings {
			setupLog.Info("policy warning", "warning", warning)
		}
		policyStore = policy.NewStore(compiled.Policy)
		setupLog.Info("TLS component policy loaded", "configMap", cfg.policyConfigMap)
	}

	var hostScanPorts *endpoint.PortRange
	if cfg.scanHostPortsStr != "" {
		parsed, err := endpoint.ParsePortRange(cfg.scanHostPortsStr)
		if err != nil {
			setupLog.Error(err, "invalid --scan-host-ports")
			os.Exit(1)
		}
		hostScanPorts = &parsed
		setupLog.Info("host-mode scanning enabled", "range", cfg.scanHostPortsStr)
	}

	endpointReconciler := &controller.EndpointReconciler{
		Client:                 mgr.GetClient(),
		APIReader:              mgr.GetAPIReader(),
		Scheme:                 mgr.GetScheme(),
		TLSChecker:             checker,
		Recorder:               mgr.GetEventRecorder("tls-compliance-controller"),
		Notifier:               notifier,
		IncludeNamespaces:      includedNS,
		ExcludeNamespaces:      excludedNS,
		CertExpiryDays:         cfg.certExpiryWarningDays,
		RouteAPIAvailable:      routeAPIAvailable,
		GatewayAPIAvailable:    len(gatewayGVKs) > 0,
		GatewayGVKs:            gatewayGVKs,
		ProfileFetcher:         profileFetcher,
		CustomProfile:          customProfile,
		Policy:                 policyStore,
		DiscoverListeningPorts: cfg.discoverListeningPorts,
		HostScanPorts:          hostScanPorts,
		ProcNetReader:          &controller.ExecProcNetReader{Config: mgr.GetConfig()},
		Workers:                cfg.workers,
		MaxRetries:             cfg.maxRetries,
		RetryBackoff:           cfg.retryBackoff,
		MaxBackoff:             cfg.maxBackoff,
		ScanInterval:           cfg.scanInterval,
		ScanWindowStart:        cfg.scanWindowStart,
		ScanWindowEnd:          cfg.scanWindowEnd,
		ScanWindowTimezone:     cfg.scanWindowTimezone,
		MetricsPerEndpoint:     cfg.metricsPerEndpoint,
		ReportRetentionDays:    cfg.reportRetentionDays,
		MaxHistoryEntries:      cfg.maxHistoryEntries,
		FIPSEnabled:            fipsEnabled,
		PQCPolicy:              validatedPQCPolicy(cfg.pqcPolicy),
		NamespaceRateLimiters:  nsLimiters,
		DefaultNamespaceRate:   defaultNSLimiter,
		ManagerCtx:             ctx,
	}

	if cfg.runOnce {
		endpointReconciler.RunOnce = true
		if cfg.dryRun {
			endpointReconciler.DryRun = true
			endpointReconciler.DryRunWriter = os.Stdout
		}
		endpointReconciler.RunOnceDone = make(chan error, 1)
	}

	if err = endpointReconciler.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Endpoint")
		os.Exit(1)
	}

	endpointReconciler.StartPeriodicScan(ctx, cfg.scanInterval, mgr.Elected())
	if !cfg.runOnce {
		endpointReconciler.StartCleanupLoop(ctx, cfg.cleanupInterval, mgr.Elected())
		if profileFetcher != nil {
			profileFetcher.StartPeriodicRefresh(ctx, cfg.profileRefreshInterval)
		}
	}

	if policyStore != nil {
		reloader := &policyReloader{store: policyStore, key: policyKey, log: setupLog}
		reloader.markApplied(policyData)
		if err = mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
			return reloader.watch(ctx, mgr)
		})); err != nil {
			setupLog.Error(err, "unable to watch the policy ConfigMap")
			os.Exit(1)
		}
	}

	if cfg.webhookCertPath != "" {
		if err = securityv1alpha1.SetupTLSComplianceTargetWebhookWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create webhook", "webhook", "TLSComplianceTarget")
			os.Exit(1)
		}
		setupLog.Info("TLSComplianceTarget mutating and validating webhooks enabled")
	}

	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", func(_ *http.Request) error {
		if !endpointReconciler.InitialScanDone.Load() {
			return fmt.Errorf("initial TLS scan not yet completed")
		}
		return nil
	}); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	return mgr, endpointReconciler
}

func main() {
	cfg := parseFlags()
	validateConfig(cfg)
	if cfg.dryRun {
		cfg.runOnce = true
	}

	ctx, cancel := context.WithCancel(ctrl.SetupSignalHandler())
	defer cancel()

	mgr, reconciler := setupManager(ctx, cfg)

	if cfg.runOnce {
		runOnceAndExit(ctx, cancel, mgr, reconciler, cfg)
		return
	}

	setupLog.Info("starting manager")
	if err := mgr.Start(ctx); err != nil {
		setupLog.Error(err, "problem running manager")
		cancel()
		os.Exit(1)
	}

	drainWorkers(reconciler, cfg.shutdownDrainTimeout)
}

func drainWorkers(reconciler *controller.EndpointReconciler, timeout time.Duration) {
	setupLog.Info("draining in-flight TLS checks", "timeout", timeout)
	drainCtx, drainCancel := context.WithTimeout(context.Background(), timeout)
	defer drainCancel()
	reconciler.DrainInFlightChecks(drainCtx)
}

func runOnceAndExit(ctx context.Context, cancel context.CancelFunc, mgr ctrl.Manager, reconciler *controller.EndpointReconciler, cfg *operatorConfig) {
	go func() {
		if err := mgr.Start(ctx); err != nil {
			setupLog.Error(err, "manager exited with error")
		}
	}()

	scanErr := <-reconciler.RunOnceDone

	exitCode := 0
	if scanErr != nil {
		setupLog.Error(scanErr, "scan failed")
		exitCode = 2
	}

	// The scan cycle skips endpoints whose check is still running, so wait for
	// those checks before reading anything. Reports are also filtered to the
	// requested namespaces here: cleanup does not run in run-once mode, so
	// reports left over from earlier runs would otherwise be counted.
	reports, err := reconciler.CollectRunOnceReports(ctx, cfg.shutdownDrainTimeout)
	if err != nil {
		setupLog.Error(err, "failed to list reports after scan")
		cancel()
		os.Exit(2)
	}
	setupLog.Info("run-once scan results", "total", len(reports))

	// In-flight checks were drained before this list was read, so a report that
	// is still Pending is one the scan could not check. Every gate treats
	// Pending as unscannable, so passing here would let a run succeed without
	// having scanned the endpoint: exit 2 (scan error) instead, and let it win
	// over a 1 from the gate checks below.
	if pending := pendingReports(reports); len(pending) > 0 {
		exitCode = 2
		setupLog.Error(nil, "the scan could not check every in-scope endpoint; reports left Pending",
			"pending", len(pending), "endpoints", pending,
			"drainTimeout", cfg.shutdownDrainTimeout.String())
	}

	if exitCode == 0 && export.HasNonCompliantReports(reports) {
		exitCode = 1
		setupLog.Info("non-compliant endpoints detected", "exitCode", exitCode)
	}

	if exitCode == 0 && cfg.requirePQC {
		gate := export.EvaluatePQCGate(reports)
		setupLog.Info("PQC gate results",
			"ready", gate.Ready, "notReady", gate.NotReady, "skipped", gate.Skipped)
		if !gate.Passed() {
			exitCode = 1
			setupLog.Info("endpoints are not PQC-ready", "exitCode", exitCode,
				"notReady", gate.NotReadyReports)
		}
	}

	if exitCode == 0 && cfg.requirePQCPolicy {
		gate := export.EvaluatePQCPolicyGate(reports)
		setupLog.Info("PQC policy gate results",
			"policy", gate.Policy, "compliant", gate.Compliant,
			"transitional", gate.Transitional, "nonCompliant", gate.NonCompliant,
			"skipped", gate.Skipped)
		if !gate.Passed(cfg.allowTransitional) {
			exitCode = 1
			setupLog.Info("endpoints are not compliant with the PQC policy", "exitCode", exitCode,
				"nonCompliant", gate.NonCompliantReports,
				"transitional", gate.TransitionalReports)
		}
	}

	if cfg.expectedGroups != "" {
		groups := export.SplitGroups(cfg.expectedGroups)
		// The mode was validated in validateConfig, which exits on an unknown value.
		mode, _ := export.ParseGroupsMode(cfg.groupsMode)
		result := export.EvaluateExpectedGroups(reports, groups, mode)
		setupLog.Info("expected groups assertion",
			"mode", result.Mode, "checked", result.Checked,
			"passed", result.PassedN, "failed", result.FailedN, "skipped", result.SkippedN)
		if cfg.failOnGroupMismatch && !result.Passed() {
			if exitCode == 0 {
				exitCode = 1
			}
			setupLog.Info("advertised TLS groups do not satisfy --expected-groups", "exitCode", exitCode)
		}
	}

	if cfg.outputFormat != "" {
		if err := writeRunOnceOutput(reports, cfg); err != nil {
			setupLog.Error(err, "failed to write output")
			if exitCode == 0 {
				exitCode = 2
			}
		}
	}

	cancel()
	os.Exit(exitCode)
}

// pendingReports names the reports whose check never completed, as
// "host:port", sorted so the run's output is stable. A run-once run drains
// in-flight checks first, so a Pending report here means the scan could not
// check it and the gates will skip it.
func pendingReports(reports []securityv1alpha1.TLSComplianceReport) []string {
	var pending []string
	for i := range reports {
		if reports[i].Status.ComplianceStatus != securityv1alpha1.ComplianceStatusPending {
			continue
		}
		pending = append(pending, net.JoinHostPort(
			reports[i].Spec.Host, strconv.Itoa(int(reports[i].Spec.Port))))
	}
	sort.Strings(pending)
	return pending
}

func writeRunOnceOutput(reports []securityv1alpha1.TLSComplianceReport, cfg *operatorConfig) error {
	var w io.Writer = os.Stdout
	if cfg.outputFile != "" {
		f, err := os.Create(cfg.outputFile)
		if err != nil {
			return fmt.Errorf("creating output file: %w", err)
		}
		defer f.Close()
		w = f
		setupLog.Info("writing results", "file", cfg.outputFile, "format", cfg.outputFormat)
	}

	switch cfg.outputFormat {
	case "csv":
		return export.WriteCSV(w, reports)
	case "json":
		return export.WriteJSON(w, reports)
	case "yaml":
		return export.WriteYAML(w, reports)
	case "junit":
		return export.WriteJUnitWithOptions(w, reports, junitOptions(cfg))
	case "markdown":
		return export.WriteMarkdown(w, reports)
	case "html":
		return export.WriteHTML(w, reports)
	case "sarif":
		return export.WriteSARIF(w, reports)
	default:
		return fmt.Errorf("unknown output format: %s", cfg.outputFormat)
	}
}

// junitOptions carries the configured gates into the JUnit report, so a gate
// failure shows up as a testcase failure instead of only an exit code.
func junitOptions(cfg *operatorConfig) export.JUnitOptions {
	opts := export.JUnitOptions{RequirePQC: cfg.requirePQC}
	if cfg.expectedGroups != "" {
		opts.ExpectedGroups = export.SplitGroups(cfg.expectedGroups)
		// The mode was validated in validateConfig, which exits on an unknown value.
		opts.GroupsMode, _ = export.ParseGroupsMode(cfg.groupsMode)
	}
	return opts
}

// envFlagMapping maps environment variable names to their corresponding flag names.
var envFlagMapping = []struct {
	envVar   string
	flagName string
}{
	{"TLS_COMPLIANCE_SCAN_INTERVAL", "scan-interval"},
	{"TLS_COMPLIANCE_CLEANUP_INTERVAL", "cleanup-interval"},
	{"TLS_COMPLIANCE_CHECK_TIMEOUT", "tls-check-timeout"},
	{"TLS_COMPLIANCE_RATE_LIMIT", "rate-limit"},
	{"TLS_COMPLIANCE_RATE_BURST", "rate-burst"},
	{"TLS_COMPLIANCE_WORKERS", "workers"},
	{"TLS_COMPLIANCE_INCLUDE_NAMESPACES", "include-namespaces"},
	{"TLS_COMPLIANCE_EXCLUDE_NAMESPACES", "exclude-namespaces"},
	{"TLS_COMPLIANCE_CERT_EXPIRY_WARNING_DAYS", "cert-expiry-warning-days"},
	{"TLS_COMPLIANCE_PROFILE_REFRESH_INTERVAL", "profile-refresh-interval"},
	{"TLS_COMPLIANCE_TLS_PROFILE_TYPE", "tls-profile-type"},
	{"TLS_COMPLIANCE_CUSTOM_PROFILE", "custom-profile"},
	{"TLS_COMPLIANCE_POLICY_CONFIGMAP", "policy-configmap"},
	{"TLS_COMPLIANCE_MAX_RETRIES", "max-retries"},
	{"TLS_COMPLIANCE_RETRY_BACKOFF", "retry-backoff"},
	{"TLS_COMPLIANCE_MAX_BACKOFF", "max-backoff"},
	{"TLS_COMPLIANCE_EXTRA_TLS_PORTS", "extra-tls-ports"},
	{"TLS_COMPLIANCE_STARTTLS_PORTS", "starttls-ports"},
	{"TLS_COMPLIANCE_DISCOVER_STARTTLS_PORTS", "discover-starttls-ports"},
	{"TLS_COMPLIANCE_SCAN_ALL_PORTS", "scan-all-ports"},
	{"TLS_COMPLIANCE_DISCOVER_LISTENING_PORTS", "discover-listening-ports"},
	{"TLS_COMPLIANCE_SCAN_HOST_PORTS", "scan-host-ports"},
	{"TLS_COMPLIANCE_ENUMERATE_CIPHERS", "enumerate-ciphers"},
	{"TLS_COMPLIANCE_DETECT_CIPHER_PREFERENCE", "detect-cipher-preference"},
	{"TLS_COMPLIANCE_NAMESPACE_RATE_LIMITS", "namespace-rate-limits"},
	{"TLS_COMPLIANCE_METRICS_PER_ENDPOINT", "metrics-per-endpoint"},
	{"TLS_COMPLIANCE_CLIENT_CERT", "client-cert"},
	{"TLS_COMPLIANCE_CLIENT_KEY", "client-key"},
	{"TLS_COMPLIANCE_CA_CERT", "ca-cert"},
	{"TLS_COMPLIANCE_NOTIFY_WEBHOOK", "notify-webhook"},
	{"TLS_COMPLIANCE_NOTIFY_TIMEOUT", "notify-timeout"},
	{"TLS_COMPLIANCE_NOTIFY_RETRIES", "notify-retries"},
	{"TLS_COMPLIANCE_REPORT_RETENTION_DAYS", "report-retention-days"},
	{"TLS_COMPLIANCE_MAX_HISTORY_ENTRIES", "max-history-entries"},
	{"TLS_COMPLIANCE_LOG_FORMAT", "log-format"},
	{"TLS_COMPLIANCE_RUN_ONCE", "run-once"},
	{"TLS_COMPLIANCE_DRY_RUN", "dry-run"},
	{"TLS_COMPLIANCE_REQUIRE_PQC", "require-pqc"},
	{"TLS_COMPLIANCE_REQUIRE_PQC_POLICY", "require-pqc-policy"},
	{"TLS_COMPLIANCE_ALLOW_TRANSITIONAL", "allow-transitional"},
	{"TLS_COMPLIANCE_EXPECTED_GROUPS", "expected-groups"},
	{"TLS_COMPLIANCE_EXPECTED_GROUPS_MODE", "expected-groups-mode"},
	{"TLS_COMPLIANCE_PQC_POLICY", "pqc-policy"},
	{"TLS_COMPLIANCE_FAIL_ON_GROUP_MISMATCH", "fail-on-group-mismatch"},
	{"TLS_COMPLIANCE_OUTPUT_FORMAT", "output-format"},
	{"TLS_COMPLIANCE_OUTPUT_FILE", "output-file"},
	{"TLS_COMPLIANCE_SHUTDOWN_DRAIN_TIMEOUT", "shutdown-drain-timeout"},
	{"TLS_COMPLIANCE_SCAN_WINDOW_START", "scan-window-start"},
	{"TLS_COMPLIANCE_SCAN_WINDOW_END", "scan-window-end"},
	{"TLS_COMPLIANCE_SCAN_WINDOW_TIMEZONE", "scan-window-timezone"},
}

// resolveEnvConfig applies environment variable overrides to flags that were not
// explicitly set on the command line. Precedence: CLI flag > env var > default.
// It returns log messages describing which overrides were applied.
func resolveEnvConfig(fs *flag.FlagSet, lookupEnv func(string) (string, bool)) []string {
	// Build set of flags explicitly set via CLI
	explicitlySet := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		explicitlySet[f.Name] = true
	})

	var messages []string

	for _, mapping := range envFlagMapping {
		if explicitlySet[mapping.flagName] {
			messages = append(messages, fmt.Sprintf("config: %s set via CLI flag", mapping.flagName))
			continue
		}

		envVal, ok := lookupEnv(mapping.envVar)
		if !ok || envVal == "" {
			messages = append(messages, fmt.Sprintf("config: %s using default", mapping.flagName))
			continue
		}

		f := fs.Lookup(mapping.flagName)
		if f == nil {
			continue
		}

		// Validate the value before applying
		if err := validateEnvValue(mapping.flagName, envVal); err != nil {
			messages = append(messages, fmt.Sprintf("config: ignoring invalid %s=%q: %v", mapping.envVar, envVal, err))
			continue
		}

		if err := f.Value.Set(envVal); err != nil {
			messages = append(messages, fmt.Sprintf("config: ignoring invalid %s=%q: %v", mapping.envVar, envVal, err))
			continue
		}

		messages = append(messages, fmt.Sprintf("config: %s set via env %s=%s", mapping.flagName, mapping.envVar, envVal))
	}

	return messages
}

// validateEnvValue performs type-appropriate validation for known flag types.
func validateEnvValue(flagName, value string) error {
	switch flagName {
	case "scan-interval", "cleanup-interval", "tls-check-timeout", "profile-refresh-interval", "retry-backoff", "max-backoff", "notify-timeout":
		if _, err := time.ParseDuration(value); err != nil {
			return fmt.Errorf("invalid duration: %w", err)
		}
	case "rate-limit":
		f, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return fmt.Errorf("invalid float: %w", err)
		}
		if f <= 0 {
			return fmt.Errorf("must be positive, got %v", f)
		}
	case "rate-burst":
		return validateIntRange(value, 1, 1000)
	case "cert-expiry-warning-days":
		return validateIntRange(value, 1, 365)
	case "workers":
		return validateIntRange(value, 1, 50)
	case "max-retries", "notify-retries":
		return validateIntRange(value, 0, 10)
	case "extra-tls-ports":
		_, err := parsePortList(value)
		return err
	case "starttls-ports":
		_, err := tlscheck.ParseSTARTTLSPorts(value)
		return err
	case "log-format":
		if value != "text" && value != "json" {
			return fmt.Errorf("must be text or json, got %q", value)
		}
	case "run-once", "dry-run", "require-pqc", "require-pqc-policy", "allow-transitional", "fail-on-group-mismatch", "scan-all-ports", "discover-starttls-ports", "discover-listening-ports", "enumerate-ciphers", "detect-cipher-preference", "metrics-per-endpoint":
		if value != "true" && value != "false" && value != "1" && value != "0" {
			return fmt.Errorf("must be true or false, got %q", value)
		}
	case "report-retention-days":
		return validateIntRange(value, 0, 3650)
	case "max-history-entries":
		return validateIntRange(value, 1, 100)
	case "output-format":
		switch value {
		case "csv", "json", "yaml", "junit", "markdown", "html", "sarif":
		default:
			return fmt.Errorf("must be csv, json, yaml, junit, markdown, html, or sarif, got %q", value)
		}
	case "scan-window-start", "scan-window-end":
		if _, err := time.Parse(controller.ScanWindowTimeFormat, value); err != nil {
			return fmt.Errorf("invalid HH:MM time: %w", err)
		}
	case "scan-window-timezone":
		if _, err := time.LoadLocation(value); err != nil {
			return fmt.Errorf("invalid IANA timezone: %w", err)
		}
	case "tls-profile-type":
		if err := tlsprofile.ValidateProfileType(value); err != nil {
			return err
		}
	}
	return nil
}

func validateIntRange(value string, min, max int) error {
	v, err := strconv.Atoi(value)
	if err != nil {
		return fmt.Errorf("invalid integer: %w", err)
	}
	if v < min || v > max {
		return fmt.Errorf("must be between %d and %d, got %d", min, max, v)
	}
	return nil
}

// discoveryTLSPorts returns the ports, beyond the built-in TLS ports, that
// endpoint discovery treats as TLS: --extra-tls-ports, plus every STARTTLS
// port when discoverSTARTTLS is set.
func discoveryTLSPorts(extra map[int32]bool, discoverSTARTTLS bool, starttlsOverrides map[int]string) map[int32]bool {
	ports := maps.Clone(extra)
	if ports == nil {
		ports = map[int32]bool{}
	}
	if discoverSTARTTLS {
		maps.Copy(ports, tlscheck.STARTTLSPortSet(starttlsOverrides))
	}
	return ports
}

func parsePortList(value string) (map[int32]bool, error) {
	ports := map[int32]bool{}
	for _, s := range strings.Split(value, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", s, err)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port %d out of range (1-65535)", p)
		}
		ports[int32(p)] = true
	}
	return ports, nil
}

// policyReloader compiles the policy ConfigMap on change and swaps it into the
// store, so an edit takes effect without restarting the operator. A rejected
// edit leaves the previous policy in force.
type policyReloader struct {
	store *policy.Store
	key   client.ObjectKey
	log   logr.Logger
	// applied holds the policy.yaml text of the in-force policy so the initial
	// informer replay does not look like a change.
	applied atomic.Value // string
}

// watch waits for the cache to sync and then applies every change to the
// policy ConfigMap. It blocks until ctx is cancelled.
func (p *policyReloader) watch(ctx context.Context, mgr ctrl.Manager) error {
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		return fmt.Errorf("cache did not sync while watching the policy ConfigMap")
	}
	informer, err := mgr.GetCache().GetInformer(ctx, &corev1.ConfigMap{})
	if err != nil {
		return fmt.Errorf("get ConfigMap informer: %w", err)
	}
	_, err = informer.AddEventHandler(toolscache.FilteringResourceEventHandler{
		FilterFunc: func(obj interface{}) bool {
			_, ok := p.owningConfigMap(obj)
			return ok
		},
		Handler: toolscache.ResourceEventHandlerFuncs{
			AddFunc:    p.apply,
			UpdateFunc: func(_, newObj interface{}) { p.apply(newObj) },
		},
	})
	if err != nil {
		return fmt.Errorf("watch policy ConfigMap: %w", err)
	}
	p.log.Info("watching the policy ConfigMap for changes", "configMap", p.key.String())
	<-ctx.Done()
	return nil
}

// markApplied records data as the in-force policy text.
func (p *policyReloader) markApplied(data string) {
	p.applied.Store(data)
}

// lastApplied returns the in-force policy text.
func (p *policyReloader) lastApplied() string {
	data, _ := p.applied.Load().(string)
	return data
}

// owningConfigMap reports whether obj is the watched ConfigMap, returning it
// when it is. The informer filter and apply share this single predicate.
func (p *policyReloader) owningConfigMap(obj interface{}) (*corev1.ConfigMap, bool) {
	cm, ok := obj.(*corev1.ConfigMap)
	if !ok || cm.Namespace != p.key.Namespace || cm.Name != p.key.Name {
		return nil, false
	}
	return cm, true
}

// apply compiles an updated ConfigMap and swaps it into the store.
func (p *policyReloader) apply(obj interface{}) {
	cm, ok := p.owningConfigMap(obj)
	if !ok {
		return
	}
	data := cm.Data["policy.yaml"]
	if data == p.lastApplied() {
		return
	}
	compiled, err := policy.Compile([]byte(data))
	if err != nil {
		p.log.Error(err, "policy reload rejected; keeping the previous policy", "configMap", p.key.String())
		return
	}
	p.store.Set(compiled.Policy)
	p.markApplied(data)
	for _, warning := range compiled.Warnings {
		p.log.Info("policy warning", "warning", warning)
	}
	p.log.Info("policy reloaded", "configMap", p.key.String())
}

// validatedPQCPolicy returns the policy for a --pqc-policy value already
// validated at startup.
func validatedPQCPolicy(value string) pqcpolicy.Policy {
	policy, _ := pqcpolicy.ParsePolicy(value)
	return policy
}
