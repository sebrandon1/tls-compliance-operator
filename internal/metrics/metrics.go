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

package metrics

import (
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/pqcpolicy"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
)

const (
	// MetricsNamespace is the namespace for all tls_compliance metrics
	MetricsNamespace = "tls_compliance"

	ResultSuccess    = "success"
	ResultError      = "error"
	ErrorTypeProcess = "process"

	// NotificationSuccess marks a webhook delivery the receiver accepted.
	NotificationSuccess = "success"
	// NotificationError marks a webhook delivery that failed or was rejected.
	NotificationError = "error"

	// ScanSkipReasonOutsideWindow marks a cycle skipped because the configured
	// daily scan window is closed.
	ScanSkipReasonOutsideWindow = "outside_window"
	// ScanSkipReasonInvalidWindow marks a cycle skipped because the scan window
	// configuration could not be evaluated.
	ScanSkipReasonInvalidWindow = "invalid_window"
	// Only reasons that can actually occur belong here. The periodic scan runs
	// inline on its own goroutine, so a cycle is never skipped because a
	// previous one is still running; a tick that lands during a scan is
	// buffered by the ticker and runs immediately afterwards.
)

// cipherGrades is the fixed cipher grade scale. Only these values are ever
// published, so a malformed grade cannot create an unbounded label set.
var cipherGrades = []string{"A", "B", "C", "D", "F"}

// keyStrengthGrades is the fixed key strength scale. Only these values are ever
// published, so a malformed grade cannot create an unbounded label set.
var keyStrengthGrades = []string{"Strong", "Acceptable", "Weak", "Unknown"}

var (
	// EndpointsTotal tracks total endpoints by compliance status
	EndpointsTotal = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{ //nolint:promlinter // renaming would break existing dashboards
			Namespace: MetricsNamespace,
			Name:      "endpoints_total",
			Help:      "Total number of endpoints by compliance status",
		},
		[]string{"status"},
	)

	// CheckDurationSeconds tracks TLS check duration
	CheckDurationSeconds = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Namespace: MetricsNamespace,
			Name:      "check_duration_seconds",
			Help:      "Duration of TLS endpoint checks in seconds",
			Buckets:   []float64{0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0},
		},
	)

	// CertificateExpiryDays tracks days until certificate expiry
	CertificateExpiryDays = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{ //nolint:promlinter // days is more user-friendly than seconds for cert expiry
			Namespace: MetricsNamespace,
			Name:      "certificate_expiry_days",
			Help:      "Number of days until certificate expiry",
		},
		[]string{"host", "port"},
	)

	// CertificateChainTrusted records the chain verdict: 1 trusted, 0 untrusted.
	CertificateChainTrusted = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "certificate_chain_trusted",
			Help:      "Whether the endpoint certificate chain verified against the configured CA roots (1) or not (0)",
		},
		[]string{"host", "port"},
	)

	// VersionSupport tracks TLS version support per endpoint
	VersionSupport = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "version_support",
			Help:      "TLS version support (1=supported, 0=not supported)",
		},
		[]string{"host", "port", "version"},
	)

	// ForwardSecrecy tracks whether all ciphers support forward secrecy per endpoint
	ForwardSecrecy = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "forward_secrecy",
			Help:      "Forward secrecy support (1=all ciphers use ephemeral key exchange, 0=not)",
		},
		[]string{"host", "port"},
	)

	// PQCReadiness tracks PQC readiness status per endpoint (1=current status, 0=not)
	PQCReadiness = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "pqc_readiness",
			Help:      "Post-quantum cryptography readiness (1=current status, 0=not)",
		},
		[]string{"host", "port", "readiness"},
	)

	// PQCKeyExchangeGroup marks each post-quantum key exchange group an
	// endpoint accepts (1 per accepted group; absent groups have no series).
	PQCKeyExchangeGroup = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "pqc_key_exchange_group",
			Help:      "Post-quantum key exchange group accepted by the endpoint (1=accepted)",
		},
		[]string{"host", "port", "group"},
	)

	// PQCPolicyStatus tracks the result of grading an endpoint against the
	// --pqc-policy (1=current status, 0=not). Absent when no policy is set.
	PQCPolicyStatus = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "pqc_policy_status",
			Help:      "Post-quantum policy grade per endpoint (1=current status, 0=not)",
		},
		[]string{"host", "port", "policy", "status"},
	)

	// ProfileCompliance tracks whether an endpoint complies with the TLS
	// security profile configured for a component (1=compliant, 0=not).
	ProfileCompliance = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "profile_compliant",
			Help:      "Whether the endpoint complies with the component's TLS security profile (1=compliant, 0=not)",
		},
		[]string{"host", "port", "component", "profile"},
	)

	// CipherGrade tracks the worst cipher grade seen for an endpoint. Exactly
	// one grade in the fixed scale is 1; the rest are 0.
	CipherGrade = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "cipher_grade",
			Help:      "Worst cipher suite grade for the endpoint (1=current grade)",
		},
		[]string{"host", "port", "grade"},
	)

	// KeyStrength tracks the assessed certificate key strength for an endpoint.
	// Exactly one grade in the fixed scale is 1; the rest are 0.
	KeyStrength = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "key_strength",
			Help:      "Certificate key strength (1=current grade)",
		},
		[]string{"host", "port", "strength"},
	)

	// ReconcileTotal tracks reconciliation attempts
	ReconcileTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "reconcile_total",
			Help:      "Total number of reconciliation attempts",
		},
		[]string{"result"},
	)

	// ScanCycleDurationSeconds tracks full scan cycle duration
	ScanCycleDurationSeconds = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Namespace: MetricsNamespace,
			Name:      "scan_cycle_duration_seconds",
			Help:      "Duration of full scan cycles in seconds",
			Buckets:   []float64{1, 5, 10, 30, 60, 120, 300, 600},
		},
	)

	// CheckRetriesTotal tracks the number of TLS check retry attempts
	CheckRetriesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "check_retries_total",
			Help:      "Total number of TLS check retry attempts",
		},
		[]string{"reason"},
	)

	// CheckRetriesExhaustedTotal tracks how many times retries were exhausted
	CheckRetriesExhaustedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "check_retries_exhausted_total",
			Help:      "Total number of times TLS check retries were exhausted",
		},
	)

	// ReconcileErrorsTotal tracks errors in resource-specific reconciliation handlers
	ReconcileErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "reconcile_errors_total",
			Help:      "Total number of errors during resource reconciliation by source kind and error type",
		},
		[]string{"source_kind", "error_type"},
	)

	// ScanCycleErrorsTotal tracks the number of periodic scan cycle failures
	ScanCycleErrorsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "scan_cycle_errors_total",
			Help:      "Total number of periodic scan cycle failures",
		},
	)

	// ScanCycleOverranTotal tracks periodic scan cycles that took longer than
	// the configured scan interval. The ticker buffers one tick, so an
	// overrunning cycle makes the next one start with no gap.
	ScanCycleOverranTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "scan_cycle_overran_total",
			Help:      "Total number of periodic scan cycles that took longer than the configured scan interval",
		},
	)

	// ScanCycleSkippedTotal tracks periodic scan cycles that did not run, by
	// reason. Reasons are a closed set (see the ScanSkipReason* constants).
	ScanCycleSkippedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "scan_cycle_skipped_total",
			Help:      "Total number of periodic scan cycles skipped, by reason",
		},
		[]string{"reason"},
	)

	// ScanCycleLastCompletedTimestamp records the Unix timestamp of the last successful periodic scan
	ScanCycleLastCompletedTimestamp = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "scan_cycle_last_completed_timestamp",
			Help:      "Unix timestamp of the last completed periodic scan cycle",
		},
	)

	// ScanCycleNextScheduledTimestamp records when the next periodic scan is
	// expected, so a stalled loop is distinguishable from a closed window.
	ScanCycleNextScheduledTimestamp = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "scan_cycle_next_scheduled_timestamp_seconds",
			Help:      "Unix timestamp of the next expected periodic scan cycle (0 when none is scheduled)",
		},
	)

	// CleanupCycleLastCompletedTimestamp records the Unix timestamp of the last successful cleanup
	CleanupCycleLastCompletedTimestamp = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "cleanup_cycle_last_completed_timestamp",
			Help:      "Unix timestamp of the last completed cleanup cycle",
		},
	)

	// ReportsTTLDeletedTotal tracks reports deleted by retention policy
	ReportsTTLDeletedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "reports_ttl_deleted_total",
			Help:      "Total number of TLSComplianceReports deleted by retention policy",
		},
	)

	FIPSModeEnabled = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "fips_mode_enabled",
			Help:      "Whether the cluster is running in FIPS mode (1=yes, 0=no)",
		},
	)

	// WorkerPoolInUse tracks the number of worker pool slots currently in use
	WorkerPoolInUse = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "worker_pool_in_use",
			Help:      "Number of worker pool slots currently in use",
		},
	)

	// EndpointsDiscoveredTotal tracks the total number of endpoints discovered
	EndpointsDiscoveredTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "endpoints_discovered_total",
			Help:      "Total number of endpoints discovered",
		},
		[]string{"source_kind", "namespace"},
	)

	// ReconcileLatencySeconds tracks reconciliation latency by resource type
	ReconcileLatencySeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: MetricsNamespace,
			Name:      "reconcile_latency_seconds",
			Help:      "End-to-end reconciliation latency from event receipt to completion, in seconds",
			Buckets:   []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0},
		},
		[]string{"source_kind"},
	)

	// ReconcileInFlight tracks the number of reconciliations currently in progress
	ReconcileInFlight = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: MetricsNamespace,
			Name:      "reconcile_in_flight",
			Help:      "Number of reconciliations currently in progress",
		},
	)

	// ReconcileByResourceTotal tracks reconciliation attempts by resource type and result
	ReconcileByResourceTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "reconcile_by_resource_total",
			Help:      "Total reconciliation attempts by resource type and result",
		},
		[]string{"source_kind", "result"},
	)

	// PortDiscoveryTotal tracks how listening ports were obtained for pod scans
	// (exec /proc/net/tcp versus declared container ports only).
	PortDiscoveryTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "port_discovery_total",
			Help:      "Total pod port-discovery outcomes by method (exec or declared)",
		},
		[]string{"method"},
	)

	// PolicyExemptionsTotal tracks endpoints exempted from profile adherence
	// by the policy ConfigMap.
	PolicyExemptionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "policy_exemptions_total",
			Help:      "Total endpoints exempted from TLS profile adherence by policy",
		},
		[]string{"profile"},
	)

	// CheckErrorsTotal tracks TLS check errors by failure reason
	CheckErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "check_errors_total",
			Help:      "Total number of TLS check errors by failure reason",
		},
		[]string{"reason"},
	)

	// CircuitOpenSkippedTotal tracks TLS checks skipped because the endpoint circuit is open
	CircuitOpenSkippedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "circuit_open_skipped_total",
			Help:      "Total number of TLS checks skipped because the endpoint circuit breaker is open",
		},
	)

	// NotificationsTotal tracks webhook deliveries by outcome
	NotificationsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "notifications_total",
			Help:      "Total number of notification webhook deliveries by result",
		},
		[]string{"result"},
	)
)

func init() {
	metrics.Registry.MustRegister(
		EndpointsTotal,
		CheckDurationSeconds,
		CertificateExpiryDays,
		CertificateChainTrusted,
		VersionSupport,
		ForwardSecrecy,
		PQCReadiness,
		PQCKeyExchangeGroup,
		PQCPolicyStatus,
		ProfileCompliance,
		CipherGrade,
		KeyStrength,
		ReconcileTotal,
		ScanCycleDurationSeconds,
		ScanCycleErrorsTotal,
		ScanCycleOverranTotal,
		CheckRetriesTotal,
		CheckRetriesExhaustedTotal,
		ReconcileErrorsTotal,
		ScanCycleSkippedTotal,
		ScanCycleLastCompletedTimestamp,
		ScanCycleNextScheduledTimestamp,
		CleanupCycleLastCompletedTimestamp,
		ReportsTTLDeletedTotal,
		FIPSModeEnabled,
		WorkerPoolInUse,
		EndpointsDiscoveredTotal,
		ReconcileLatencySeconds,
		ReconcileInFlight,
		ReconcileByResourceTotal,
		CheckErrorsTotal,
		PortDiscoveryTotal,
		PolicyExemptionsTotal,
		CircuitOpenSkippedTotal,
		NotificationsTotal,
	)
}

// RecordReconcile records a reconciliation result
func RecordReconcile(result string) {
	ReconcileTotal.WithLabelValues(result).Inc()
}

// RecordCheckDuration records the duration of a TLS check
func RecordCheckDuration(durationSeconds float64) {
	CheckDurationSeconds.Observe(durationSeconds)
}

// RecordCertExpiry records the days until certificate expiry
func RecordCertExpiry(host, port string, days float64) {
	CertificateExpiryDays.WithLabelValues(host, port).Set(days)
}

// RecordCertificateTrust records the certificate chain verdict.
func RecordCertificateTrust(host, port string, trusted bool) {
	val := float64(0)
	if trusted {
		val = 1
	}
	CertificateChainTrusted.WithLabelValues(host, port).Set(val)
}

// RecordForwardSecrecy records whether all ciphers support forward secrecy
func RecordForwardSecrecy(host, port string, supported bool) {
	val := float64(0)
	if supported {
		val = 1
	}
	ForwardSecrecy.WithLabelValues(host, port).Set(val)
}

// RecordVersionSupport records whether a TLS version is supported
func RecordVersionSupport(host, port, version string, supported bool) {
	val := float64(0)
	if supported {
		val = 1
	}
	VersionSupport.WithLabelValues(host, port, version).Set(val)
}

// RecordPQCReadiness records the PQC readiness status for an endpoint.
// Sets the given readiness level to 1 and all others to 0.
func RecordPQCReadiness(host, port string, readiness securityv1alpha1.PQCReadiness) {
	for _, level := range securityv1alpha1.PQCReadinessLevels {
		val := float64(0)
		if level == readiness {
			val = 1
		}
		PQCReadiness.WithLabelValues(host, port, string(level)).Set(val)
	}
}

// RecordPQCKeyExchangeGroups replaces the set of PQ key exchange groups
// recorded for an endpoint. Only the known PQ groups can appear, so groups the
// endpoint no longer accepts are deleted by name rather than by scanning every
// series.
func RecordPQCKeyExchangeGroups(host, port string, groups []string) {
	for _, id := range tlscheck.PQGroups {
		group := id.String()
		if slices.Contains(groups, group) {
			PQCKeyExchangeGroup.WithLabelValues(host, port, group).Set(1)
		} else {
			PQCKeyExchangeGroup.DeleteLabelValues(host, port, group)
		}
	}
}

// RecordPQCPolicyStatus records an endpoint's grade under the given policy,
// setting that status to 1 and the others to 0. An empty policy records
// nothing; --pqc-policy is fixed for the life of the process, so no stale
// series need clearing.
func RecordPQCPolicyStatus(host, port, policy, status string) {
	if policy == "" {
		return
	}
	for _, s := range pqcpolicy.Statuses {
		val := float64(0)
		if string(s) == status {
			val = 1
		}
		PQCPolicyStatus.WithLabelValues(host, port, policy, string(s)).Set(val)
	}
}

// RecordProfileCompliance records whether an endpoint complies with the TLS
// security profile in force for a component.
func RecordProfileCompliance(host, port, component, profile string, compliant bool) {
	val := float64(0)
	if compliant {
		val = 1
	}
	ProfileCompliance.WithLabelValues(host, port, component, profile).Set(val)
}

// RecordCipherGrade records the endpoint's worst cipher grade, setting that
// grade to 1 and every other grade in the scale to 0. An unknown or empty
// grade publishes no series, and any previously published grade is cleared.
func RecordCipherGrade(host, port, grade string) {
	labels := prometheus.Labels{"host": host, "port": port}
	if !slices.Contains(cipherGrades, grade) {
		CipherGrade.DeletePartialMatch(labels)
		return
	}

	for _, known := range cipherGrades {
		val := float64(0)
		if known == grade {
			val = 1
		}
		CipherGrade.WithLabelValues(host, port, known).Set(val)
	}
}

// RecordKeyStrength records the endpoint's certificate key strength, setting
// that grade to 1 and every other grade in the scale to 0. An empty grade
// publishes no series, and any previously published grade is cleared.
func RecordKeyStrength(host, port, grade string) {
	labels := prometheus.Labels{"host": host, "port": port}
	if !slices.Contains(keyStrengthGrades, grade) {
		KeyStrength.DeletePartialMatch(labels)
		return
	}

	for _, known := range keyStrengthGrades {
		val := float64(0)
		if known == grade {
			val = 1
		}
		KeyStrength.WithLabelValues(host, port, known).Set(val)
	}
}

// RecordScanCycleDuration records the duration of a full scan cycle
func RecordScanCycleDuration(durationSeconds float64) {
	ScanCycleDurationSeconds.Observe(durationSeconds)
}

// RecordScanCycleError records a periodic scan cycle failure
func RecordScanCycleError() {
	ScanCycleErrorsTotal.Inc()
}

// RecordScanCycleOverran records a scan cycle that ran longer than the
// configured scan interval.
func RecordScanCycleOverran() {
	ScanCycleOverranTotal.Inc()
}

// RecordRetry records a TLS check retry attempt with the given failure reason
func RecordRetry(reason string) {
	CheckRetriesTotal.WithLabelValues(reason).Inc()
}

// RecordRetriesExhausted records that retries were exhausted for a TLS check
func RecordRetriesExhausted() {
	CheckRetriesExhaustedTotal.Inc()
}

// RecordReconcileError records an error during resource reconciliation
func RecordReconcileError(sourceKind, errorType string) {
	ReconcileErrorsTotal.WithLabelValues(sourceKind, errorType).Inc()
}

// RecordScanCycleSkipped records a periodic scan cycle that did not run.
// Reason must be one of the ScanSkipReason* constants.
func RecordScanCycleSkipped(reason string) {
	ScanCycleSkippedTotal.WithLabelValues(reason).Inc()
}

// RecordNextScanTime records when the next periodic scan is expected. A zero
// time clears the gauge, so a stopped operator does not advertise a future scan.
func RecordNextScanTime(t time.Time) {
	if t.IsZero() {
		ScanCycleNextScheduledTimestamp.Set(0)
		return
	}
	ScanCycleNextScheduledTimestamp.Set(float64(t.Unix()))
}

// RecordScanCycleCompleted sets the scan cycle timestamp to the current time
func RecordScanCycleCompleted() {
	ScanCycleLastCompletedTimestamp.SetToCurrentTime()
}

// RecordCleanupCycleCompleted sets the cleanup cycle timestamp to the current time
func RecordCleanupCycleCompleted() {
	CleanupCycleLastCompletedTimestamp.SetToCurrentTime()
}

// DeleteCertificateMetrics removes the expiry and trust series for a host and port.
func DeleteCertificateMetrics(host, port string) {
	CertificateExpiryDays.DeleteLabelValues(host, port)
	CertificateChainTrusted.DeleteLabelValues(host, port)
}

// DeleteEndpointMetrics removes all per-endpoint metric label sets for a host:port
// to prevent stale time series from accumulating.
func DeleteEndpointMetrics(host, port string) {
	DeleteCertificateMetrics(host, port)
	ForwardSecrecy.DeleteLabelValues(host, port)
	for _, version := range []string{"ssl3.0", "1.0", "1.1", "1.2", "1.3"} {
		VersionSupport.DeleteLabelValues(host, port, version)
	}
	for _, level := range securityv1alpha1.PQCReadinessLevels {
		PQCReadiness.DeleteLabelValues(host, port, string(level))
	}
	// The profile label varies with the cluster's configured profile, so match
	// on host and port rather than enumerating label values.
	labels := prometheus.Labels{"host": host, "port": port}
	ProfileCompliance.DeletePartialMatch(labels)
	PQCKeyExchangeGroup.DeletePartialMatch(labels)
	PQCPolicyStatus.DeletePartialMatch(labels)
	CipherGrade.DeletePartialMatch(labels)
	KeyStrength.DeletePartialMatch(labels)
}

// RecordReportTTLDeleted records a report deleted by the retention policy
func RecordReportTTLDeleted() {
	ReportsTTLDeletedTotal.Inc()
}

// RecordFIPSMode records whether the cluster is running in FIPS mode
func RecordFIPSMode(enabled bool) {
	val := float64(0)
	if enabled {
		val = 1
	}
	FIPSModeEnabled.Set(val)
}

// RecordWorkerAcquire increments the worker pool in-use gauge
func RecordWorkerAcquire() {
	WorkerPoolInUse.Inc()
}

// RecordWorkerRelease decrements the worker pool in-use gauge
func RecordWorkerRelease() {
	WorkerPoolInUse.Dec()
}

// RecordEndpointDiscovered increments the endpoint discovery counter
func RecordEndpointDiscovered(sourceKind, namespace string) {
	EndpointsDiscoveredTotal.WithLabelValues(sourceKind, namespace).Inc()
}

// RecordReconcileLatency records reconciliation latency for a resource type
func RecordReconcileLatency(sourceKind string, durationSeconds float64) {
	ReconcileLatencySeconds.WithLabelValues(sourceKind).Observe(durationSeconds)
}

// RecordReconcileInFlightInc increments the in-flight reconciliation gauge
func RecordReconcileInFlightInc() {
	ReconcileInFlight.Inc()
}

// RecordReconcileInFlightDec decrements the in-flight reconciliation gauge
func RecordReconcileInFlightDec() {
	ReconcileInFlight.Dec()
}

// RecordPortDiscovery records how a pod's listening ports were discovered.
func RecordPortDiscovery(method string) {
	PortDiscoveryTotal.WithLabelValues(method).Inc()
}

// RecordPolicyExemption records an endpoint exempted by the policy ConfigMap.
func RecordPolicyExemption(profile string) {
	PolicyExemptionsTotal.WithLabelValues(profile).Inc()
}

// RecordReconcileByResource records a reconciliation attempt by resource type and result
func RecordReconcileByResource(sourceKind, result string) {
	ReconcileByResourceTotal.WithLabelValues(sourceKind, result).Inc()
}

// RecordReconcileSuccess records a successful reconciliation for both the aggregate
// and per-resource counters.
func RecordReconcileSuccess(sourceKind string) {
	ReconcileTotal.WithLabelValues(ResultSuccess).Inc()
	ReconcileByResourceTotal.WithLabelValues(sourceKind, ResultSuccess).Inc()
}

// RecordCheckError records a TLS check error by failure reason
func RecordCheckError(reason string) {
	CheckErrorsTotal.WithLabelValues(reason).Inc()
}

// RecordCircuitOpenSkipped records a TLS check skipped because the circuit is open
func RecordCircuitOpenSkipped() {
	CircuitOpenSkippedTotal.Inc()
}

// RecordNotification records a webhook delivery outcome.
func RecordNotification(result string) {
	NotificationsTotal.WithLabelValues(result).Inc()
}
