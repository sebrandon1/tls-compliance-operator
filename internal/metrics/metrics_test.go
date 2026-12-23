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
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
)

// --- helpers ---

func gaugeValue(g prometheus.Gauge) float64 {
	m := &dto.Metric{}
	_ = g.Write(m)
	return m.GetGauge().GetValue()
}

func counterValue(c prometheus.Counter) float64 {
	m := &dto.Metric{}
	_ = c.(prometheus.Metric).Write(m)
	return m.GetCounter().GetValue()
}

func gaugeVecValue(gv *prometheus.GaugeVec, labels ...string) float64 {
	g, _ := gv.GetMetricWithLabelValues(labels...)
	return gaugeValue(g)
}

func counterVecValue(cv *prometheus.CounterVec, labels ...string) float64 {
	c, _ := cv.GetMetricWithLabelValues(labels...)
	return counterValue(c)
}

func histogramCount(h prometheus.Histogram) uint64 {
	m := &dto.Metric{}
	_ = h.(prometheus.Metric).Write(m)
	return m.GetHistogram().GetSampleCount()
}

func histogramVecCount(hv *prometheus.HistogramVec, labels ...string) uint64 {
	h, _ := hv.GetMetricWithLabelValues(labels...)
	m := &dto.Metric{}
	_ = h.(prometheus.Metric).Write(m)
	return m.GetHistogram().GetSampleCount()
}

// seriesCount counts the series a collector currently publishes, without
// touching the process-wide registry.
func seriesCount(c prometheus.Collector) int {
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	families, err := reg.Gather()
	if err != nil {
		return -1
	}
	var n int
	for _, family := range families {
		n += len(family.GetMetric())
	}
	return n
}

func assertTimestampGaugeSetToNow(t *testing.T, recordFn func(), gauge prometheus.Gauge) {
	t.Helper()
	before := float64(time.Now().Unix())
	recordFn()
	after := float64(time.Now().Unix()) + 1

	val := gaugeValue(gauge)
	if val < before || val > after {
		t.Errorf("expected timestamp between %v and %v, got %v", before, after, val)
	}
}

func assertCounterInc(t *testing.T, c prometheus.Counter, fn func()) {
	t.Helper()
	before := counterValue(c)
	fn()
	after := counterValue(c)
	if after != before+1 {
		t.Errorf("expected counter to increment by 1, got %v -> %v", before, after)
	}
}

// --- tests ---

func TestRecordScanCycleCompleted(t *testing.T) {
	assertTimestampGaugeSetToNow(t, RecordScanCycleCompleted, ScanCycleLastCompletedTimestamp)
}

func TestRecordCleanupCycleCompleted(t *testing.T) {
	assertTimestampGaugeSetToNow(t, RecordCleanupCycleCompleted, CleanupCycleLastCompletedTimestamp)
}

func TestRecordFIPSMode(t *testing.T) {
	RecordFIPSMode(true)
	if v := gaugeValue(FIPSModeEnabled); v != 1 {
		t.Errorf("expected FIPS gauge 1, got %v", v)
	}

	RecordFIPSMode(false)
	if v := gaugeValue(FIPSModeEnabled); v != 0 {
		t.Errorf("expected FIPS gauge 0, got %v", v)
	}
}

func TestRecordReconcile(t *testing.T) {
	assertCounterInc(t, ReconcileTotal.WithLabelValues(ResultSuccess), func() {
		RecordReconcile(ResultSuccess)
	})
}

func TestRecordReconcileSuccess(t *testing.T) {
	beforeTotal := counterVecValue(ReconcileTotal, ResultSuccess)
	beforeByResource := counterVecValue(ReconcileByResourceTotal, "Service", ResultSuccess)
	RecordReconcileSuccess("Service")
	afterTotal := counterVecValue(ReconcileTotal, ResultSuccess)
	afterByResource := counterVecValue(ReconcileByResourceTotal, "Service", ResultSuccess)
	if afterTotal != beforeTotal+1 {
		t.Errorf("expected ReconcileTotal to increment by 1, got %v -> %v", beforeTotal, afterTotal)
	}
	if afterByResource != beforeByResource+1 {
		t.Errorf("expected ReconcileByResourceTotal to increment by 1, got %v -> %v", beforeByResource, afterByResource)
	}
}

func TestRecordCheckDuration(t *testing.T) {
	before := histogramCount(CheckDurationSeconds)
	RecordCheckDuration(1.5)
	after := histogramCount(CheckDurationSeconds)
	if after != before+1 {
		t.Errorf("expected histogram sample count to increment by 1, got %v -> %v", before, after)
	}
}

func TestRecordCertExpiry(t *testing.T) {
	RecordCertExpiry("example.com", "443", 30)
	if v := gaugeVecValue(CertificateExpiryDays, "example.com", "443"); v != 30 {
		t.Errorf("expected 30, got %v", v)
	}
}

func TestRecordForwardSecrecy(t *testing.T) {
	RecordForwardSecrecy("host", "443", true)
	if v := gaugeVecValue(ForwardSecrecy, "host", "443"); v != 1 {
		t.Errorf("expected 1, got %v", v)
	}
	RecordForwardSecrecy("host", "443", false)
	if v := gaugeVecValue(ForwardSecrecy, "host", "443"); v != 0 {
		t.Errorf("expected 0, got %v", v)
	}
}

func TestRecordVersionSupport(t *testing.T) {
	RecordVersionSupport("host", "443", "1.3", true)
	if v := gaugeVecValue(VersionSupport, "host", "443", "1.3"); v != 1 {
		t.Errorf("expected 1, got %v", v)
	}
	RecordVersionSupport("host", "443", "1.3", false)
	if v := gaugeVecValue(VersionSupport, "host", "443", "1.3"); v != 0 {
		t.Errorf("expected 0, got %v", v)
	}
}

func TestRecordPQCReadiness(t *testing.T) {
	RecordPQCReadiness("host", "443", securityv1alpha1.PQCReadinessPQCReady)
	if v := gaugeVecValue(PQCReadiness, "host", "443", string(securityv1alpha1.PQCReadinessPQCReady)); v != 1 {
		t.Errorf("expected PQCReady=1, got %v", v)
	}
	if v := gaugeVecValue(PQCReadiness, "host", "443", string(securityv1alpha1.PQCReadinessNoPQC)); v != 0 {
		t.Errorf("expected NoPQC=0, got %v", v)
	}
}

func TestRecordPQCReadiness_PQCFull(t *testing.T) {
	RecordPQCReadiness("full-host", "443", securityv1alpha1.PQCReadinessPQCFull)
	for _, level := range securityv1alpha1.PQCReadinessLevels {
		want := float64(0)
		if level == securityv1alpha1.PQCReadinessPQCFull {
			want = 1
		}
		if v := gaugeVecValue(PQCReadiness, "full-host", "443", string(level)); v != want {
			t.Errorf("%s = %v, want %v", level, v, want)
		}
	}
	DeleteEndpointMetrics("full-host", "443")
	if v := gaugeVecValue(PQCReadiness, "full-host", "443", string(securityv1alpha1.PQCReadinessPQCFull)); v != 0 {
		t.Errorf("expected PQCFull series deleted, got %v", v)
	}
}

func TestRecordScanCycleError(t *testing.T) {
	assertCounterInc(t, ScanCycleErrorsTotal, func() {
		RecordScanCycleError()
	})
}

func TestRecordScanCycleSkipped(t *testing.T) {
	for _, reason := range []string{
		ScanSkipReasonOutsideWindow,
		ScanSkipReasonInvalidWindow,
	} {
		t.Run(reason, func(t *testing.T) {
			before := counterVecValue(ScanCycleSkippedTotal, reason)
			RecordScanCycleSkipped(reason)
			after := counterVecValue(ScanCycleSkippedTotal, reason)
			if after != before+1 {
				t.Errorf("expected %s counter to increment by 1, got %v -> %v", reason, before, after)
			}
		})
	}
}

func TestRecordScanCycleOverran(t *testing.T) {
	assertCounterInc(t, ScanCycleOverranTotal, func() {
		RecordScanCycleOverran()
	})
}

func TestRecordNextScanTime(t *testing.T) {
	next := time.Date(2026, 1, 1, 3, 0, 0, 0, time.UTC)
	RecordNextScanTime(next)
	if got, want := gaugeValue(ScanCycleNextScheduledTimestamp), float64(next.Unix()); got != want {
		t.Errorf("expected next scan timestamp %v, got %v", want, got)
	}
}

func TestRecordNextScanTime_ZeroClearsGauge(t *testing.T) {
	RecordNextScanTime(time.Date(2026, 1, 1, 3, 0, 0, 0, time.UTC))
	RecordNextScanTime(time.Time{})
	if got := gaugeValue(ScanCycleNextScheduledTimestamp); got != 0 {
		t.Errorf("expected gauge cleared to 0 for a zero time, got %v", got)
	}
}

func TestRecordScanCycleDuration(t *testing.T) {
	before := histogramCount(ScanCycleDurationSeconds)
	RecordScanCycleDuration(120.5)
	after := histogramCount(ScanCycleDurationSeconds)
	if after != before+1 {
		t.Errorf("expected histogram sample count to increment by 1, got %v -> %v", before, after)
	}
}

func TestRecordRetry(t *testing.T) {
	assertCounterInc(t, CheckRetriesTotal.WithLabelValues("timeout"), func() {
		RecordRetry("timeout")
	})
}

func TestRecordRetriesExhausted(t *testing.T) {
	assertCounterInc(t, CheckRetriesExhaustedTotal, func() {
		RecordRetriesExhausted()
	})
}

func TestRecordReconcileError(t *testing.T) {
	assertCounterInc(t, ReconcileErrorsTotal.WithLabelValues("Service", ErrorTypeProcess), func() {
		RecordReconcileError("Service", ErrorTypeProcess)
	})
}

func TestRecordProfileCompliance(t *testing.T) {
	RecordProfileCompliance("profile-host", "443", "APIServer", "Intermediate", true)
	if v := gaugeVecValue(ProfileCompliance, "profile-host", "443", "APIServer", "Intermediate"); v != 1 {
		t.Errorf("expected 1 for a compliant endpoint, got %v", v)
	}

	RecordProfileCompliance("profile-host", "443", "APIServer", "Intermediate", false)
	if v := gaugeVecValue(ProfileCompliance, "profile-host", "443", "APIServer", "Intermediate"); v != 0 {
		t.Errorf("expected 0 for a non-compliant endpoint, got %v", v)
	}
}

func TestRecordCipherGrade_OneHotAcrossScale(t *testing.T) {
	RecordCipherGrade("grade-host", "443", "B")

	if v := gaugeVecValue(CipherGrade, "grade-host", "443", "B"); v != 1 {
		t.Errorf("expected grade B=1, got %v", v)
	}
	if v := gaugeVecValue(CipherGrade, "grade-host", "443", "A"); v != 0 {
		t.Errorf("expected grade A=0, got %v", v)
	}

	// Changing the grade must clear the previous one rather than leaving two
	// series set to 1.
	RecordCipherGrade("grade-host", "443", "A")
	if v := gaugeVecValue(CipherGrade, "grade-host", "443", "B"); v != 0 {
		t.Errorf("expected stale grade B=0, got %v", v)
	}
	if v := gaugeVecValue(CipherGrade, "grade-host", "443", "A"); v != 1 {
		t.Errorf("expected grade A=1, got %v", v)
	}
}

func TestRecordCipherGrade_UnknownGradePublishesNoSeries(t *testing.T) {
	RecordCipherGrade("unknown-grade-host", "443", "A")
	withGrade := seriesCount(CipherGrade)

	RecordCipherGrade("unknown-grade-host", "443", "")
	RecordCipherGrade("unknown-grade-host", "443", "Z")

	if got := seriesCount(CipherGrade); got != withGrade-len(cipherGrades) {
		t.Errorf("expected %d series after clearing, got %d", withGrade-len(cipherGrades), got)
	}
}

func TestDeleteCertificateMetrics(t *testing.T) {
	const host = "cert.example.test"
	for _, port := range []string{"443", "8443"} {
		RecordCertExpiry(host, port, 7)
		RecordCertificateTrust(host, port, true)
		t.Cleanup(func() { DeleteEndpointMetrics(host, port) })
	}

	DeleteCertificateMetrics(host, "443")

	// DeleteLabelValues reports whether the series existed without recreating it.
	for name, vec := range map[string]*prometheus.GaugeVec{
		"expiry": CertificateExpiryDays,
		"trust":  CertificateChainTrusted,
	} {
		if vec.DeleteLabelValues(host, "443") {
			t.Errorf("%s series still present on port 443", name)
		}
		if !vec.DeleteLabelValues(host, "8443") {
			t.Errorf("%s series missing on port 8443", name)
		}
	}
}

func TestDeleteEndpointMetrics(t *testing.T) {
	RecordCertExpiry("del-host", "8443", 90)
	RecordForwardSecrecy("del-host", "8443", true)
	RecordVersionSupport("del-host", "8443", "1.3", true)
	RecordPQCReadiness("del-host", "8443", securityv1alpha1.PQCReadinessPQCReady)

	DeleteEndpointMetrics("del-host", "8443")

	// After deletion, GetMetricWithLabelValues returns a fresh zero-value gauge.
	if v := gaugeVecValue(CertificateExpiryDays, "del-host", "8443"); v != 0 {
		t.Errorf("expected CertificateExpiryDays=0 after delete, got %v", v)
	}
	if v := gaugeVecValue(ForwardSecrecy, "del-host", "8443"); v != 0 {
		t.Errorf("expected ForwardSecrecy=0 after delete, got %v", v)
	}
	if v := gaugeVecValue(VersionSupport, "del-host", "8443", "1.3"); v != 0 {
		t.Errorf("expected VersionSupport=0 after delete, got %v", v)
	}
	if v := gaugeVecValue(PQCReadiness, "del-host", "8443", string(securityv1alpha1.PQCReadinessPQCReady)); v != 0 {
		t.Errorf("expected PQCReadiness=0 after delete, got %v", v)
	}
}

func TestDeleteEndpointMetrics_ClearsProfileAndGradeSeries(t *testing.T) {
	RecordProfileCompliance("del-gate-host", "8443", "APIServer", "Intermediate", false)
	RecordCipherGrade("del-gate-host", "8443", "D")

	before := seriesCount(ProfileCompliance) + seriesCount(CipherGrade)
	DeleteEndpointMetrics("del-gate-host", "8443")
	after := seriesCount(ProfileCompliance) + seriesCount(CipherGrade)

	if want := before - 1 - len(cipherGrades); after != want {
		t.Errorf("expected %d series after delete, got %d", want, after)
	}
}

func TestRecordKeyStrength_OneHotAcrossScale(t *testing.T) {
	RecordKeyStrength("key-host", "443", "Weak")

	if v := gaugeVecValue(KeyStrength, "key-host", "443", "Weak"); v != 1 {
		t.Errorf("expected Weak=1, got %v", v)
	}
	if v := gaugeVecValue(KeyStrength, "key-host", "443", "Strong"); v != 0 {
		t.Errorf("expected Strong=0, got %v", v)
	}

	// Changing the grade must clear the previous one.
	RecordKeyStrength("key-host", "443", "Acceptable")
	if v := gaugeVecValue(KeyStrength, "key-host", "443", "Weak"); v != 0 {
		t.Errorf("expected stale Weak=0, got %v", v)
	}
	if v := gaugeVecValue(KeyStrength, "key-host", "443", "Acceptable"); v != 1 {
		t.Errorf("expected Acceptable=1, got %v", v)
	}
}

func TestRecordKeyStrength_UnknownIsARealLabel(t *testing.T) {
	RecordKeyStrength("key-unknown-host", "443", "Unknown")
	if v := gaugeVecValue(KeyStrength, "key-unknown-host", "443", "Unknown"); v != 1 {
		t.Errorf("expected Unknown=1, got %v", v)
	}
}

func TestRecordKeyStrength_EmptyGradePublishesNoSeries(t *testing.T) {
	RecordKeyStrength("key-empty-host", "443", "Strong")
	withGrade := seriesCount(KeyStrength)

	RecordKeyStrength("key-empty-host", "443", "")

	if got := seriesCount(KeyStrength); got != withGrade-len(keyStrengthGrades) {
		t.Errorf("expected %d series after clearing, got %d", withGrade-len(keyStrengthGrades), got)
	}
}

func TestDeleteEndpointMetrics_ClearsKeyStrengthSeries(t *testing.T) {
	RecordKeyStrength("del-key-host", "8443", "Weak")

	before := seriesCount(KeyStrength)
	DeleteEndpointMetrics("del-key-host", "8443")
	after := seriesCount(KeyStrength)

	if want := before - len(keyStrengthGrades); after != want {
		t.Errorf("expected %d series after delete, got %d", want, after)
	}
}

func TestRecordReportTTLDeleted(t *testing.T) {
	assertCounterInc(t, ReportsTTLDeletedTotal, func() {
		RecordReportTTLDeleted()
	})
}

func TestRecordWorkerAcquireRelease(t *testing.T) {
	WorkerPoolInUse.Set(0)
	RecordWorkerAcquire()
	if v := gaugeValue(WorkerPoolInUse); v != 1 {
		t.Errorf("expected 1 after acquire, got %v", v)
	}
	RecordWorkerAcquire()
	if v := gaugeValue(WorkerPoolInUse); v != 2 {
		t.Errorf("expected 2 after second acquire, got %v", v)
	}
	RecordWorkerRelease()
	if v := gaugeValue(WorkerPoolInUse); v != 1 {
		t.Errorf("expected 1 after release, got %v", v)
	}
	RecordWorkerRelease()
	if v := gaugeValue(WorkerPoolInUse); v != 0 {
		t.Errorf("expected 0 after second release, got %v", v)
	}
}

func TestRecordEndpointDiscovered(t *testing.T) {
	before := counterVecValue(EndpointsDiscoveredTotal, "Service", "default")
	RecordEndpointDiscovered("Service", "default")
	after := counterVecValue(EndpointsDiscoveredTotal, "Service", "default")
	if after != before+1 {
		t.Errorf("expected counter to increment by 1, got %v -> %v", before, after)
	}
}

func TestRecordReconcileLatency(t *testing.T) {
	before := histogramVecCount(ReconcileLatencySeconds, "Service")
	RecordReconcileLatency("Service", 0.5)
	after := histogramVecCount(ReconcileLatencySeconds, "Service")
	if after != before+1 {
		t.Errorf("expected histogram sample count to increment by 1, got %v -> %v", before, after)
	}
}

func TestRecordReconcileInFlight(t *testing.T) {
	ReconcileInFlight.Set(0)
	RecordReconcileInFlightInc()
	if v := gaugeValue(ReconcileInFlight); v != 1 {
		t.Errorf("expected 1, got %v", v)
	}
	RecordReconcileInFlightDec()
	if v := gaugeValue(ReconcileInFlight); v != 0 {
		t.Errorf("expected 0, got %v", v)
	}
}

func TestRecordReconcileByResource(t *testing.T) {
	before := counterVecValue(ReconcileByResourceTotal, "Ingress", "success")
	RecordReconcileByResource("Ingress", "success")
	after := counterVecValue(ReconcileByResourceTotal, "Ingress", "success")
	if after != before+1 {
		t.Errorf("expected counter to increment by 1, got %v -> %v", before, after)
	}
}

func TestRecordCheckError(t *testing.T) {
	before := counterVecValue(CheckErrorsTotal, "Timeout")
	RecordCheckError("Timeout")
	after := counterVecValue(CheckErrorsTotal, "Timeout")
	if after != before+1 {
		t.Errorf("expected counter to increment by 1, got %v -> %v", before, after)
	}
}

func TestRecordCircuitOpenSkipped(t *testing.T) {
	assertCounterInc(t, CircuitOpenSkippedTotal, RecordCircuitOpenSkipped)
}

func TestRecordPQCKeyExchangeGroups_ReplacesSet(t *testing.T) {
	PQCKeyExchangeGroup.Reset()
	RecordPQCKeyExchangeGroups("h", "443", []string{"X25519MLKEM768", "MLKEM1024"})
	if n := seriesCount(PQCKeyExchangeGroup); n != 2 {
		t.Fatalf("series = %d, want 2", n)
	}
	RecordPQCKeyExchangeGroups("h", "443", []string{"X25519MLKEM768"})
	if n := seriesCount(PQCKeyExchangeGroup); n != 1 {
		t.Fatalf("series after narrowing = %d, want 1 (stale group should be removed)", n)
	}
	if v := gaugeVecValue(PQCKeyExchangeGroup, "h", "443", "X25519MLKEM768"); v != 1 {
		t.Errorf("X25519MLKEM768 = %v, want 1", v)
	}
	DeleteEndpointMetrics("h", "443")
	if n := seriesCount(PQCKeyExchangeGroup); n != 0 {
		t.Errorf("series after delete = %d, want 0", n)
	}
}

func TestRecordPQCPolicyStatus(t *testing.T) {
	PQCPolicyStatus.Reset()
	RecordPQCPolicyStatus("h", "443", "cnsa2", "Transitional")
	if n := seriesCount(PQCPolicyStatus); n != 3 {
		t.Fatalf("series = %d, want one per status", n)
	}
	for status, want := range map[string]float64{"Compliant": 0, "Transitional": 1, "NonCompliant": 0} {
		if v := gaugeVecValue(PQCPolicyStatus, "h", "443", "cnsa2", status); v != want {
			t.Errorf("%s = %v, want %v", status, v, want)
		}
	}
	DeleteEndpointMetrics("h", "443")
	RecordPQCPolicyStatus("h", "443", "", "")
	if n := seriesCount(PQCPolicyStatus); n != 0 {
		t.Errorf("series with no policy = %d, want 0", n)
	}
	RecordPQCPolicyStatus("h", "443", "cnsa2", "Compliant")
	DeleteEndpointMetrics("h", "443")
	if n := seriesCount(PQCPolicyStatus); n != 0 {
		t.Errorf("series after delete = %d, want 0", n)
	}
}
