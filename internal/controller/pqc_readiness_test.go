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

package controller

import (
	"context"
	"fmt"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/sebrandon1/tls-compliance-operator/internal/metrics"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/pqcpolicy"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
)

func pqcCondition(t *testing.T, cr *securityv1alpha1.TLSComplianceReport) metav1.Condition {
	t.Helper()
	for _, c := range cr.Status.Conditions {
		if c.Type == "PQCCompliant" {
			return c
		}
	}
	t.Fatal("PQCCompliant condition not found")
	return metav1.Condition{}
}

func TestUpdateConditions_PQCLevels(t *testing.T) {
	tests := []struct {
		name        string
		readiness   securityv1alpha1.PQCReadiness
		groups      []string
		wantStatus  metav1.ConditionStatus
		wantReason  string
		wantMessage string
	}{
		{
			name:        "PQCFull lists groups",
			readiness:   securityv1alpha1.PQCReadinessPQCFull,
			groups:      []string{"SecP384r1MLKEM1024", "MLKEM1024"},
			wantStatus:  metav1.ConditionTrue,
			wantReason:  "PQCFull",
			wantMessage: "Endpoint uses post-quantum key exchange (SecP384r1MLKEM1024, MLKEM1024) and a fully post-quantum certificate chain",
		},
		{
			name:        "PQCReady with a hybrid group",
			readiness:   securityv1alpha1.PQCReadinessPQCReady,
			groups:      []string{"X25519MLKEM768"},
			wantStatus:  metav1.ConditionTrue,
			wantReason:  "PQCReady",
			wantMessage: "Endpoint supports TLS 1.3 with ML-KEM key exchange (X25519MLKEM768); certificate chain is not fully post-quantum",
		},
		{
			name:       "PQCReady with only pure ML-KEM",
			readiness:  securityv1alpha1.PQCReadinessPQCReady,
			groups:     []string{"MLKEM1024"},
			wantStatus: metav1.ConditionTrue,
			wantReason: "PQCReady",
			wantMessage: "Endpoint supports TLS 1.3 with ML-KEM key exchange (MLKEM1024); certificate chain is not fully post-quantum" +
				"; only pure ML-KEM is offered, a hybrid group is recommended",
		},
		{
			name:        "PQCReady without enumerated groups",
			readiness:   securityv1alpha1.PQCReadinessPQCReady,
			wantStatus:  metav1.ConditionTrue,
			wantReason:  "PQCReady",
			wantMessage: "Endpoint supports TLS 1.3 with ML-KEM key exchange; certificate chain is not fully post-quantum",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &EndpointReconciler{}
			cr := &securityv1alpha1.TLSComplianceReport{}
			cr.Status.PQCReadiness = tt.readiness
			r.updateConditions(cr, securityv1alpha1.ComplianceStatusCompliant, &tlscheck.TLSCheckResult{
				SupportsTLS13:     true,
				MLKEMSupported:    len(tt.groups) > 0,
				SupportedPQGroups: tt.groups,
			})
			c := pqcCondition(t, cr)
			if c.Status != tt.wantStatus || c.Reason != tt.wantReason {
				t.Errorf("condition = %s/%s, want %s/%s", c.Status, c.Reason, tt.wantStatus, tt.wantReason)
			}
			if c.Message != tt.wantMessage {
				t.Errorf("message = %q\nwant      %q", c.Message, tt.wantMessage)
			}
		})
	}
}

func TestPQCReadinessImproved(t *testing.T) {
	tests := []struct {
		from, to securityv1alpha1.PQCReadiness
		want     bool
	}{
		{securityv1alpha1.PQCReadinessPQCReady, securityv1alpha1.PQCReadinessPQCFull, true},
		{securityv1alpha1.PQCReadinessTLS13Capable, securityv1alpha1.PQCReadinessPQCReady, true},
		{securityv1alpha1.PQCReadinessPQCFull, securityv1alpha1.PQCReadinessPQCReady, false},
		{securityv1alpha1.PQCReadinessPQCReady, securityv1alpha1.PQCReadinessPQCReady, false},
		{"Bogus", securityv1alpha1.PQCReadinessNoPQC, true},
		{securityv1alpha1.PQCReadinessNoPQC, "Bogus", false},
	}
	for _, tt := range tests {
		if got := pqcReadinessImproved(tt.from, tt.to); got != tt.want {
			t.Errorf("pqcReadinessImproved(%s, %s) = %v, want %v", tt.from, tt.to, got, tt.want)
		}
	}
}

func TestEmitComplianceEvents_PQCTransitions(t *testing.T) {
	tests := []struct {
		name       string
		from, to   securityv1alpha1.PQCReadiness
		wantReason string
		wantText   string
	}{
		{"upgrade to PQCFull", securityv1alpha1.PQCReadinessPQCReady, securityv1alpha1.PQCReadinessPQCFull, EventReasonPQCFull, "fully post-quantum"},
		{"upgrade to PQCReady", securityv1alpha1.PQCReadinessTLS13Capable, securityv1alpha1.PQCReadinessPQCReady, EventReasonPQCReady, "now post-quantum ready"},
		{"downgrade from PQCFull is a regression", securityv1alpha1.PQCReadinessPQCFull, securityv1alpha1.PQCReadinessPQCReady, EventReasonPQCNotReady, "from PQCFull to PQCReady"},
		{"losing PQ key exchange from PQCFull", securityv1alpha1.PQCReadinessPQCFull, securityv1alpha1.PQCReadinessTLS13Capable, EventReasonPQCNotReady, "from PQCFull to TLS13Capable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := events.NewFakeRecorder(10)
			r := &EndpointReconciler{Recorder: recorder}
			cr := &securityv1alpha1.TLSComplianceReport{}
			cr.Spec.Host = "example.com"
			cr.Spec.Port = 443
			cr.Status.ComplianceStatus = securityv1alpha1.ComplianceStatusCompliant
			cr.Status.PQCReadiness = tt.to

			r.emitComplianceEvents(cr, securityv1alpha1.ComplianceStatusCompliant, tt.from, "",
				&tlscheck.TLSCheckResult{SupportsTLS13: true})

			var got []string
			for _, e := range drainEvents(recorder) {
				if strings.Contains(e, tt.wantReason) {
					got = append(got, e)
				}
			}
			if len(got) != 1 || !strings.Contains(got[0], tt.wantText) {
				t.Errorf("want one %s event containing %q, got %v", tt.wantReason, tt.wantText, got)
			}
		})
	}
}

// TestEmitComplianceEvents_FirstScanPQCFull checks that a report's first scan
// (no previous readiness) does not announce a PQC transition.
func TestEmitComplianceEvents_FirstScanPQCFull(t *testing.T) {
	recorder := events.NewFakeRecorder(10)
	r := &EndpointReconciler{Recorder: recorder}
	cr := &securityv1alpha1.TLSComplianceReport{}
	cr.Spec.Host = "example.com"
	cr.Spec.Port = 443
	cr.Status.ComplianceStatus = securityv1alpha1.ComplianceStatusCompliant
	cr.Status.PQCReadiness = securityv1alpha1.PQCReadinessPQCFull

	r.emitComplianceEvents(cr, securityv1alpha1.ComplianceStatusCompliant, "", "",
		&tlscheck.TLSCheckResult{SupportsTLS13: true})

	for _, e := range drainEvents(recorder) {
		for _, reason := range []string{EventReasonPQCFull, EventReasonPQCReady, EventReasonPQCNotReady} {
			if strings.Contains(e, reason) {
				t.Errorf("unexpected PQC event on first scan: %s", e)
			}
		}
	}
}

func TestApplyCheckResult_PQCFullSetsQuantumReady(t *testing.T) {
	ctx := context.Background()
	scheme := newTestScheme()
	crName := "test-pqc-full"
	cr := &securityv1alpha1.TLSComplianceReport{
		ObjectMeta: metav1.ObjectMeta{Name: crName},
		Spec: securityv1alpha1.TLSComplianceReportSpec{
			Host:       "example.com",
			Port:       443,
			SourceKind: securityv1alpha1.SourceKindService,
		},
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cr).WithStatusSubresource(cr).Build()
	r := &EndpointReconciler{Client: cl, Scheme: scheme}

	r.applyCheckResult(ctx, crName, "example.com", 443, &tlscheck.TLSCheckResult{
		SupportsTLS13:     true,
		NegotiatedCurves:  map[string]string{"TLS 1.3": "SecP384r1MLKEM1024"},
		MLKEMSupported:    true,
		SupportedPQGroups: []string{"SecP384r1MLKEM1024"},
		Certificate: &tlscheck.CertificateDetails{
			PublicKeyAlgorithm: "ML-DSA-87",
			SignatureAlgorithm: "ML-DSA-87",
			ChainPQC:           tlscheck.ChainPQCFull,
		},
	}, nil)

	var got securityv1alpha1.TLSComplianceReport
	if err := cl.Get(ctx, types.NamespacedName{Name: crName}, &got); err != nil {
		t.Fatalf("get report: %v", err)
	}
	if got.Status.PQCReadiness != securityv1alpha1.PQCReadinessPQCFull {
		t.Errorf("PQCReadiness = %s, want PQCFull", got.Status.PQCReadiness)
	}
	if !got.Status.QuantumReady {
		t.Error("expected QuantumReady = true for PQCFull")
	}
}

func TestApplyCheckResult_CNSA2Policy(t *testing.T) {
	ctx := context.Background()
	scheme := newTestScheme()
	crName := "test-cnsa2"
	cr := &securityv1alpha1.TLSComplianceReport{
		ObjectMeta: metav1.ObjectMeta{Name: crName},
		Spec: securityv1alpha1.TLSComplianceReportSpec{
			Host:       "example.com",
			Port:       443,
			SourceKind: securityv1alpha1.SourceKindService,
		},
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cr).WithStatusSubresource(cr).Build()
	r := &EndpointReconciler{Client: cl, Scheme: scheme, PQCPolicy: pqcpolicy.PolicyCNSA2}

	result := &tlscheck.TLSCheckResult{
		SupportsTLS13:     true,
		NegotiatedCurves:  map[string]string{"TLS 1.3": "X25519MLKEM768"},
		MLKEMSupported:    true,
		SupportedPQGroups: []string{"X25519MLKEM768"},
		Certificate:       &tlscheck.CertificateDetails{PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048},
	}
	r.applyCheckResult(ctx, crName, "example.com", 443, result, nil)

	var got securityv1alpha1.TLSComplianceReport
	if err := cl.Get(ctx, types.NamespacedName{Name: crName}, &got); err != nil {
		t.Fatalf("get report: %v", err)
	}
	if got.Status.PQCPolicy == nil {
		t.Fatal("expected a PQC policy result")
	}
	if got.Status.PQCPolicy.Policy != "cnsa2" || got.Status.PQCPolicy.Status != "NonCompliant" {
		t.Errorf("PQCPolicy = %+v, want cnsa2/NonCompliant", got.Status.PQCPolicy)
	}
	if len(got.Status.PQCPolicy.Reasons) != 2 {
		t.Errorf("Reasons = %v, want key exchange and certificate reasons", got.Status.PQCPolicy.Reasons)
	}
	c := findCondition(got.Status.Conditions, pqcPolicyConditionType)
	if c == nil || c.Status != metav1.ConditionFalse || c.Reason != "NonCompliant" {
		t.Fatalf("PQCPolicyCompliant condition = %+v, want False/NonCompliant", c)
	}
	if !strings.Contains(c.Message, "ML-KEM-1024") {
		t.Errorf("condition message %q should name the missing ML-KEM-1024", c.Message)
	}

	// Turning the policy off clears the result and the condition.
	r.PQCPolicy = pqcpolicy.PolicyNone
	r.applyCheckResult(ctx, crName, "example.com", 443, result, nil)
	if err := cl.Get(ctx, types.NamespacedName{Name: crName}, &got); err != nil {
		t.Fatalf("get report: %v", err)
	}
	if got.Status.PQCPolicy != nil {
		t.Errorf("PQCPolicy = %+v, want nil when the policy is off", got.Status.PQCPolicy)
	}
	if findCondition(got.Status.Conditions, pqcPolicyConditionType) != nil {
		t.Error("expected the PQCPolicyCompliant condition to be removed")
	}
}

func TestUpdateConditions_CNSA2Compliant(t *testing.T) {
	r := &EndpointReconciler{}
	cr := &securityv1alpha1.TLSComplianceReport{}
	cr.Status.PQCReadiness = securityv1alpha1.PQCReadinessPQCFull
	cr.Status.PQCPolicy = &securityv1alpha1.PQCPolicyResult{Policy: "cnsa2", Status: "Compliant"}
	r.updateConditions(cr, securityv1alpha1.ComplianceStatusCompliant, &tlscheck.TLSCheckResult{SupportsTLS13: true})

	c := findCondition(cr.Status.Conditions, pqcPolicyConditionType)
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != "Compliant" {
		t.Fatalf("condition = %+v, want True/Compliant", c)
	}
	if c.Message != "Endpoint meets the cnsa2 post-quantum policy" {
		t.Errorf("message = %q", c.Message)
	}
}

func findCondition(conditions []metav1.Condition, conditionType string) *metav1.Condition {
	for i := range conditions {
		if conditions[i].Type == conditionType {
			return &conditions[i]
		}
	}
	return nil
}

func TestRecordCheckMetrics_PQCSeries(t *testing.T) {
	scheme := newTestScheme()
	r := &EndpointReconciler{
		Client:             fake.NewClientBuilder().WithScheme(scheme).Build(),
		Scheme:             scheme,
		Recorder:           events.NewFakeRecorder(10),
		MetricsPerEndpoint: true,
	}
	host, port := "pqc-metrics.example", 8443
	t.Cleanup(func() { metrics.DeleteEndpointMetrics(host, "8443") })

	gauge := func(vec *prometheus.GaugeVec, labels ...string) float64 {
		t.Helper()
		g, err := vec.GetMetricWithLabelValues(labels...)
		if err != nil {
			t.Fatalf("labels %v: %v", labels, err)
		}
		m := &dto.Metric{}
		if err := g.Write(m); err != nil {
			t.Fatalf("write: %v", err)
		}
		return m.GetGauge().GetValue()
	}

	result := &tlscheck.TLSCheckResult{SupportsTLS13: true, SupportedPQGroups: []string{"X25519MLKEM768", "SecP384r1MLKEM1024"}}
	r.recordCheckMetrics(context.Background(), "missing-cr", host, port, result, &checkOutcome{
		pqcReadiness: securityv1alpha1.PQCReadinessPQCReady,
		pqcPolicy:    &securityv1alpha1.PQCPolicyResult{Policy: "cnsa2", Status: "Transitional"},
	})
	for _, group := range result.SupportedPQGroups {
		if v := gauge(metrics.PQCKeyExchangeGroup, host, "8443", group); v != 1 {
			t.Errorf("pqc_key_exchange_group{group=%q} = %v, want 1", group, v)
		}
	}
	if v := gauge(metrics.PQCPolicyStatus, host, "8443", "cnsa2", "Transitional"); v != 1 {
		t.Errorf("pqc_policy_status{status=Transitional} = %v, want 1", v)
	}
	if v := gauge(metrics.PQCPolicyStatus, host, "8443", "cnsa2", "NonCompliant"); v != 0 {
		t.Errorf("pqc_policy_status{status=NonCompliant} = %v, want 0", v)
	}

	// Without a policy (--pqc-policy=none) no policy series are recorded.
	other := "pqc-metrics-none.example"
	t.Cleanup(func() { metrics.DeleteEndpointMetrics(other, "8443") })
	r.recordCheckMetrics(context.Background(), "missing-cr", other, port, result, &checkOutcome{
		pqcReadiness: securityv1alpha1.PQCReadinessPQCReady,
	})
	if n := hostSeriesCount(t, metrics.PQCPolicyStatus, other); n != 0 {
		t.Errorf("pqc_policy_status series = %d, want 0 with no policy", n)
	}
}

// hostSeriesCount counts the series a collector exports for one host label.
func hostSeriesCount(t *testing.T, c prometheus.Collector, host string) int {
	t.Helper()
	ch := make(chan prometheus.Metric, 1024)
	c.Collect(ch)
	close(ch)
	n := 0
	for metric := range ch {
		m := &dto.Metric{}
		if err := metric.Write(m); err != nil {
			t.Fatalf("write: %v", err)
		}
		for _, label := range m.GetLabel() {
			if label.GetName() == "host" && label.GetValue() == host {
				n++
			}
		}
	}
	return n
}

// TestRecordCheckMetrics_EventsUseFreshReport guards against reading the report
// back from the informer cache right after its status was written: the cached
// copy still holds the previous readiness, so no transition event was emitted.
func TestRecordCheckMetrics_EventsUseFreshReport(t *testing.T) {
	scheme := newTestScheme()
	report := func(readiness securityv1alpha1.PQCReadiness) *securityv1alpha1.TLSComplianceReport {
		cr := &securityv1alpha1.TLSComplianceReport{ObjectMeta: metav1.ObjectMeta{Name: "fresh-report"}}
		cr.Spec.Host, cr.Spec.Port = "fresh.example", 8443
		cr.Status.ComplianceStatus = securityv1alpha1.ComplianceStatusCompliant
		cr.Status.PQCReadiness = readiness
		return cr
	}
	stale := report(securityv1alpha1.PQCReadinessPQCFull)
	fresh := fake.NewClientBuilder().WithScheme(scheme).WithObjects(report(securityv1alpha1.PQCReadinessPQCReady)).Build()
	cached := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(_ context.Context, _ client.WithWatch, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
			if cr, ok := obj.(*securityv1alpha1.TLSComplianceReport); ok {
				stale.DeepCopyInto(cr)
				return nil
			}
			return fmt.Errorf("unexpected Get of %T", obj)
		},
	}).Build()

	recorder := events.NewFakeRecorder(10)
	r := &EndpointReconciler{Client: cached, APIReader: fresh, Scheme: scheme, Recorder: recorder}
	r.recordCheckMetrics(context.Background(), "fresh-report", "fresh.example", 8443,
		&tlscheck.TLSCheckResult{SupportsTLS13: true}, &checkOutcome{
			oldComplianceStatus: securityv1alpha1.ComplianceStatusCompliant,
			oldPQCReadiness:     securityv1alpha1.PQCReadinessPQCFull,
			pqcReadiness:        securityv1alpha1.PQCReadinessPQCReady,
		})

	for _, event := range drainEvents(recorder) {
		if strings.Contains(event, EventReasonPQCNotReady) && strings.Contains(event, "from PQCFull to PQCReady") {
			return
		}
	}
	t.Error("expected a PQCNotReady event for PQCFull -> PQCReady when the cached report is stale")
}
