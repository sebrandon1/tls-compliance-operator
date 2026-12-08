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
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
)

// newRunOnceReconciler builds a reconciler over one Pending report, with the
// manager context and checker the async path needs.
func newRunOnceReconciler(t *testing.T, ctx context.Context, checker tlscheck.Checker) *EndpointReconciler {
	t.Helper()

	scheme := newTestScheme()
	report := &securityv1alpha1.TLSComplianceReport{
		ObjectMeta: metav1.ObjectMeta{Name: "in-flight-svc"},
		Spec: securityv1alpha1.TLSComplianceReportSpec{
			Host:            "in-flight.svc",
			Port:            443,
			SourceKind:      securityv1alpha1.SourceKindService,
			SourceNamespace: "default",
			SourceName:      "in-flight-svc",
		},
		Status: securityv1alpha1.TLSComplianceReportStatus{
			ComplianceStatus: securityv1alpha1.ComplianceStatusPending,
		},
	}

	return &EndpointReconciler{
		Client: fake.NewClientBuilder().
			WithScheme(scheme).
			WithStatusSubresource(&securityv1alpha1.TLSComplianceReport{}).
			WithObjects(report).
			Build(),
		Scheme:     scheme,
		TLSChecker: checker,
		Workers:    1,
		ManagerCtx: ctx,
	}
}

func TestCollectRunOnceReports_WaitsForInFlightChecks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	checker := newBlockingChecker()
	r := newRunOnceReconciler(t, ctx, checker)

	if err := r.tryAsyncCheck("in-flight-svc", "in-flight.svc", 443, "default"); err != nil {
		t.Fatalf("tryAsyncCheck() error = %v", err)
	}
	<-checker.started // the check is now in flight and blocked

	type result struct {
		reports []securityv1alpha1.TLSComplianceReport
		err     error
	}
	done := make(chan result, 1)
	go func() {
		reports, err := r.CollectRunOnceReports(ctx, 10*time.Second)
		done <- result{reports, err}
	}()

	select {
	case got := <-done:
		t.Fatalf("CollectRunOnceReports returned while a check was in flight: %v", got.err)
	case <-time.After(100 * time.Millisecond):
		// Still waiting, as it must.
	}

	close(checker.release)

	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("CollectRunOnceReports() error = %v", got.err)
		}
		if len(got.reports) != 1 {
			t.Fatalf("got %d reports, want 1", len(got.reports))
		}
		if got.reports[0].Status.ComplianceStatus == securityv1alpha1.ComplianceStatusPending {
			t.Error("report is still Pending after the drain; the gate would skip it")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("CollectRunOnceReports did not return after the check finished")
	}
}

func TestCollectRunOnceReports_ReturnsWhenDrainTimesOut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	checker := newBlockingChecker()
	r := newRunOnceReconciler(t, ctx, checker)

	if err := r.tryAsyncCheck("in-flight-svc", "in-flight.svc", 443, "default"); err != nil {
		t.Fatalf("tryAsyncCheck() error = %v", err)
	}
	<-checker.started

	done := make(chan struct{})
	var reports []securityv1alpha1.TLSComplianceReport
	var err error
	go func() {
		reports, err = r.CollectRunOnceReports(ctx, 50*time.Millisecond)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("CollectRunOnceReports did not respect its drain timeout")
	}
	if err != nil {
		t.Fatalf("CollectRunOnceReports() error = %v", err)
	}
	// The check never finished, so the report is still Pending and the caller
	// can warn about it rather than blocking forever.
	if len(reports) != 1 || reports[0].Status.ComplianceStatus != securityv1alpha1.ComplianceStatusPending {
		t.Errorf("got %d reports (status %v), want the still-Pending report", len(reports), reports[0].Status.ComplianceStatus)
	}

	close(checker.release)
	r.DrainInFlightChecks(ctx)
}

func TestCollectRunOnceReports_AppliesNamespaceFilter(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	checker := newBlockingChecker()
	close(checker.release)
	r := newRunOnceReconciler(t, ctx, checker)
	r.IncludeNamespaces = map[string]bool{"other": true}

	reports, err := r.CollectRunOnceReports(ctx, time.Second)
	if err != nil {
		t.Fatalf("CollectRunOnceReports() error = %v", err)
	}
	if len(reports) != 0 {
		t.Errorf("got %d reports, want 0: the report is outside --include-namespaces", len(reports))
	}
}

func TestCollectRunOnceReports_ReturnsListError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	scheme := newTestScheme()
	boom := errors.New("list failed")
	r := &EndpointReconciler{
		Client: fake.NewClientBuilder().
			WithScheme(scheme).
			WithInterceptorFuncs(interceptor.Funcs{
				List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
					return boom
				},
			}).
			Build(),
		Scheme: scheme,
	}

	reports, err := r.CollectRunOnceReports(ctx, time.Second)
	if !errors.Is(err, boom) {
		t.Fatalf("CollectRunOnceReports() error = %v, want %v", err, boom)
	}
	if reports != nil {
		t.Errorf("got %d reports, want none on error", len(reports))
	}
}
