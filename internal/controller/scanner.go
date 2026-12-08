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
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/internal/metrics"
	"github.com/sebrandon1/tls-compliance-operator/pkg/endpoint"
	"github.com/sebrandon1/tls-compliance-operator/pkg/hostvalidation"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
)

// ScanWindowTimeFormat is the HH:MM layout expected by --scan-window-start and --scan-window-end.
const ScanWindowTimeFormat = "15:04"

// unstructuredList is a type alias for unstructured.UnstructuredList for clarity.
type unstructuredList = unstructured.UnstructuredList

// processEndpoint creates or updates a TLSComplianceReport CR for an endpoint
func (r *EndpointReconciler) processEndpoint(ctx context.Context, ep *endpoint.Endpoint) error {
	if r.DryRun {
		r.writeDryRun(ep)
		return nil
	}
	logger := log.FromContext(ctx)
	crName := endpoint.GenerateCRName(ep)
	now := metav1.Now()

	// Try to get existing CR
	var existingCR securityv1alpha1.TLSComplianceReport
	err := r.Get(ctx, client.ObjectKey{Name: crName}, &existingCR)

	if apierrors.IsNotFound(err) {
		// Create new CR
		cr := &securityv1alpha1.TLSComplianceReport{
			ObjectMeta: metav1.ObjectMeta{
				Name: crName,
			},
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host:            ep.Host,
				Port:            ep.Port,
				SourceKind:      ep.SourceKind,
				SourceNamespace: ep.SourceNamespace,
				SourceName:      ep.SourceName,
			},
		}

		if err := r.Create(ctx, cr); err != nil {
			return fmt.Errorf("failed to create TLSComplianceReport: %w", err)
		}

		cr.Status = securityv1alpha1.TLSComplianceReportStatus{
			ComplianceStatus: securityv1alpha1.ComplianceStatusPending,
			FirstSeenAt:      &now,
			LastSeenAt:       &now,
			NextScanAt:       r.nextScanAt(ctx, cr, &now),
			ListenAddresses:  append([]string(nil), ep.ListenAddresses...),
		}
		apimeta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
			Type:               "Available",
			Status:             metav1.ConditionTrue,
			ObservedGeneration: cr.Generation,
			LastTransitionTime: now,
			Reason:             "EndpointDiscovered",
			Message:            fmt.Sprintf("Endpoint %s discovered from %s/%s", hostPort(ep.Host, ep.Port), ep.SourceNamespace, ep.SourceName),
		})
		if err := r.Status().Update(ctx, cr); err != nil {
			return fmt.Errorf("failed to update TLSComplianceReport status: %w", err)
		}

		logger.Info("created TLSComplianceReport", "name", crName, "host", ep.Host, "port", ep.Port)

		if r.Recorder != nil {
			r.Recorder.Eventf(cr, nil, corev1.EventTypeNormal, EventReasonEndpointDiscovered, EventActionScan,
				"Discovered TLS endpoint %s from %s %s/%s", hostPort(ep.Host, ep.Port), ep.SourceKind, ep.SourceNamespace, ep.SourceName)
		}
		metrics.RecordEndpointDiscovered(string(ep.SourceKind), ep.SourceNamespace)

		if err := r.tryAsyncCheck(crName, ep.Host, int(ep.Port), ep.SourceNamespace); err != nil {
			r.markWorkerBusy(ctx, crName)
			logger.V(1).Info("TLS check deferred, requeuing", "host", ep.Host, "port", ep.Port)
			return err
		}

		// Enrich with image certification data if imagecertinfo-operator is present
		go r.enrichWithImageCertInfo(ctx, ep, crName)

		return nil
	} else if err != nil {
		return fmt.Errorf("failed to get TLSComplianceReport: %w", err)
	}

	if err := r.updateStatusWithRetry(ctx, crName, func(cr *securityv1alpha1.TLSComplianceReport) {
		cr.Status.LastSeenAt = &now
		cr.Status.NextScanAt = r.nextScanAt(ctx, cr, &now)
		// Only an observation that actually read /proc/net/tcp is authoritative;
		// a failed or disabled discovery must not erase the last known bind data.
		if ep.ListenAddressesKnown {
			cr.Status.ListenAddresses = append([]string(nil), ep.ListenAddresses...)
		}
	}); err != nil {
		return fmt.Errorf("failed to update TLSComplianceReport LastSeenAt: %w", err)
	}

	if existingCR.Status.ComplianceStatus == securityv1alpha1.ComplianceStatusPending && existingCR.Status.CheckCount == 0 {
		if err := r.tryAsyncCheck(crName, ep.Host, int(ep.Port), ep.SourceNamespace); err != nil {
			r.markWorkerBusy(ctx, crName)
			logger.V(1).Info("TLS check deferred for pending CR, requeuing", "host", ep.Host, "port", ep.Port)
			return err
		}
	}

	return nil
}

// writeDryRun prints one discovered endpoint without creating any resources.
func (r *EndpointReconciler) writeDryRun(ep *endpoint.Endpoint) {
	writer := r.DryRunWriter
	if writer == nil {
		writer = os.Stdout
	}
	fmt.Fprintf(writer, "%s %s/%s %s:%d\n", ep.SourceKind, ep.SourceNamespace, ep.SourceName, ep.Host, ep.Port)
}

// nextScanAt returns the next scheduled scan for cr, honoring a per-target
// interval override from the TLSComplianceTarget that produced the report.
func (r *EndpointReconciler) nextScanAt(ctx context.Context, cr *securityv1alpha1.TLSComplianceReport, lastSeenAt *metav1.Time) *metav1.Time {
	interval := r.ScanInterval
	if override := r.targetScanInterval(ctx, cr); override > 0 {
		interval = override
	}
	if interval <= 0 {
		return nil
	}
	base := time.Now()
	if lastSeenAt != nil {
		base = lastSeenAt.Time
	}
	next := metav1.NewTime(base.Add(interval))
	return &next
}

func (r *EndpointReconciler) markWorkerBusy(ctx context.Context, crName string) {
	next := metav1.NewTime(time.Now().Add(workerBusyRequeueDelay))
	if err := r.updateStatusWithRetry(ctx, crName, func(cr *securityv1alpha1.TLSComplianceReport) {
		cr.Status.NextScanAt = &next
	}); err != nil {
		log.FromContext(ctx).Error(err, "failed to update TLSComplianceReport worker-busy ETA", "crName", crName)
	}
}

func (r *EndpointReconciler) tryAsyncCheck(crName, host string, port int, namespace string) error {
	if r.skipIfCircuitOpen(crName) {
		return nil
	}
	release, claimed := r.claimCheck(crName)
	if !claimed {
		return nil
	}
	r.initCheckSemaphore()
	select {
	case r.checkSem <- struct{}{}:
		metrics.RecordWorkerAcquire()
		r.checkWg.Add(1)
		go func() {
			defer func() {
				release()
				r.checkWg.Done()
				<-r.checkSem
				metrics.RecordWorkerRelease()
			}()
			// Reconcile context is cancelled when Reconcile returns, so async
			// probes must use ManagerCtx (process lifetime). Wrap it with a
			// timeout so a hung CheckEndpoint cannot hold a worker until shutdown.
			ctx, cancel := context.WithTimeout(r.managerCtx(), r.checkTimeoutFor(crName))
			defer cancel()
			r.performTLSCheck(ctx, crName, host, port, namespace, true)
		}()
		return nil
	default:
		release()
		return errWorkersBusy
	}
}

// claimCheck marks crName as having a TLS check in flight so callers that probe
// the same endpoint (reconcile burst, periodic scan, rescan) never overlap. The
// returned release must be called once the check finishes.
func (r *EndpointReconciler) claimCheck(crName string) (release func(), ok bool) {
	if _, running := r.inFlight.LoadOrStore(crName, struct{}{}); running {
		return nil, false
	}
	return func() { r.inFlight.Delete(crName) }, true
}

func (r *EndpointReconciler) managerCtx() context.Context {
	if r.ManagerCtx != nil {
		return r.ManagerCtx
	}
	return context.Background()
}

// DrainInFlightChecks waits for all in-flight async TLS-check goroutines to
// finish before shutdown, preventing mid-write cancellations that leave reports
// stuck in Pending. It returns once all workers exit or ctx is cancelled.
func (r *EndpointReconciler) DrainInFlightChecks(ctx context.Context) {
	logger := log.FromContext(ctx)
	done := make(chan struct{})
	go func() {
		r.checkWg.Wait()
		close(done)
	}()
	select {
	case <-done:
		logger.V(1).Info("all in-flight TLS checks drained")
	case <-ctx.Done():
		logger.Info("shutdown drain timed out; some in-flight checks may have been abandoned")
	}
}

// CollectRunOnceReports waits for in-flight TLS checks to finish, then returns
// the reports a run-once run should gate on.
//
// The periodic scan skips any endpoint whose check is already running, because
// the async reconcile path claimed it. Returning as soon as the scan cycle ends
// therefore reports on rows that are still Pending — and every gate treats
// Pending as unscannable, so a run-once gate could pass vacuously. Draining
// first makes the scan's view of the cluster complete.
//
// Reports are read through APIReader rather than the cached client so the
// status writes from the drained checks are visible.
func (r *EndpointReconciler) CollectRunOnceReports(
	ctx context.Context, drainTimeout time.Duration,
) ([]securityv1alpha1.TLSComplianceReport, error) {
	drainCtx, cancel := context.WithTimeout(ctx, drainTimeout)
	defer cancel()
	r.DrainInFlightChecks(drainCtx)

	var list securityv1alpha1.TLSComplianceReportList
	if err := r.apiReader().List(ctx, &list); err != nil {
		return nil, fmt.Errorf("failed to list TLSComplianceReports: %w", err)
	}
	return r.ReportsInFilter(list.Items), nil
}

func (r *EndpointReconciler) asyncCheckTimeout() time.Duration {
	if r.checkTimeout > 0 {
		return r.checkTimeout
	}
	attempts := 1 + r.MaxRetries
	if attempts < 1 {
		attempts = 1
	}
	backoffCap := r.MaxBackoff
	if backoffCap <= 0 {
		backoffCap = 5 * time.Minute
	}
	// Cover each CheckEndpoint attempt plus backoff between them so the
	// deadline cannot cancel a still-valid retry.
	return time.Duration(attempts)*tlscheck.DefaultTimeout + time.Duration(attempts-1)*backoffCap
}

func (r *EndpointReconciler) performTLSCheck(ctx context.Context, crName, host string, port int, namespace string, holdsSemaphore bool) {
	logger := log.FromContext(ctx).WithValues("crName", crName)

	if r.TLSChecker == nil {
		return
	}
	if r.skipIfCircuitOpen(crName) {
		return
	}

	if limiter := r.getNamespaceLimiter(namespace); limiter != nil {
		if err := limiter.Wait(ctx); err != nil {
			logger.V(1).Info("namespace rate limiter cancelled", "namespace", namespace, "error", err)
			return
		}
	}

	if r.restrictDial(ctx, crName) {
		ctx = tlscheck.WithRestrictedDial(ctx)
	}

	if opts, err := r.targetCheckOptions(ctx, crName); err != nil {
		logger.Error(err, "per-target scan options unavailable, using operator defaults")
	} else if opts != nil {
		ctx = tlscheck.WithCheckOptions(ctx, *opts)
	}

	result, checkErr := r.retryTLSCheck(ctx, crName, host, port, holdsSemaphore)
	if result == nil && checkErr == nil {
		return
	}

	outcome := r.applyCheckResult(ctx, crName, host, port, result, checkErr)
	if outcome != nil {
		r.recordCheckMetrics(ctx, crName, host, port, result, outcome)
		// Refresh image certification data from imagecertinfo-operator after each successful TLS check
		go r.enrichWithImageCertInfoByCRName(ctx, crName)
	}
}

// restrictDial reports whether the report's endpoint was specified by a user
// (a TLSComplianceTarget or an ExternalName Service) and so must not be dialed
// at a reserved address. Cluster-internal endpoints are expected to be private.
func (r *EndpointReconciler) restrictDial(ctx context.Context, crName string) bool {
	var report securityv1alpha1.TLSComplianceReport
	if err := r.Get(ctx, client.ObjectKey{Name: crName}, &report); err != nil {
		return false
	}
	switch report.Spec.SourceKind {
	case securityv1alpha1.SourceKindTarget:
		return true
	case securityv1alpha1.SourceKindService:
		var svc corev1.Service
		key := client.ObjectKey{Namespace: report.Spec.SourceNamespace, Name: report.Spec.SourceName}
		return r.Get(ctx, key, &svc) == nil && svc.Spec.Type == corev1.ServiceTypeExternalName
	}
	return false
}

type checkOutcome struct {
	oldComplianceStatus securityv1alpha1.ComplianceStatus
	oldPQCReadiness     securityv1alpha1.PQCReadiness
	oldKeyStrength      string
	forwardSecrecy      bool
	pqcReadiness        securityv1alpha1.PQCReadiness
	pqcPolicy           *securityv1alpha1.PQCPolicyResult
	keyStrength         string
	overallGrade        string
}

type noRetriesKey struct{}

// withoutRetries marks ctx so TLS checks made with it run a single attempt.
// The periodic scan uses it: its next interval already acts as the retry, and
// sleeping through backoff inside the pass would hold up every other endpoint.
func withoutRetries(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRetriesKey{}, true)
}

// checkAttempts returns how many times a TLS check made with ctx may probe the endpoint.
func (r *EndpointReconciler) checkAttempts(ctx context.Context) int {
	if noRetries, _ := ctx.Value(noRetriesKey{}).(bool); noRetries {
		return 1
	}
	return 1 + r.MaxRetries
}

// reportDeleted reports whether the TLSComplianceReport is gone, for example
// because cleanup removed it after its source Pod went away.
func (r *EndpointReconciler) reportDeleted(ctx context.Context, crName string) bool {
	var report securityv1alpha1.TLSComplianceReport
	return apierrors.IsNotFound(r.Get(ctx, client.ObjectKey{Name: crName}, &report))
}

func (r *EndpointReconciler) retryTLSCheck(ctx context.Context, crName, host string, port int, holdsSemaphore bool) (*tlscheck.TLSCheckResult, error) {
	logger := log.FromContext(ctx).WithValues("crName", crName)

	maxAttempts := r.checkAttempts(ctx)
	retryBackoff := r.RetryBackoff
	if retryBackoff <= 0 {
		retryBackoff = 30 * time.Second
	}
	maxBackoff := r.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = 5 * time.Minute
	}
	backoff := wait.Backoff{
		Duration: retryBackoff,
		Factor:   2,
		Jitter:   0.25,
		Steps:    maxAttempts,
		Cap:      maxBackoff,
	}

	var result *tlscheck.TLSCheckResult
	var checkErr error

	for attempt := range maxAttempts {
		result, checkErr = r.TLSChecker.CheckEndpoint(ctx, host, port)

		if checkErr == nil {
			break
		}

		if result == nil || !result.FailureReason.IsTransient() || errors.Is(checkErr, hostvalidation.ErrReservedAddress) {
			break
		}

		// A loopback-only listener cannot be reached at the pod IP, so a probe
		// failure is final: retrying only delays classification and would write
		// a misleading Closed/Timeout status in the meantime.
		if isProbeUnreachable(result.FailureReason) && r.isLoopbackOnlyReport(ctx, crName) {
			break
		}

		if attempt < maxAttempts-1 {
			retryDelay := backoff.Step()

			logger.Info("transient TLS check failure, retrying",
				"attempt", attempt+1,
				"maxAttempts", maxAttempts,
				"reason", string(result.FailureReason),
				"retryDelay", retryDelay)

			metrics.RecordRetry(string(result.FailureReason))

			r.updateRetryStatus(ctx, crName, attempt+1, retryDelay, result.FailureReason, checkErr)

			if holdsSemaphore {
				<-r.checkSem
				metrics.RecordWorkerRelease()
			}

			timer := time.NewTimer(retryDelay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				if holdsSemaphore {
					r.checkSem <- struct{}{}
					metrics.RecordWorkerAcquire()
				}
				return nil, nil
			case <-timer.C:
			}

			if holdsSemaphore {
				r.checkSem <- struct{}{}
				metrics.RecordWorkerAcquire()
			}

			if r.reportDeleted(ctx, crName) {
				logger.Info("report deleted during retry backoff, abandoning check")
				return nil, nil
			}
		}
	}

	return result, checkErr
}

func (r *EndpointReconciler) applyCheckResult(ctx context.Context, crName, host string, port int, result *tlscheck.TLSCheckResult, checkErr error) *checkOutcome {
	logger := log.FromContext(ctx).WithValues("crName", crName)

	if checkErr != nil {
		var failReason tlscheck.FailureReason
		if result != nil {
			failReason = result.FailureReason
		}
		// A Closed/Timeout/Unreachable probe against a port whose every
		// discovered bind address is loopback is not a compliance failure: the
		// listener is intentionally unreachable from the pod IP. Reporting it as
		// Closed/Unreachable would pollute compliance counts and warning events.
		effectiveReason := failReason
		if isProbeUnreachable(failReason) && r.isLoopbackOnlyReport(ctx, crName) {
			effectiveReason = tlscheck.FailureReasonLocalhostOnly
		}
		reason := "unknown"
		if effectiveReason != "" {
			reason = string(effectiveReason)
		}
		metrics.RecordCheckError(reason)

		if isCircuitFailure(effectiveReason) {
			r.recordCircuitFailure(crName)
		} else {
			r.recordCircuitSuccess(crName)
		}

		if err := r.updateStatusWithRetry(ctx, crName, func(cr *securityv1alpha1.TLSComplianceReport) {
			now := metav1.Now()
			cr.Status.LastCheckAt = &now
			cr.Status.CheckCount++
			cr.Status.RetryCount = 0
			cr.Status.NextRetryAt = nil
			cr.Status.NextScanAt = r.nextScanAt(ctx, cr, cr.Status.LastSeenAt)

			if result != nil {
				cr.Status.TLSVersions = securityv1alpha1.TLSVersionSupport{
					SSL30: result.SupportsSSL30,
					TLS10: result.SupportsTLS10,
					TLS11: result.SupportsTLS11,
					TLS12: result.SupportsTLS12,
					TLS13: result.SupportsTLS13,
				}
				if result.CheckDuration > 0 {
					cr.Status.ScanDuration = result.CheckDuration.String()
				}
			}

			cr.Status.ComplianceStatus = failureReasonToComplianceStatus(effectiveReason)
			cr.Status.ConsecutiveErrors++
			cr.Status.LastError = checkErr.Error()
			r.recordHistory(cr, &now, true)
		}); err != nil {
			logger.Error(err, "failed to update TLSComplianceReport after check error")
		}

		attempts := r.checkAttempts(ctx)
		if effectiveReason.IsTransient() && attempts > 1 && !errors.Is(checkErr, hostvalidation.ErrReservedAddress) {
			metrics.RecordRetriesExhausted()
			if r.Recorder != nil {
				var cr securityv1alpha1.TLSComplianceReport
				if err := r.Get(ctx, client.ObjectKey{Name: crName}, &cr); err == nil {
					r.Recorder.Eventf(&cr, nil, corev1.EventTypeWarning, EventReasonRetryExhausted, EventActionScan,
						"TLS check retries exhausted for %s after %d attempts: %s",
						hostPort(host, int32(port)), attempts, effectiveReason)
				}
			}
		}
		return nil
	}

	cipherGrades := tlscheck.GradeCipherSuites(result.CipherSuites)
	overallGrade := tlscheck.OverallGrade(result.CipherSuites, cipherGrades)
	forwardSecrecy := tlscheck.AllCiphersHaveForwardSecrecy(result.CipherSuites)
	keyExchangeTypes := tlscheck.KeyExchangeTypes(result.CipherSuites)
	pqcReadiness := determinePQCReadiness(result)
	pqcPolicy := r.evaluatePQCPolicy(result)
	keyStrength := determineKeyStrength(result)
	complianceStatus := determineComplianceStatus(result)

	r.recordCircuitSuccess(crName)

	var oldComplianceStatus securityv1alpha1.ComplianceStatus
	var oldPQCReadiness securityv1alpha1.PQCReadiness
	var oldKeyStrength string

	if err := r.updateStatusWithRetry(ctx, crName, func(cr *securityv1alpha1.TLSComplianceReport) {
		now := metav1.Now()
		cr.Status.LastCheckAt = &now
		cr.Status.CheckCount++
		cr.Status.RetryCount = 0
		cr.Status.NextRetryAt = nil
		cr.Status.NextScanAt = r.nextScanAt(ctx, cr, cr.Status.LastSeenAt)
		cr.Status.ConsecutiveErrors = 0
		cr.Status.LastError = ""
		if result.CheckDuration > 0 {
			cr.Status.ScanDuration = result.CheckDuration.String()
		}

		oldComplianceStatus = cr.Status.ComplianceStatus
		oldPQCReadiness = cr.Status.PQCReadiness
		oldKeyStrength = cr.Status.OverallKeyStrength

		cr.Status.TLSVersions = securityv1alpha1.TLSVersionSupport{
			SSL30: result.SupportsSSL30,
			TLS10: result.SupportsTLS10,
			TLS11: result.SupportsTLS11,
			TLS12: result.SupportsTLS12,
			TLS13: result.SupportsTLS13,
		}

		cr.Status.CipherSuites = result.CipherSuites
		cr.Status.CipherStrengthGrades = cipherGrades
		cr.Status.OverallCipherGrade = overallGrade
		// Leave key strength empty when no certificate was parsed (e.g. the
		// endpoint does not speak TLS) so summaries do not count an ungraded
		// endpoint as Unknown.
		cr.Status.OverallKeyStrength = ""
		cr.Status.KeyStrengthReasons = nil
		if result.Certificate != nil {
			cr.Status.OverallKeyStrength = string(keyStrength.Grade)
			cr.Status.KeyStrengthReasons = keyStrength.Reasons
		}
		cr.Status.ForwardSecrecy = forwardSecrecy
		cr.Status.KeyExchangeTypes = keyExchangeTypes
		cr.Status.ALPNProtocols = result.ALPNProtocols
		cr.Status.NegotiatedCurves = result.NegotiatedCurves
		cr.Status.ServerPrefersOwnCiphers = result.ServerPrefersOwnCiphers
		cr.Status.PQCReadiness = pqcReadiness
		cr.Status.QuantumReady = pqcReadiness.HasPQKeyExchange()
		cr.Status.MLKEMSupported = result.MLKEMSupported
		cr.Status.PQCKeyExchangeGroups = result.SupportedPQGroups
		cr.Status.PQCPreferred = result.PQPreferred
		cr.Status.FIPSDetected = r.FIPSEnabled
		cr.Status.PQCPolicy = pqcPolicy

		if result.Certificate != nil {
			notBefore := metav1.NewTime(result.Certificate.NotBefore)
			notAfter := metav1.NewTime(result.Certificate.NotAfter)
			hostnameMatch := result.Certificate.HostnameMatch
			cr.Status.CertificateInfo = &securityv1alpha1.CertificateInfo{
				Issuer:                   result.Certificate.Issuer,
				Subject:                  result.Certificate.Subject,
				NotBefore:                &notBefore,
				NotAfter:                 &notAfter,
				DNSNames:                 result.Certificate.DNSNames,
				IsExpired:                result.Certificate.IsExpired,
				DaysUntilExpiry:          result.Certificate.DaysUntilExpiry,
				HostnameMatch:            &hostnameMatch,
				ChainLength:              result.Certificate.ChainLength,
				PublicKeyAlgorithm:       result.Certificate.PublicKeyAlgorithm,
				PublicKeyBits:            result.Certificate.PublicKeyBits,
				SignatureAlgorithm:       result.Certificate.SignatureAlgorithm,
				SerialNumber:             result.Certificate.SerialNumber,
				Fingerprint:              result.Certificate.Fingerprint,
				IPAddresses:              result.Certificate.IPAddresses,
				Trusted:                  result.Certificate.Trusted,
				TrustError:               result.Certificate.TrustError,
				ChainPQC:                 string(result.Certificate.ChainPQC),
				ChainSignatureAlgorithms: result.Certificate.ChainSignatureAlgorithms,
			}
		}

		if r.ProfileFetcher != nil {
			cr.Status.TLSAdherence = r.ProfileFetcher.GetAdherence()
			cr.Status.TLSProfileSource = r.ProfileFetcher.GetSource()
		}
		r.checkProfileCompliance(ctx, cr, result)
		cr.Status.ComplianceStatus = complianceStatus
		r.updateConditions(cr, complianceStatus, result)
		r.recordHistory(cr, &now, false)
	}); err != nil {
		logger.Error(err, "failed to update TLSComplianceReport with check results")
		return nil
	}

	return &checkOutcome{
		oldComplianceStatus: oldComplianceStatus,
		oldPQCReadiness:     oldPQCReadiness,
		oldKeyStrength:      oldKeyStrength,
		forwardSecrecy:      forwardSecrecy,
		pqcReadiness:        pqcReadiness,
		pqcPolicy:           pqcPolicy,
		keyStrength:         string(keyStrength.Grade),
		overallGrade:        overallGrade,
	}
}

// isWithinScanWindow reports whether now falls inside the [start, end) daily
// window expressed as "HH:MM" strings in the given IANA timezone. Overnight
// windows (end <= start, e.g. "22:00"–"02:00") cover both the evening and the
// after-midnight part. Comparison uses wall-clock minutes of the day, so DST
// transitions do not shift the boundaries. Returns true unconditionally when
// start or end is empty.
func isWithinScanWindow(now time.Time, start, end, tz string) (bool, error) {
	if start == "" || end == "" {
		return true, nil
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return false, fmt.Errorf("invalid scan-window-timezone %q: %w", tz, err)
	}
	minuteOfDay := func(s string) (int, error) {
		t, err := time.Parse(ScanWindowTimeFormat, s)
		if err != nil {
			return 0, fmt.Errorf("invalid scan-window time %q: %w", s, err)
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	startMin, err := minuteOfDay(start)
	if err != nil {
		return false, err
	}
	endMin, err := minuteOfDay(end)
	if err != nil {
		return false, err
	}
	now = now.In(loc)
	nowMin := now.Hour()*60 + now.Minute()
	if startMin < endMin {
		return startMin <= nowMin && nowMin < endMin, nil
	}
	// Overnight window (e.g. 22:00–02:00): inside after start or before end.
	return nowMin >= startMin || nowMin < endMin, nil
}

// StartPeriodicScan starts a goroutine that scans all endpoints after leader
// election completes, then re-checks on every tick of the configured interval.
// The elected channel should come from mgr.Elected() to ensure the informer
// cache is synced before scanning.
func (r *EndpointReconciler) StartPeriodicScan(ctx context.Context, interval time.Duration, elected <-chan struct{}) {
	go func() {
		logger := log.FromContext(ctx).WithName("periodic-scan")
		// A stopped operator must not advertise a future scan.
		defer metrics.RecordNextScanTime(time.Time{})

		if elected != nil {
			logger.Info("waiting for leader election before initial scan")
			select {
			case <-ctx.Done():
				return
			case <-elected:
				logger.Info("leader election complete, starting initial scan")
			}
		}

		logger.Info("running initial TLS scan of all endpoints")
		_, scanErr := r.runScanCycleWithError(ctx, logger)

		if r.RunOnce {
			logger.Info("run-once mode: scan complete, signaling done")
			r.RunOnceDone <- scanErr
			return
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		metrics.RecordNextScanTime(r.clock().Add(interval))

		// runIntervalCycle runs one interval-driven cycle and records when it
		// outlasts the interval. The ticker buffers a single tick, so an
		// overrunning cycle makes the next one start immediately; nothing else
		// reports that.
		runIntervalCycle := func() {
			duration, _ := r.runScanCycleWithError(ctx, logger)
			if duration <= interval {
				return
			}
			metrics.RecordScanCycleOverran()
			logger.Info("scan cycle exceeded the scan interval; the next cycle starts immediately",
				"duration", duration, "interval", interval)
		}

		// catchUp fires when the scan window next opens after a tick was
		// skipped, so a window shorter than the interval is never starved.
		var catchUp *time.Timer
		var catchUpC <-chan time.Time
		stopCatchUp := func() {
			if catchUp != nil {
				catchUp.Stop()
				catchUp, catchUpC = nil, nil
			}
		}
		defer stopCatchUp()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := r.clock()
				ok, werr := isWithinScanWindow(now, r.ScanWindowStart, r.ScanWindowEnd, r.ScanWindowTimezone)
				switch {
				case werr != nil:
					metrics.RecordScanCycleSkipped(metrics.ScanSkipReasonInvalidWindow)
					logger.Error(werr, "invalid scan window configuration, skipping scan cycle")
				case ok:
					stopCatchUp()
					runIntervalCycle()
					metrics.RecordNextScanTime(r.clock().Add(interval))
				case catchUp != nil:
					metrics.RecordScanCycleSkipped(metrics.ScanSkipReasonOutsideWindow)
					logger.V(1).Info("outside scan window, skipping scan cycle")
				default:
					opens, err := nextWindowStart(now, r.ScanWindowStart, r.ScanWindowTimezone)
					if err != nil {
						metrics.RecordScanCycleSkipped(metrics.ScanSkipReasonInvalidWindow)
						logger.Error(err, "invalid scan window configuration, skipping scan cycle")
						continue
					}
					metrics.RecordScanCycleSkipped(metrics.ScanSkipReasonOutsideWindow)
					logger.V(1).Info("outside scan window, scheduling catch-up scan at window open", "opens", opens)
					catchUp = time.NewTimer(opens.Sub(now))
					catchUpC = catchUp.C
					metrics.RecordNextScanTime(opens)
				}
			case <-catchUpC:
				catchUp, catchUpC = nil, nil
				logger.Info("scan window opened, running catch-up scan")
				runIntervalCycle()
				// Realign ticks to the window opening so the next tick is a
				// full interval away instead of duplicating this scan.
				ticker.Reset(interval)
				// Compute after the reset so the gauge is a full interval away.
				metrics.RecordNextScanTime(r.clock().Add(interval))
			}
		}
	}()
}

func (r *EndpointReconciler) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// nextWindowStart returns the first time strictly after now at which the daily
// window starting at start ("HH:MM" in tz) opens. It builds the time from wall
// clock fields, so DST transitions do not shift the result.
func nextWindowStart(now time.Time, start, tz string) (time.Time, error) {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid scan-window-timezone %q: %w", tz, err)
	}
	t, err := parseScanWindowTime(start)
	if err != nil {
		return time.Time{}, err
	}
	now = now.In(loc)
	opens := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, loc)
	if !opens.After(now) {
		opens = time.Date(now.Year(), now.Month(), now.Day()+1, t.Hour(), t.Minute(), 0, 0, loc)
	}
	return opens, nil
}

// ScanWindowLength returns how long the daily [start, end) window stays open.
// Overnight windows (end <= start) wrap past midnight.
func ScanWindowLength(start, end string) (time.Duration, error) {
	s, err := parseScanWindowTime(start)
	if err != nil {
		return 0, err
	}
	e, err := parseScanWindowTime(end)
	if err != nil {
		return 0, err
	}
	d := e.Sub(s)
	if d <= 0 {
		d += 24 * time.Hour
	}
	return d, nil
}

func parseScanWindowTime(s string) (time.Time, error) {
	t, err := time.Parse(ScanWindowTimeFormat, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid scan-window time %q: %w", s, err)
	}
	return t, nil
}

func (r *EndpointReconciler) runScanCycleWithError(ctx context.Context, logger logr.Logger) (time.Duration, error) {
	logger.Info("starting periodic TLS scan")
	start := time.Now()

	err := r.scanAllEndpoints(ctx)
	if err != nil {
		logger.Error(err, "failed to complete periodic scan")
		metrics.RecordScanCycleError()
	} else {
		metrics.RecordScanCycleCompleted()
	}

	duration := time.Since(start)
	metrics.RecordScanCycleDuration(duration.Seconds())
	logger.Info("periodic TLS scan finished", "duration", duration, "success", err == nil)
	return duration, err
}

// scanPodEndpoints lists all pods and processes them as TLS endpoints.
// For hostNetwork pods, the resulting CR is labeled for queryability.

// podEndpoints extracts TLS endpoints from pod. With listening-port discovery
// enabled, /proc/net/tcp{,6} is read from the pod's containers until one succeeds;
// all containers share the network namespace, so the first successful read
// describes the whole pod. When every read fails the declared ports are used so a
// scan never silently drops endpoints.
func (r *EndpointReconciler) podEndpoints(ctx context.Context, pod *corev1.Pod) []endpoint.Endpoint {
	if !r.DiscoverListeningPorts || r.ProcNetReader == nil || len(pod.Spec.Containers) == 0 {
		return endpoint.ExtractFromPod(pod)
	}

	logger := log.FromContext(ctx).WithValues("pod", pod.Name, "namespace", pod.Namespace)
	var listeners []endpoint.ProcNetListener
	succeeded := 0
	for i := range pod.Spec.Containers {
		container := pod.Spec.Containers[i].Name
		content, err := r.ProcNetReader.ReadProcNet(ctx, pod.Namespace, pod.Name, container)
		if err != nil {
			if ctx.Err() == nil {
				logger.Info("listening-port discovery failed for container, continuing",
					"container", container, "error", err)
			}
			continue
		}
		succeeded++
		listeners = append(listeners, endpoint.ParseProcNetListeners(content)...)
		// Every container shares the pod network namespace, so one successful
		// read describes the whole pod; only fall through when a container
		// cannot be exec'd (for example a distroless image without cat).
		break
	}

	if succeeded == 0 {
		metrics.RecordPortDiscovery("declared")
		return endpoint.ExtractFromPod(pod)
	}

	metrics.RecordPortDiscovery("exec")
	return endpoint.ExtractFromPodWithListeners(pod, listeners, true)
}

func (r *EndpointReconciler) scanPodEndpoints(ctx context.Context) error {
	logger := log.FromContext(ctx)

	var podList corev1.PodList
	return paginatedList(ctx, r.apiReader(), &podList, func() {
		for i := range podList.Items {
			pod := &podList.Items[i]

			if r.isNamespaceFiltered(pod.Namespace) {
				continue
			}

			if endpoint.ShouldSkipResource(pod.Annotations) {
				continue
			}

			endpoints := r.podEndpoints(ctx, pod)
			workloadKind, workloadName := podWorkloadOwner(pod)
			for j := range endpoints {
				if err := r.processEndpoint(ctx, &endpoints[j]); err != nil {
					logger.Error(err, "failed to process pod endpoint",
						"pod", pod.Name, "namespace", pod.Namespace,
						"host", endpoints[j].Host, "port", endpoints[j].Port)
					continue
				}

				crName := endpoint.GenerateCRName(&endpoints[j])
				if workloadKind != "" {
					if err := r.updateStatusWithRetry(ctx, crName, func(cr *securityv1alpha1.TLSComplianceReport) {
						cr.Status.WorkloadKind = workloadKind
						cr.Status.WorkloadName = workloadName
					}); err != nil && !apierrors.IsNotFound(err) {
						logger.Error(err, "failed to record workload owner", "name", crName)
					}
				}

				if pod.Spec.HostNetwork {
					if err := r.updateWithRetry(ctx, crName, func(cr *securityv1alpha1.TLSComplianceReport) {
						labels := cr.Labels
						if labels == nil {
							labels = make(map[string]string)
						}
						labels["tls-compliance.telco.openshift.io/host-network"] = "true"
						cr.Labels = labels
					}); err != nil && !apierrors.IsNotFound(err) {
						logger.Error(err, "failed to label hostNetwork CR", "name", crName)
					}
				}
			}
		}
	})
}

// podWorkloadOwner returns the kind and name of the pod's controlling workload,
// taken from its owner reference. The referenced object is not fetched: the
// owner reference is enough to name the workload, and its name (unlike the pod
// name) survives pod recreation.
func podWorkloadOwner(pod *corev1.Pod) (string, string) {
	for i := range pod.OwnerReferences {
		owner := &pod.OwnerReferences[i]
		if owner.Controller != nil && *owner.Controller {
			return owner.Kind, owner.Name
		}
	}
	if len(pod.OwnerReferences) > 0 {
		return pod.OwnerReferences[0].Kind, pod.OwnerReferences[0].Name
	}
	return "", ""
}

// scanAllEndpoints re-checks all existing TLSComplianceReport CRs using a worker pool.
func (r *EndpointReconciler) scanAllEndpoints(ctx context.Context) error {
	logger := log.FromContext(ctx)
	checkCtx := withoutRetries(ctx)

	// Phase 1: Discover new pod endpoints
	var podScanErr error
	if err := r.scanPodEndpoints(ctx); err != nil {
		logger.Error(err, "pod endpoint scan failed")
		podScanErr = err
	}

	if err := r.scanHostEndpoints(ctx); err != nil {
		logger.Error(err, "host endpoint scan failed")
	}

	r.InitialScanDone.Store(true)

	type scanItem struct {
		name       string
		host       string
		port       int
		namespace  string
		status     securityv1alpha1.ComplianceStatus
		checkCount int64
	}

	var allItems []scanItem
	var crList securityv1alpha1.TLSComplianceReportList
	if err := paginatedList(ctx, r.apiReader(), &crList, func() {
		for i := range crList.Items {
			cr := &crList.Items[i]
			if r.isReportFiltered(cr.Spec.SourceKind, cr.Spec.SourceNamespace) {
				continue
			}
			allItems = append(allItems, scanItem{
				name:       cr.Name,
				host:       cr.Spec.Host,
				port:       int(cr.Spec.Port),
				namespace:  cr.Spec.SourceNamespace,
				status:     cr.Status.ComplianceStatus,
				checkCount: cr.Status.CheckCount,
			})
		}
	}); err != nil {
		return fmt.Errorf("failed to list TLSComplianceReports: %w", err)
	}

	workers := r.Workers
	if workers <= 0 {
		workers = 5
	}

	sort.SliceStable(allItems, func(i, j int) bool {
		iPending := allItems[i].status == securityv1alpha1.ComplianceStatusPending ||
			allItems[i].checkCount == 0
		jPending := allItems[j].status == securityv1alpha1.ComplianceStatusPending ||
			allItems[j].checkCount == 0
		return iPending && !jPending
	})

	items := make(chan scanItem, len(allItems))
	for i := range allItems {
		items <- allItems[i]
	}
	close(items)

	var wg sync.WaitGroup
	for range min(workers, len(allItems)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range items {
				select {
				case <-ctx.Done():
					return
				default:
				}
				func() {
					release, claimed := r.claimCheck(item.name)
					if !claimed {
						// The in-flight check refreshes this report; the next interval covers any gap.
						return
					}
					defer release()
					r.performTLSCheck(checkCtx, item.name, item.host, item.port, item.namespace, false)
				}()
			}
		}()
	}
	wg.Wait()

	statusCounts := map[string]float64{
		string(securityv1alpha1.ComplianceStatusCompliant):         0,
		string(securityv1alpha1.ComplianceStatusNonCompliant):      0,
		string(securityv1alpha1.ComplianceStatusWarning):           0,
		string(securityv1alpha1.ComplianceStatusUnreachable):       0,
		string(securityv1alpha1.ComplianceStatusTimeout):           0,
		string(securityv1alpha1.ComplianceStatusClosed):            0,
		string(securityv1alpha1.ComplianceStatusFiltered):          0,
		string(securityv1alpha1.ComplianceStatusLocalhostOnly):     0,
		string(securityv1alpha1.ComplianceStatusNoTLS):             0,
		string(securityv1alpha1.ComplianceStatusPlaintextHTTP):     0,
		string(securityv1alpha1.ComplianceStatusMutualTLSRequired): 0,
		string(securityv1alpha1.ComplianceStatusPending):           0,
		string(securityv1alpha1.ComplianceStatusUnknown):           0,
	}
	var refreshedCRList securityv1alpha1.TLSComplianceReportList
	if err := paginatedList(ctx, r.apiReader(), &refreshedCRList, func() {
		for i := range refreshedCRList.Items {
			cr := &refreshedCRList.Items[i]
			if r.isReportFiltered(cr.Spec.SourceKind, cr.Spec.SourceNamespace) {
				continue
			}
			status := string(cr.Status.ComplianceStatus)
			if _, ok := statusCounts[status]; ok {
				statusCounts[status]++
			}
		}
	}); err != nil {
		return fmt.Errorf("failed to refresh TLSComplianceReports for endpoint metrics: %w", err)
	}

	r.updateEndpointMetrics(statusCounts)

	logger.Info("scan completed", "endpoints", len(allItems), "workers", workers)
	return podScanErr
}

// updateEndpointMetrics sets the per-status endpoint gauge from pre-computed counts.
func (r *EndpointReconciler) updateEndpointMetrics(statusCounts map[string]float64) {
	for status, count := range statusCounts {
		metrics.EndpointsTotal.WithLabelValues(status).Set(count)
	}
}

const (
	iciGroup          = "security.telco.openshift.io"
	iciVersion        = "v1alpha1"
	iciKind           = "ImageCertificationInfo"
	iciListKind       = "ImageCertificationInfoList"
	iciDigestLabel    = "imagecertinfo.security.telco.openshift.io/digest"
	iciVersionLabel   = "imagecertinfo.security.telco.openshift.io/operator-version"
	iciCVEsAnnotation = "security.telco.openshift.io/cves"
)

// enrichWithImageCertInfoByCRName looks up the TLSComplianceReport by name, then delegates to
// enrichWithImageCertInfo. Used when only the CR name is available (e.g., after a TLS check).
func (r *EndpointReconciler) enrichWithImageCertInfoByCRName(ctx context.Context, crName string) {
	var cr securityv1alpha1.TLSComplianceReport
	if err := r.Get(ctx, client.ObjectKey{Name: crName}, &cr); err != nil {
		return
	}
	if cr.Spec.SourceKind != securityv1alpha1.SourceKindPod {
		return
	}
	r.enrichWithImageCertInfo(ctx, &endpoint.Endpoint{
		SourceKind:      cr.Spec.SourceKind,
		SourceNamespace: cr.Spec.SourceNamespace,
		SourceName:      cr.Spec.SourceName,
	}, crName)
}

// enrichWithImageCertInfo cross-references ImageCertificationInfo CRs from imagecertinfo-operator
// and populates status.imageCertificationInfo for Pod sources. Silently skips if the ICI CRD is
// not installed or if no matching CRs are found.
func (r *EndpointReconciler) enrichWithImageCertInfo(ctx context.Context, ep *endpoint.Endpoint, crName string) {
	if ep.SourceKind != securityv1alpha1.SourceKindPod {
		return
	}

	logger := log.FromContext(ctx).WithValues("crName", crName)

	// Look up the Pod to get its container image IDs.
	var pod corev1.Pod
	if err := r.Get(ctx, client.ObjectKey{Namespace: ep.SourceNamespace, Name: ep.SourceName}, &pod); err != nil {
		logger.V(1).Info("enrichWithImageCertInfo: pod not found", "pod", ep.SourceName, "namespace", ep.SourceNamespace)
		return
	}

	var certInfos []securityv1alpha1.ContainerImageCertInfo
	for i := range pod.Status.ContainerStatuses {
		cs := &pod.Status.ContainerStatuses[i]
		if cs.ImageID == "" {
			continue
		}

		digestLabel := buildDigestLabel(cs.ImageID)
		if digestLabel == "" {
			continue
		}

		iciList := &unstructuredList{}
		iciList.SetGroupVersionKind(schema.GroupVersionKind{
			Group:   iciGroup,
			Version: iciVersion,
			Kind:    iciListKind,
		})

		if err := r.List(ctx, iciList, client.MatchingLabels{iciDigestLabel: digestLabel}); err != nil {
			if apimeta.IsNoMatchError(err) {
				// imagecertinfo-operator CRD not installed — skip gracefully
				logger.V(1).Info("enrichWithImageCertInfo: ICI CRD not installed, skipping")
				return
			}
			logger.V(1).Info("enrichWithImageCertInfo: failed to list ICI CRs", "error", err)
			return
		}

		items := iciList.Items
		if len(items) == 0 {
			continue
		}

		ici := items[0]
		info := securityv1alpha1.ContainerImageCertInfo{
			ContainerName: cs.Name,
			ImageRef:      cs.ImageID,
			ICIName:       ici.GetName(),
		}

		info.CertificationStatus = nestedStringField(ici.Object, "status", "certificationStatus")
		info.RegistryType = nestedStringField(ici.Object, "status", "registryType")
		info.HealthIndex = nestedStringField(ici.Object, "status", "pyxisData", "healthIndex")

		info.CriticalCVECount = intPtrFromNested(ici.Object, "status", "pyxisData", "vulnerabilities", "critical")
		info.ImportantCVECount = intPtrFromNested(ici.Object, "status", "pyxisData", "vulnerabilities", "important")
		info.ModerateCVECount = intPtrFromNested(ici.Object, "status", "pyxisData", "vulnerabilities", "moderate")
		info.LowCVECount = intPtrFromNested(ici.Object, "status", "pyxisData", "vulnerabilities", "low")
		info.DaysUntilEOL = intPtrFromNested(ici.Object, "status", "daysUntilEol")

		info.Publisher = nestedStringField(ici.Object, "status", "pyxisData", "publisher")
		info.ReleaseCategory = nestedStringField(ici.Object, "status", "pyxisData", "releaseCategory")

		if autoRebuildVal, found := nestedField(ici.Object, "status", "pyxisData", "autoRebuildEnabled"); found {
			if b, ok := autoRebuildVal.(bool); ok {
				info.AutoRebuildEnabled = &b
			}
		}

		info.ImageAge = nestedStringField(ici.Object, "status", "imageAge")
		info.LastCheckedAt = nestedStringField(ici.Object, "status", "lastPyxisCheckAt")

		info.ICIOperatorVersion = ici.GetLabels()[iciVersionLabel]

		if cveAnnotation := ici.GetAnnotations()[iciCVEsAnnotation]; cveAnnotation != "" {
			info.CVEIDs = strings.Split(cveAnnotation, ",")
		}

		certInfos = append(certInfos, info)
	}

	if len(certInfos) == 0 {
		return
	}

	if err := r.updateStatusWithRetry(ctx, crName, func(cr *securityv1alpha1.TLSComplianceReport) {
		cr.Status.ImageCertificationInfo = certInfos
	}); err != nil {
		logger.V(1).Info("enrichWithImageCertInfo: failed to update status", "error", err)
	}
}

// buildDigestLabel converts a container imageID to the label value used by imagecertinfo-operator.
// imageID may be "registry/repo@sha256:hexhex" or "sha256:hexhex".
func buildDigestLabel(imageID string) string {
	const prefix = "sha256:"
	idx := strings.LastIndex(imageID, prefix)
	if idx < 0 {
		return ""
	}
	hex := imageID[idx+len(prefix):]
	if len(hex) > 16 {
		hex = hex[:16]
	}
	if len(hex) == 0 {
		return ""
	}
	return "sha256-" + hex
}

// nestedStringField extracts a string from a nested map path in an unstructured object.
func nestedStringField(obj map[string]interface{}, fields ...string) string {
	val, found := nestedField(obj, fields...)
	if !found {
		return ""
	}
	s, _ := val.(string)
	return s
}

// nestedInt64Field extracts an int64 from a nested map path in an unstructured object.
func nestedInt64Field(obj map[string]interface{}, fields ...string) (int64, bool) {
	val, found := nestedField(obj, fields...)
	if !found {
		return 0, false
	}
	switch v := val.(type) {
	case int64:
		return v, true
	case float64:
		return int64(v), true
	case int:
		return int64(v), true
	}
	return 0, false
}

// intPtrFromNested extracts an int64 from a nested map path and returns it as *int.
func intPtrFromNested(obj map[string]interface{}, fields ...string) *int {
	if v, found := nestedInt64Field(obj, fields...); found {
		i := int(v)
		return &i
	}
	return nil
}

// nestedField walks a map path and returns the value at the final key.
func nestedField(obj map[string]interface{}, fields ...string) (interface{}, bool) {
	var val interface{} = obj
	for _, field := range fields {
		m, ok := val.(map[string]interface{})
		if !ok {
			return nil, false
		}
		val, ok = m[field]
		if !ok {
			return nil, false
		}
	}
	return val, true
}

// recordHistory adds a new entry to the compliance history if state has changed,
// and prunes old entries. Failed checks record status and TLS versions only.
func (r *EndpointReconciler) recordHistory(cr *securityv1alpha1.TLSComplianceReport, now *metav1.Time, fromFailedCheck bool) {
	entry := securityv1alpha1.ComplianceHistoryEntry{
		Timestamp:        now,
		ComplianceStatus: cr.Status.ComplianceStatus,
		TLSVersions:      cr.Status.TLSVersions,
	}

	if !fromFailedCheck {
		entry.OverallCipherGrade = cr.Status.OverallCipherGrade
		if cr.Status.CertificateInfo != nil {
			entry.CertFingerprint = cr.Status.CertificateInfo.Fingerprint
		}
	}

	if len(cr.Status.History) > 0 && historyEntrySame(cr.Status.History[0], entry) {
		return
	}

	cr.Status.History = prependHistory(cr.Status.History, entry, r.effectiveMaxHistoryEntries())
}

func historyEntrySame(a, b securityv1alpha1.ComplianceHistoryEntry) bool {
	return a.ComplianceStatus == b.ComplianceStatus &&
		a.OverallCipherGrade == b.OverallCipherGrade &&
		a.CertFingerprint == b.CertFingerprint &&
		a.TLSVersions == b.TLSVersions
}

func prependHistory(history []securityv1alpha1.ComplianceHistoryEntry, entry securityv1alpha1.ComplianceHistoryEntry, maxEntries int) []securityv1alpha1.ComplianceHistoryEntry {
	if len(history) >= maxEntries {
		copy(history[1:], history[:maxEntries-1])
		history[0] = entry
		return history[:maxEntries]
	}
	return append([]securityv1alpha1.ComplianceHistoryEntry{entry}, history...)
}

func (r *EndpointReconciler) effectiveMaxHistoryEntries() int {
	if r.MaxHistoryEntries > 0 {
		return r.MaxHistoryEntries
	}
	return 10
}
