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
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/internal/metrics"
	"github.com/sebrandon1/tls-compliance-operator/internal/notify"
	"github.com/sebrandon1/tls-compliance-operator/pkg/policy"
	"github.com/sebrandon1/tls-compliance-operator/pkg/pqcpolicy"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlsprofile"
)

func (r *EndpointReconciler) updateTargetStatus(ctx context.Context, targetName, reportName, complianceStatus, errMsg string) {
	logger := log.FromContext(ctx)

	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var target securityv1alpha1.TLSComplianceTarget
		if err := r.Get(ctx, client.ObjectKey{Name: targetName}, &target); err != nil {
			return err
		}

		now := metav1.Now()
		target.Status.LastScannedAt = &now
		target.Status.ReportName = reportName

		if errMsg != "" {
			target.Status.ComplianceStatus = ""
			target.Status.Message = errMsg
			apimeta.SetStatusCondition(&target.Status.Conditions, metav1.Condition{
				Type:               "Ready",
				Status:             metav1.ConditionFalse,
				ObservedGeneration: target.Generation,
				LastTransitionTime: now,
				Reason:             "ScanFailed",
				Message:            errMsg,
			})
		} else {
			target.Status.ComplianceStatus = securityv1alpha1.ComplianceStatus(complianceStatus)
			target.Status.Message = ""
			apimeta.SetStatusCondition(&target.Status.Conditions, metav1.Condition{
				Type:               "Ready",
				Status:             metav1.ConditionTrue,
				ObservedGeneration: target.Generation,
				LastTransitionTime: now,
				Reason:             "ScanComplete",
				Message:            fmt.Sprintf("Report %s generated", reportName),
			})
		}

		return r.Status().Update(ctx, &target)
	}); err != nil {
		logger.Error(err, "failed to update TLSComplianceTarget status", "target", targetName)
	}
}

func (r *EndpointReconciler) recordCheckMetrics(ctx context.Context, crName, host string, port int, result *tlscheck.TLSCheckResult, outcome *checkOutcome) {
	portStr := fmt.Sprintf("%d", port)

	metrics.RecordCheckDuration(result.CheckDuration.Seconds())
	if r.MetricsPerEndpoint {
		metrics.RecordVersionSupport(host, portStr, "ssl3.0", result.SupportsSSL30)
		metrics.RecordVersionSupport(host, portStr, "1.0", result.SupportsTLS10)
		metrics.RecordVersionSupport(host, portStr, "1.1", result.SupportsTLS11)
		metrics.RecordVersionSupport(host, portStr, "1.2", result.SupportsTLS12)
		metrics.RecordVersionSupport(host, portStr, "1.3", result.SupportsTLS13)
		metrics.RecordForwardSecrecy(host, portStr, outcome.forwardSecrecy)
		metrics.RecordPQCReadiness(host, portStr, outcome.pqcReadiness)
		metrics.RecordPQCKeyExchangeGroups(host, portStr, result.SupportedPQGroups)
		var policy, policyStatus string
		if outcome.pqcPolicy != nil {
			policy, policyStatus = outcome.pqcPolicy.Policy, outcome.pqcPolicy.Status
		}
		metrics.RecordPQCPolicyStatus(host, portStr, policy, policyStatus)
		metrics.RecordCipherGrade(host, portStr, outcome.overallGrade)
		metrics.RecordKeyStrength(host, portStr, outcome.keyStrength)
		if result.Certificate != nil {
			metrics.RecordCertExpiry(host, portStr, float64(result.Certificate.DaysUntilExpiry))
			if result.Certificate.Trusted != nil {
				metrics.RecordCertificateTrust(host, portStr, *result.Certificate.Trusted)
			}
		} else {
			metrics.DeleteCertificateMetrics(host, portStr)
		}
	}

	// Read the report through the API server, not the informer cache: the
	// status was written moments ago and a stale cached copy still holds the
	// old status, which hides every transition from events and webhooks.
	var cr securityv1alpha1.TLSComplianceReport
	if err := r.apiReader().Get(ctx, client.ObjectKey{Name: crName}, &cr); err == nil {
		r.emitComplianceEvents(&cr, outcome.oldComplianceStatus, outcome.oldPQCReadiness, outcome.oldKeyStrength, result)
		r.notifyStatusChange(ctx, &cr, outcome.oldComplianceStatus, outcome.oldPQCReadiness)
	}
}

// complianceStatusChanged reports whether a compliance transition is
// notification-worthy. The first measurement of an endpoint (empty or Pending
// old status) is not a change.
func complianceStatusChanged(oldStatus, newStatus securityv1alpha1.ComplianceStatus) bool {
	return oldStatus != "" && oldStatus != securityv1alpha1.ComplianceStatusPending && oldStatus != newStatus
}

// pqcPolicyConditionType is the condition set when --pqc-policy is configured.
const pqcPolicyConditionType = "PQCPolicyCompliant"

// pqGroupsSuffix names the post-quantum groups the endpoint accepted, e.g.
// " (X25519MLKEM768, MLKEM1024)", or returns "" when none were enumerated.
func pqGroupsSuffix(result *tlscheck.TLSCheckResult) string {
	if result == nil || len(result.SupportedPQGroups) == 0 {
		return ""
	}
	return " (" + strings.Join(result.SupportedPQGroups, ", ") + ")"
}

// pureMLKEMNote flags endpoints that offer only pure ML-KEM. The Dec 2026
// NSA/CISA/ONCD guidance lowered long-term confidence in structured lattices,
// so a hybrid group that keeps a classical component is preferred.
func pureMLKEMNote(result *tlscheck.TLSCheckResult) string {
	if result == nil || len(result.SupportedPQGroups) == 0 {
		return ""
	}
	for _, group := range result.SupportedPQGroups {
		if tlscheck.IsHybridPQGroup(group) {
			return ""
		}
	}
	return "; only pure ML-KEM is offered, a hybrid group is recommended"
}

// pqcReadinessImproved reports whether newReadiness ranks above oldReadiness
// in PQCReadinessLevels. Unknown levels rank last.
func pqcReadinessImproved(oldReadiness, newReadiness securityv1alpha1.PQCReadiness) bool {
	rank := func(r securityv1alpha1.PQCReadiness) int {
		if i := slices.Index(securityv1alpha1.PQCReadinessLevels, r); i >= 0 {
			return i
		}
		return len(securityv1alpha1.PQCReadinessLevels)
	}
	return rank(newReadiness) < rank(oldReadiness)
}

// pqcReadinessChanged reports whether a post-quantum readiness transition
// happened, ignoring the first measurement.
func pqcReadinessChanged(oldReadiness, newReadiness securityv1alpha1.PQCReadiness) bool {
	return oldReadiness != "" && oldReadiness != newReadiness
}

// keyStrengthChanged reports whether the key-strength grade changed. Unlike
// pqcReadinessChanged it treats the first measurement as a change, so a first
// scan that finds a weak key still raises a warning event.
func keyStrengthChanged(oldStrength, newStrength string) bool {
	return newStrength != "" && oldStrength != newStrength
}

// notifyStatusChange posts status transitions to the configured webhooks.
// Delivery runs off the reconcile path so a slow or unavailable receiver never
// holds a worker or fails a scan.
func (r *EndpointReconciler) notifyStatusChange(
	ctx context.Context, cr *securityv1alpha1.TLSComplianceReport,
	oldStatus securityv1alpha1.ComplianceStatus, oldPQCReadiness securityv1alpha1.PQCReadiness,
) {
	if r.Notifier == nil {
		return
	}
	if !complianceStatusChanged(oldStatus, cr.Status.ComplianceStatus) &&
		!pqcReadinessChanged(oldPQCReadiness, cr.Status.PQCReadiness) {
		return
	}

	event := notify.Event{
		ReportName: cr.Name,
		Namespace:  cr.Namespace,
		Host:       cr.Spec.Host,
		Port:       cr.Spec.Port,
		OldStatus:  string(oldStatus),
		NewStatus:  string(cr.Status.ComplianceStatus),
		OldPQC:     string(oldPQCReadiness),
		NewPQC:     string(cr.Status.PQCReadiness),
		Timestamp:  time.Now().UTC(),
	}

	logger := log.FromContext(ctx).WithName("notify")
	go r.Notifier.Deliver(context.WithoutCancel(ctx), logger, &event)
}

// updateRetryStatus updates the CR with intermediate retry status information
func (r *EndpointReconciler) updateRetryStatus(ctx context.Context, crName string, retryCount int, retryDelay time.Duration, reason tlscheck.FailureReason, checkErr error) {
	logger := log.FromContext(ctx).WithValues("crName", crName)

	if err := r.updateStatusWithRetry(ctx, crName, func(cr *securityv1alpha1.TLSComplianceReport) {
		nextRetry := metav1.NewTime(time.Now().Add(retryDelay))
		cr.Status.RetryCount = retryCount
		cr.Status.NextRetryAt = &nextRetry
		cr.Status.NextScanAt = &nextRetry
		cr.Status.LastError = checkErr.Error()
		cr.Status.ConsecutiveErrors++
		cr.Status.ComplianceStatus = failureReasonToComplianceStatus(reason)
	}); err != nil {
		logger.Error(err, "failed to update TLSComplianceReport retry status")
	}
}

// checkProfileCompliance evaluates the endpoint against OpenShift TLS security
// profiles if a ProfileFetcher is configured, against the built-in profile
// selected by the source TLSComplianceTarget, and against the cluster-defined
// profile selected by --custom-profile. Populates the matching compliance
// fields on the CR status.
func (r *EndpointReconciler) checkProfileCompliance(ctx context.Context, cr *securityv1alpha1.TLSComplianceReport, result *tlscheck.TLSCheckResult) {
	r.applyPolicy(cr)

	if r.ProfileFetcher != nil {
		for component, profile := range r.ProfileFetcher.GetAllProfiles() {
			compResult := checkAgainstProfile(&profile, result)
			crdResult := profileResultToCRD(&compResult)

			if r.MetricsPerEndpoint {
				metrics.RecordProfileCompliance(
					cr.Spec.Host, strconv.Itoa(int(cr.Spec.Port)),
					string(component), compResult.ProfileType, compResult.Compliant,
				)
			}

			switch component {
			case tlsprofile.ComponentIngressController:
				cr.Status.IngressProfileCompliance = crdResult
			case tlsprofile.ComponentAPIServer:
				cr.Status.APIServerProfileCompliance = crdResult
			case tlsprofile.ComponentKubeletConfig:
				cr.Status.KubeletProfileCompliance = crdResult
			}
		}
	}

	if selected := r.targetProfile(ctx, cr); selected != "" {
		if profile, ok := tlsprofile.PredefinedProfiles[tlsprofile.ProfileType(selected)]; ok {
			compResult := checkAgainstProfile(&profile, result)
			cr.Status.SelectedProfileCompliance = profileResultToCRD(&compResult)
			if r.MetricsPerEndpoint {
				metrics.RecordProfileCompliance(
					cr.Spec.Host, strconv.Itoa(int(cr.Spec.Port)),
					"Selected", compResult.ProfileType, compResult.Compliant,
				)
			}
		}
	}

	if r.CustomProfile != nil {
		compResult := checkAgainstProfile(r.CustomProfile, result)
		cr.Status.CustomProfileCompliance = profileResultToCRD(&compResult)

		if r.MetricsPerEndpoint {
			metrics.RecordProfileCompliance(
				cr.Spec.Host, strconv.Itoa(int(cr.Spec.Port)),
				"Custom", compResult.ProfileType, compResult.Compliant,
			)
		}
	}
}

// checkAgainstProfile evaluates a TLS check result against one profile.
func checkAgainstProfile(profile *tlsprofile.Profile, result *tlscheck.TLSCheckResult) tlsprofile.ComplianceResult {
	return tlsprofile.CheckCompliance(
		profile,
		result.SupportsTLS10,
		result.SupportsTLS11,
		result.SupportsTLS12,
		result.SupportsTLS13,
		result.CipherSuites,
		result.NegotiatedCurves,
	)
}

func profileResultToCRD(compResult *tlsprofile.ComplianceResult) *securityv1alpha1.TLSProfileComplianceResult {
	return &securityv1alpha1.TLSProfileComplianceResult{
		ProfileType:       compResult.ProfileType,
		Compliant:         compResult.Compliant,
		MinTLSVersionMet:  compResult.MinTLSVersionMet,
		DisallowedCiphers: compResult.DisallowedCiphers,
		GroupsCompliant:   compResult.GroupsCompliant,
		DisallowedGroups:  compResult.DisallowedGroups,
	}
}

// applyPolicy records the component profile selected for the endpoint and
// whether the policy exempts it from adherence.
func (r *EndpointReconciler) applyPolicy(cr *securityv1alpha1.TLSComplianceReport) {
	if r.Policy == nil {
		return
	}
	process := cr.Spec.SourceName
	if cr.Status.WorkloadName != "" {
		process = cr.Status.WorkloadName
	}
	wasExempt := cr.Status.Exempt
	selected, ruleIndex := r.Policy.MatchAt(policy.Target{
		Namespace: cr.Spec.SourceNamespace,
		Process:   process,
		Port:      cr.Spec.Port,
		Component: string(cr.Spec.SourceKind),
	}, r.clock())
	cr.Status.PolicyProfile = string(selected)
	recordPolicyRule(cr, r.Policy, ruleIndex)
	cr.Status.Exempt = selected == policy.ProfileExempt
	if cr.Status.Exempt {
		cr.Status.ExemptReason = policyExemptReason(r.Policy, ruleIndex)
		if r.MetricsPerEndpoint {
			metrics.RecordPolicyExemption(string(selected))
		}
		if !wasExempt && r.Recorder != nil {
			r.Recorder.Eventf(cr, nil, corev1.EventTypeNormal, EventReasonPolicyExempt, EventActionScan,
				"Endpoint %s is exempt from TLS profile adherence by policy", hostPort(cr.Spec.Host, cr.Spec.Port))
		}
		return
	}
	cr.Status.ExemptReason = ""
	// An exemption that lapsed — because its notAfter passed or the policy
	// changed — must be visible, otherwise compliance flips with no explanation.
	if wasExempt && r.Recorder != nil {
		r.Recorder.Eventf(cr, nil, corev1.EventTypeNormal, EventReasonPolicyExemptLapsed, EventActionScan,
			"Endpoint %s is no longer exempt from TLS profile adherence", hostPort(cr.Spec.Host, cr.Spec.Port))
	}
}

// policyExemptReason returns the rule's reason for an exemption, falling back
// to the generic marker when the rule has none.
func policyExemptReason(pol *policy.Store, ruleIndex int) string {
	if spec, ok := pol.SpecAt(ruleIndex); ok && spec.Reason != "" {
		return spec.Reason
	}
	return "policy"
}

// recordPolicyRule stores which policy rule selected the endpoint's profile,
// so the attribution is visible on the report itself. A default match clears it.
func recordPolicyRule(cr *securityv1alpha1.TLSComplianceReport, pol *policy.Store, index int) {
	if spec, ok := pol.SpecAt(index); ok {
		cr.Status.PolicyRuleIndex = &index
		cr.Status.PolicyRule = describePolicyRule(index, &spec)
		return
	}
	cr.Status.PolicyRuleIndex = nil
	cr.Status.PolicyRule = ""
}

// describePolicyRule renders a matched rule compactly for the report and the
// describe output. It lists only the four selectors, not the whole document.
func describePolicyRule(index int, spec *policy.RuleSpec) string {
	parts := []string{fmt.Sprintf("rules[%d]", index)}
	for _, selector := range []struct{ name, value string }{
		{"namespace", spec.Namespace},
		{"process", spec.Process},
		{"port", spec.Port},
		{"component", spec.Component},
	} {
		if selector.value != "" {
			parts = append(parts, selector.name+"="+selector.value)
		}
	}
	return strings.Join(append(parts, "profile="+spec.Profile), " ")
}

// profileResultFor returns the stored compliance result for a component name.
func profileResultFor(cr *securityv1alpha1.TLSComplianceReport, profile string) *securityv1alpha1.TLSProfileComplianceResult {
	switch policy.Profile(profile) {
	case policy.ProfileIngress:
		return cr.Status.IngressProfileCompliance
	case policy.ProfileKubelet:
		return cr.Status.KubeletProfileCompliance
	default:
		return cr.Status.APIServerProfileCompliance
	}
}

// updateConditions sets Kubernetes conditions based on check results
func (r *EndpointReconciler) updateConditions(cr *securityv1alpha1.TLSComplianceReport, complianceStatus securityv1alpha1.ComplianceStatus, result *tlscheck.TLSCheckResult) {
	now := metav1.Now()

	complianceCondition := metav1.Condition{
		Type:               "TLSCompliant",
		ObservedGeneration: cr.Generation,
		LastTransitionTime: now,
	}

	switch complianceStatus {
	case securityv1alpha1.ComplianceStatusCompliant:
		complianceCondition.Status = metav1.ConditionTrue
		complianceCondition.Reason = "Compliant"
		complianceCondition.Message = "Endpoint supports modern TLS (1.2 or 1.3)"
	case securityv1alpha1.ComplianceStatusWarning:
		complianceCondition.Status = metav1.ConditionTrue
		complianceCondition.Reason = "Warning"
		complianceCondition.Message = "Endpoint supports modern TLS but also allows legacy versions"
	case securityv1alpha1.ComplianceStatusNonCompliant:
		complianceCondition.Status = metav1.ConditionFalse
		complianceCondition.Reason = "NonCompliant"
		complianceCondition.Message = "Endpoint only supports legacy TLS versions (no TLS 1.2 or 1.3)"
	case securityv1alpha1.ComplianceStatusLocalhostOnly:
		complianceCondition.Status = metav1.ConditionUnknown
		complianceCondition.Reason = "LocalhostOnly"
		complianceCondition.Message = "Endpoint listens only on loopback and cannot be probed from the pod IP"
	default:
		complianceCondition.Status = metav1.ConditionUnknown
		complianceCondition.Reason = "Unknown"
		complianceCondition.Message = "TLS compliance status could not be determined"
	}

	apimeta.SetStatusCondition(&cr.Status.Conditions, complianceCondition)

	if result.Certificate != nil {
		certCondition := metav1.Condition{
			Type:               "CertificateValid",
			ObservedGeneration: cr.Generation,
			LastTransitionTime: now,
		}

		if result.Certificate.IsExpired {
			certCondition.Status = metav1.ConditionFalse
			certCondition.Reason = "Expired"
			certCondition.Message = "TLS certificate has expired"
		} else if result.Certificate.DaysUntilExpiry <= r.CertExpiryDays {
			certCondition.Status = metav1.ConditionFalse
			certCondition.Reason = "Expiring"
			certCondition.Message = fmt.Sprintf("TLS certificate expires in %d days", result.Certificate.DaysUntilExpiry)
		} else {
			certCondition.Status = metav1.ConditionTrue
			certCondition.Reason = "Valid"
			certCondition.Message = fmt.Sprintf("TLS certificate is valid for %d more days", result.Certificate.DaysUntilExpiry)
		}

		apimeta.SetStatusCondition(&cr.Status.Conditions, certCondition)

		if result.Certificate.Trusted != nil {
			trustCondition := metav1.Condition{
				Type:               "CertificateTrusted",
				ObservedGeneration: cr.Generation,
				LastTransitionTime: now,
			}
			if *result.Certificate.Trusted {
				trustCondition.Status = metav1.ConditionTrue
				trustCondition.Reason = "Trusted"
				trustCondition.Message = "Certificate chain verifies against the configured CA roots"
			} else {
				trustCondition.Status = metav1.ConditionFalse
				trustCondition.Reason = "Untrusted"
				trustCondition.Message = "Certificate chain does not verify against the configured CA roots"
				if result.Certificate.TrustError != "" {
					trustCondition.Message += ": " + result.Certificate.TrustError
				}
			}
			apimeta.SetStatusCondition(&cr.Status.Conditions, trustCondition)
		}
	}

	keyStrengthCondition := metav1.Condition{
		Type:               "CertificateKeyStrength",
		ObservedGeneration: cr.Generation,
		LastTransitionTime: now,
	}
	switch cr.Status.OverallKeyStrength {
	case string(tlscheck.KeyStrengthStrong):
		keyStrengthCondition.Status = metav1.ConditionTrue
		keyStrengthCondition.Reason = "Strong"
		keyStrengthCondition.Message = "Certificate public key and signature algorithm meet modern strength requirements"
	case string(tlscheck.KeyStrengthAcceptable):
		keyStrengthCondition.Status = metav1.ConditionTrue
		keyStrengthCondition.Reason = "Acceptable"
		keyStrengthCondition.Message = "Certificate key strength is acceptable (e.g. RSA 2048); not a compliance finding"
	case string(tlscheck.KeyStrengthWeak):
		keyStrengthCondition.Status = metav1.ConditionFalse
		keyStrengthCondition.Reason = "Weak"
		keyStrengthCondition.Message = "Certificate public key or signature algorithm is weak"
		if len(cr.Status.KeyStrengthReasons) > 0 {
			keyStrengthCondition.Message = strings.Join(cr.Status.KeyStrengthReasons, "; ")
		}
	default:
		keyStrengthCondition.Status = metav1.ConditionUnknown
		keyStrengthCondition.Reason = "Unknown"
		keyStrengthCondition.Message = "Certificate key strength could not be determined"
	}
	apimeta.SetStatusCondition(&cr.Status.Conditions, keyStrengthCondition)

	pqcCondition := metav1.Condition{
		Type:               "PQCCompliant",
		ObservedGeneration: cr.Generation,
		LastTransitionTime: now,
	}

	switch cr.Status.PQCReadiness {
	case securityv1alpha1.PQCReadinessPQCFull:
		pqcCondition.Status = metav1.ConditionTrue
		pqcCondition.Reason = "PQCFull"
		pqcCondition.Message = "Endpoint uses post-quantum key exchange" + pqGroupsSuffix(result) +
			" and a fully post-quantum certificate chain" + pureMLKEMNote(result)
	case securityv1alpha1.PQCReadinessPQCReady:
		pqcCondition.Status = metav1.ConditionTrue
		pqcCondition.Reason = "PQCReady"
		pqcCondition.Message = "Endpoint supports TLS 1.3 with ML-KEM key exchange" + pqGroupsSuffix(result) +
			"; certificate chain is not fully post-quantum" + pureMLKEMNote(result)
	case securityv1alpha1.PQCReadinessTLS13Capable:
		pqcCondition.Status = metav1.ConditionFalse
		pqcCondition.Reason = "TLS13Capable"
		if r.FIPSEnabled {
			pqcCondition.Message = "Endpoint supports TLS 1.3 but has not negotiated a post-quantum key exchange (FIPS mode active, ML-KEM unavailable)"
		} else {
			pqcCondition.Message = "Endpoint supports TLS 1.3 but has not negotiated a post-quantum key exchange"
		}
	case securityv1alpha1.PQCReadinessLegacyTLS:
		pqcCondition.Status = metav1.ConditionFalse
		pqcCondition.Reason = "LegacyTLS"
		pqcCondition.Message = "Endpoint only supports TLS 1.2 or older, no path to post-quantum cryptography"
	default:
		pqcCondition.Status = metav1.ConditionUnknown
		pqcCondition.Reason = "NoPQC"
		pqcCondition.Message = "No TLS detected on endpoint"
	}

	apimeta.SetStatusCondition(&cr.Status.Conditions, pqcCondition)

	if cr.Status.PQCPolicy == nil {
		apimeta.RemoveStatusCondition(&cr.Status.Conditions, pqcPolicyConditionType)
	} else {
		policyCondition := metav1.Condition{
			Type:               pqcPolicyConditionType,
			Status:             metav1.ConditionFalse,
			Reason:             cr.Status.PQCPolicy.Status,
			ObservedGeneration: cr.Generation,
			LastTransitionTime: now,
			Message:            strings.Join(cr.Status.PQCPolicy.Reasons, "; "),
		}
		if cr.Status.PQCPolicy.Status == string(pqcpolicy.StatusCompliant) {
			policyCondition.Status = metav1.ConditionTrue
			policyCondition.Message = "Endpoint meets the " + cr.Status.PQCPolicy.Policy + " post-quantum policy"
		}
		apimeta.SetStatusCondition(&cr.Status.Conditions, policyCondition)
	}

	if r.ProfileFetcher != nil {
		profileCondition := metav1.Condition{
			Type:               "TLSProfileCompliant",
			ObservedGeneration: cr.Generation,
			LastTransitionTime: now,
		}

		switch {
		case cr.Status.Exempt:
			profileCondition.Status = metav1.ConditionTrue
			profileCondition.Reason = "Exempt"
			profileCondition.Message = "Endpoint is exempt from TLS profile adherence by policy"
		default:
			allCompliant := true
			if r.Policy != nil && cr.Status.PolicyProfile != "" {
				if selected := profileResultFor(cr, cr.Status.PolicyProfile); selected != nil && !selected.Compliant {
					allCompliant = false
				}
			} else {
				if cr.Status.IngressProfileCompliance != nil && !cr.Status.IngressProfileCompliance.Compliant {
					allCompliant = false
				}
				if cr.Status.APIServerProfileCompliance != nil && !cr.Status.APIServerProfileCompliance.Compliant {
					allCompliant = false
				}
				if cr.Status.KubeletProfileCompliance != nil && !cr.Status.KubeletProfileCompliance.Compliant {
					allCompliant = false
				}
			}

			if allCompliant {
				profileCondition.Status = metav1.ConditionTrue
				profileCondition.Reason = "Compliant"
				profileCondition.Message = "Endpoint meets all OpenShift TLS security profile requirements"
			} else {
				profileCondition.Status = metav1.ConditionFalse
				profileCondition.Reason = "NonCompliant"
				profileCondition.Message = "Endpoint does not meet one or more OpenShift TLS security profile requirements"
			}
		}

		apimeta.SetStatusCondition(&cr.Status.Conditions, profileCondition)
	}
}

// emitComplianceEvents emits Kubernetes events for compliance changes
func (r *EndpointReconciler) emitComplianceEvents(cr *securityv1alpha1.TLSComplianceReport, oldStatus securityv1alpha1.ComplianceStatus, oldPQCReadiness securityv1alpha1.PQCReadiness, oldKeyStrength string, result *tlscheck.TLSCheckResult) {
	if r.Recorder == nil {
		return
	}

	if cr.Status.ComplianceStatus == securityv1alpha1.ComplianceStatusWarning {
		r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, EventReasonTLSWarning, EventActionScan,
			"Endpoint %s supports modern TLS but also allows legacy versions", hostPort(cr.Spec.Host, cr.Spec.Port))
	}

	if cr.Status.ComplianceStatus == securityv1alpha1.ComplianceStatusNonCompliant {
		r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, EventReasonTLSNonCompliant, EventActionScan,
			"Endpoint %s only supports legacy TLS versions (no TLS 1.2 or 1.3)", hostPort(cr.Spec.Host, cr.Spec.Port))
	}

	if complianceStatusChanged(oldStatus, cr.Status.ComplianceStatus) {
		r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, EventReasonComplianceChanged, EventActionScan,
			"Compliance status changed from %s to %s for %s", oldStatus, cr.Status.ComplianceStatus, hostPort(cr.Spec.Host, cr.Spec.Port))
	}

	if pqcReadinessChanged(oldPQCReadiness, cr.Status.PQCReadiness) {
		switch {
		case cr.Status.PQCReadiness == securityv1alpha1.PQCReadinessPQCFull:
			r.Recorder.Eventf(cr, nil, corev1.EventTypeNormal, EventReasonPQCFull, EventActionScan,
				"Endpoint %s is now fully post-quantum (ML-KEM key exchange + PQ certificate chain)", hostPort(cr.Spec.Host, cr.Spec.Port))
		case cr.Status.PQCReadiness == securityv1alpha1.PQCReadinessPQCReady && pqcReadinessImproved(oldPQCReadiness, cr.Status.PQCReadiness):
			r.Recorder.Eventf(cr, nil, corev1.EventTypeNormal, EventReasonPQCReady, EventActionScan,
				"Endpoint %s is now post-quantum ready (TLS 1.3 + ML-KEM)", hostPort(cr.Spec.Host, cr.Spec.Port))
		default:
			fipsSuffix := ""
			if r.FIPSEnabled && cr.Status.PQCReadiness == securityv1alpha1.PQCReadinessTLS13Capable {
				fipsSuffix = " (FIPS mode active, ML-KEM unavailable)"
			}
			r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, EventReasonPQCNotReady, EventActionScan,
				"PQC readiness changed from %s to %s for %s%s", oldPQCReadiness, cr.Status.PQCReadiness, hostPort(cr.Spec.Host, cr.Spec.Port), fipsSuffix)
		}
	}

	if keyStrengthChanged(oldKeyStrength, cr.Status.OverallKeyStrength) {
		if cr.Status.OverallKeyStrength == string(tlscheck.KeyStrengthWeak) {
			r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, EventReasonKeyStrengthWeak, EventActionScan,
				"Certificate key strength for %s is weak: %s", hostPort(cr.Spec.Host, cr.Spec.Port), strings.Join(cr.Status.KeyStrengthReasons, "; "))
		} else if oldKeyStrength == string(tlscheck.KeyStrengthWeak) {
			r.Recorder.Eventf(cr, nil, corev1.EventTypeNormal, EventReasonKeyStrengthRestored, EventActionScan,
				"Certificate key strength for %s improved to %s", hostPort(cr.Spec.Host, cr.Spec.Port), cr.Status.OverallKeyStrength)
		}
	}

	if result.Certificate != nil {
		if result.Certificate.IsExpired {
			r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, EventReasonCertificateExpired, EventActionScan,
				"TLS certificate has expired for %s", hostPort(cr.Spec.Host, cr.Spec.Port))
		} else if result.Certificate.DaysUntilExpiry <= r.CertExpiryDays {
			r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, EventReasonCertificateExpiring, EventActionScan,
				"TLS certificate for %s expires in %d days", hostPort(cr.Spec.Host, cr.Spec.Port), result.Certificate.DaysUntilExpiry)
		}
		if result.Certificate.Trusted != nil && !*result.Certificate.Trusted {
			detail := ""
			if result.Certificate.TrustError != "" {
				detail = ": " + result.Certificate.TrustError
			}
			r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, EventReasonCertificateUntrusted, EventActionScan,
				"TLS certificate chain for %s is not trusted%s", hostPort(cr.Spec.Host, cr.Spec.Port), detail)
		}
	}
}
