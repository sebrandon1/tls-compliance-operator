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

package export

import (
	"fmt"
	"io"
	"sort"
	"strings"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/pqcpolicy"
)

// PQCPolicyGateResult is the outcome of evaluating the PQC policy gate over a
// set of reports. Skipped endpoints are counted so a gate run is never silent
// about what it did not evaluate.
type PQCPolicyGateResult struct {
	// Policy is the policy the reports were graded against, empty when no
	// report carries a result.
	Policy       string
	Compliant    int
	Transitional int
	NonCompliant int
	Skipped      int
	// NonCompliantReports names each failing endpoint as
	// "host:port (reason; reason)".
	NonCompliantReports []string
	// TransitionalReports names each transitional endpoint, same format.
	TransitionalReports []string
	// SkippedReports names each skipped endpoint as "host:port (reason)".
	SkippedReports []string
}

// Passed reports whether the gate allows a zero exit code. NonCompliant
// endpoints always fail. Transitional endpoints fail only when transitional
// grades are not allowed.
func (r *PQCPolicyGateResult) Passed(allowTransitional bool) bool {
	if r.NonCompliant > 0 {
		return false
	}
	return allowTransitional || r.Transitional == 0
}

// EvaluatePQCPolicyGate grades every report against the post-quantum policy
// recorded in its status.
//
// An endpoint is skipped when its ComplianceStatus is one of
// UnscannableStatuses: a handshake that never completed says nothing about
// policy compliance. A scannable report with no status.pqcPolicy counts as
// NonCompliant, because the gate asserts that every scannable endpoint was
// graded — a missing grade means the endpoint does not demonstrate compliance.
func EvaluatePQCPolicyGate(reports []securityv1alpha1.TLSComplianceReport) PQCPolicyGateResult {
	var result PQCPolicyGateResult

	for i := range reports {
		r := &reports[i]
		if result.Policy == "" && r.Status.PQCPolicy != nil {
			result.Policy = r.Status.PQCPolicy.Policy
		}
		verdict, detail := classifyPQCPolicy(r)
		switch verdict {
		case pqcPolicySkipped:
			result.Skipped++
			result.SkippedReports = append(result.SkippedReports, fmt.Sprintf("%s (%s)", endpointName(r), detail))
		case pqcPolicyCompliant:
			result.Compliant++
		case pqcPolicyTransitional:
			result.Transitional++
			result.TransitionalReports = append(result.TransitionalReports, fmt.Sprintf("%s (%s)", endpointName(r), detail))
		case pqcPolicyNonCompliant:
			result.NonCompliant++
			result.NonCompliantReports = append(result.NonCompliantReports, fmt.Sprintf("%s (%s)", endpointName(r), detail))
		}
	}

	sort.Strings(result.NonCompliantReports)
	sort.Strings(result.TransitionalReports)
	sort.Strings(result.SkippedReports)
	return result
}

// pqcPolicyVerdict classifies a report for the PQC policy gate.
type pqcPolicyVerdict int

const (
	pqcPolicyCompliant pqcPolicyVerdict = iota
	pqcPolicyTransitional
	pqcPolicyNonCompliant
	pqcPolicySkipped
)

// classifyPQCPolicy applies the gate's rules to one report. It is the single
// implementation of the gate, so the aggregate result, the printed gate report
// and the exit code can never disagree. The detail is empty for a compliant
// endpoint.
func classifyPQCPolicy(r *securityv1alpha1.TLSComplianceReport) (pqcPolicyVerdict, string) {
	if UnscannableStatuses[r.Status.ComplianceStatus] {
		return pqcPolicySkipped, string(r.Status.ComplianceStatus)
	}
	p := r.Status.PQCPolicy
	if p == nil {
		return pqcPolicyNonCompliant, "no policy result"
	}

	switch p.Status {
	case string(pqcpolicy.StatusCompliant):
		return pqcPolicyCompliant, ""
	case string(pqcpolicy.StatusTransitional):
		return pqcPolicyTransitional, policyDetail(p.Reasons)
	case string(pqcpolicy.StatusNonCompliant):
		return pqcPolicyNonCompliant, policyDetail(p.Reasons)
	default:
		status := p.Status
		if status == "" {
			status = "Unknown"
		}
		return pqcPolicyNonCompliant, status
	}
}

// policyDetail renders a policy's reasons for one line of gate output.
func policyDetail(reasons []string) string {
	if len(reasons) == 0 {
		return "no reasons given"
	}
	return strings.Join(reasons, "; ")
}

// WritePQCPolicyGate writes a human-readable PQC policy gate report: the
// counts and, when the gate fails, the endpoints responsible.
func WritePQCPolicyGate(w io.Writer, result *PQCPolicyGateResult, allowTransitional bool) error {
	ew := &errWriter{w: w}

	if result.Policy != "" {
		ew.printf("PQC Policy Gate (%s)\n", result.Policy)
	} else {
		ew.printf("PQC Policy Gate\n")
	}
	ew.printf("---------------\n")
	ew.printf("  Compliant:\t%d\n", result.Compliant)
	ew.printf("  Transitional:\t%d\n", result.Transitional)
	ew.printf("  Non-Compliant:\t%d\n", result.NonCompliant)
	ew.printf("  Skipped:\t%d\n", result.Skipped)
	if !allowTransitional {
		ew.printf("  Transitional endpoints count as failures (--allow-transitional=false)\n")
	}

	if len(result.NonCompliantReports) > 0 {
		ew.printf("\nNon-compliant endpoints:\n")
		for _, endpoint := range result.NonCompliantReports {
			ew.printf("  %s\n", endpoint)
		}
	}
	if !allowTransitional && len(result.TransitionalReports) > 0 {
		ew.printf("\nTransitional endpoints:\n")
		for _, endpoint := range result.TransitionalReports {
			ew.printf("  %s\n", endpoint)
		}
	}
	if len(result.SkippedReports) > 0 {
		ew.printf("\nSkipped (unscannable) endpoints:\n")
		for _, endpoint := range result.SkippedReports {
			ew.printf("  %s\n", endpoint)
		}
	}

	return ew.err
}
