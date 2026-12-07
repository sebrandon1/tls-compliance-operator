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
	"net"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/pqcpolicy"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
)

const topOffenderLimit = 5

// knownTLSVersions defines the deterministic order for TLS version counts.
var knownTLSVersions = []string{"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}

// SummaryOffender is one endpoint in a top-offenders list.
type SummaryOffender struct {
	Host      string
	Port      int32
	Namespace string
	Grade     string
	NotAfter  *time.Time
}

// knownStatuses defines the deterministic order for status output.
var knownStatuses = []securityv1alpha1.ComplianceStatus{
	securityv1alpha1.ComplianceStatusCompliant,
	securityv1alpha1.ComplianceStatusNonCompliant,
	securityv1alpha1.ComplianceStatusWarning,
	securityv1alpha1.ComplianceStatusUnreachable,
	securityv1alpha1.ComplianceStatusTimeout,
	securityv1alpha1.ComplianceStatusClosed,
	securityv1alpha1.ComplianceStatusFiltered,
	securityv1alpha1.ComplianceStatusLocalhostOnly,
	securityv1alpha1.ComplianceStatusNoTLS,
	securityv1alpha1.ComplianceStatusPlaintextHTTP,
	securityv1alpha1.ComplianceStatusMutualTLSRequired,
	securityv1alpha1.ComplianceStatusPending,
	securityv1alpha1.ComplianceStatusUnknown,
}

// knownPQCReadiness defines the deterministic order for PQC readiness output.
var knownPQCReadiness = securityv1alpha1.PQCReadinessLevels

// knownChainPQC defines the output order for certificate chain PQC counts.
var knownChainPQC = []string{
	string(tlscheck.ChainPQCFull), string(tlscheck.ChainPQCPartial), string(tlscheck.ChainPQCNone),
}

// tlsCapableStatuses defines which ComplianceStatus values represent endpoints
// that actively attempted or completed a TLS handshake.
var tlsCapableStatuses = map[securityv1alpha1.ComplianceStatus]bool{
	securityv1alpha1.ComplianceStatusCompliant:         true,
	securityv1alpha1.ComplianceStatusNonCompliant:      true,
	securityv1alpha1.ComplianceStatusWarning:           true,
	securityv1alpha1.ComplianceStatusMutualTLSRequired: true,
}

// knownSourceKinds defines the deterministic order for source kind output.
var knownSourceKinds = []securityv1alpha1.SourceKind{
	securityv1alpha1.SourceKindService,
	securityv1alpha1.SourceKindIngress,
	securityv1alpha1.SourceKindRoute,
	securityv1alpha1.SourceKindTarget,
	securityv1alpha1.SourceKindPod,
	securityv1alpha1.SourceKindHTTPRoute,
	securityv1alpha1.SourceKindTLSRoute,
	securityv1alpha1.SourceKindGRPCRoute,
	securityv1alpha1.SourceKindGateway,
}

// Summary holds aggregated statistics for a set of TLS compliance reports.
type Summary struct {
	Total                 int
	TLSCapable            int
	ByStatus              map[securityv1alpha1.ComplianceStatus]int
	BySourceKind          map[securityv1alpha1.SourceKind]int
	ByPQCReadiness        map[securityv1alpha1.PQCReadiness]int
	ByChainPQC            map[string]int
	PQCPolicy             string
	ByPQCPolicyStatus     map[string]int
	ByGrade               map[string]int
	ByKeyStrength         map[string]int
	KeyStrengthWeak       int
	WeakKeyPercent        float64
	FIPSDetected          bool
	TLSAdherence          string
	TLSProfileSource      string
	ForwardSecrecyCount   int
	MLKEMProbeCount       int
	CompliancePercent     float64
	ForwardSecrecyPercent float64
	PQCReadyPercent       float64
	CertExpired           int
	CertExpiring7d        int
	CertExpiring30d       int
	CertExpiring90d       int
	ByTLSVersion          map[string]int
	ByNamespace           map[string]int
	HostnameMatch         int
	HostnameMismatch      int
	HostnameUnknown       int
	CertTrusted           int
	CertUntrusted         int
	CertTrustUnknown      int
	WorstGrades           []SummaryOffender
	SoonestExpiry         []SummaryOffender
}

// ComputeSummary calculates summary statistics from a slice of reports.
// The now parameter is used for certificate expiry calculations.
func ComputeSummary(reports []securityv1alpha1.TLSComplianceReport, now time.Time) Summary {
	s := Summary{
		Total:             len(reports),
		ByStatus:          make(map[securityv1alpha1.ComplianceStatus]int),
		BySourceKind:      make(map[securityv1alpha1.SourceKind]int),
		ByPQCReadiness:    make(map[securityv1alpha1.PQCReadiness]int),
		ByChainPQC:        make(map[string]int),
		ByPQCPolicyStatus: make(map[string]int),
		ByGrade:           make(map[string]int),
		ByKeyStrength:     make(map[string]int),
		ByTLSVersion:      make(map[string]int),
		ByNamespace:       make(map[string]int),
	}

	var worst []SummaryOffender
	var soonest []SummaryOffender
	// pqcReady counts TLS-capable PQCReady/PQCFull endpoints for the percentage.
	pqcReady := 0

	for i := range reports {
		r := &reports[i]
		s.ByStatus[r.Status.ComplianceStatus]++
		// Reports whose latest check failed keep stale probe fields, so ratios
		// over TLSCapable must only count TLS-capable reports in the numerator.
		if tlsCapableStatuses[r.Status.ComplianceStatus] {
			s.TLSCapable++
			if r.Status.ForwardSecrecy {
				s.ForwardSecrecyCount++
			}
			if r.Status.MLKEMSupported {
				s.MLKEMProbeCount++
			}
			if r.Status.PQCReadiness == securityv1alpha1.PQCReadinessPQCReady ||
				r.Status.PQCReadiness == securityv1alpha1.PQCReadinessPQCFull {
				pqcReady++
			}
		}
		s.BySourceKind[r.Spec.SourceKind]++
		s.ByNamespace[r.Spec.SourceNamespace]++
		countTLSVersions(s.ByTLSVersion, r.Status.TLSVersions)
		if r.Status.FIPSDetected {
			s.FIPSDetected = true
		}
		if s.TLSAdherence == "" && r.Status.TLSAdherence != "" {
			s.TLSAdherence = r.Status.TLSAdherence
		}
		if s.TLSProfileSource == "" && r.Status.TLSProfileSource != "" {
			s.TLSProfileSource = r.Status.TLSProfileSource
		}
		if r.Status.PQCReadiness != "" {
			s.ByPQCReadiness[r.Status.PQCReadiness]++
		}
		if cert := r.Status.CertificateInfo; cert != nil && cert.ChainPQC != "" {
			s.ByChainPQC[cert.ChainPQC]++
		}
		if p := r.Status.PQCPolicy; p != nil {
			s.PQCPolicy = p.Policy
			s.ByPQCPolicyStatus[p.Status]++
		}
		if r.Status.OverallCipherGrade != "" {
			s.ByGrade[r.Status.OverallCipherGrade]++
			if gradeRank[r.Status.OverallCipherGrade] > gradeRank["A"] {
				worst = append(worst, offenderFromReport(r, r.Status.OverallCipherGrade, nil))
			}
		}
		if r.Status.OverallKeyStrength != "" {
			s.ByKeyStrength[r.Status.OverallKeyStrength]++
			if r.Status.OverallKeyStrength == string(tlscheck.KeyStrengthWeak) {
				s.KeyStrengthWeak++
			}
		}

		if r.Status.CertificateInfo != nil {
			countHostnameMatch(&s, r.Status.CertificateInfo.HostnameMatch)
			if r.Status.CertificateInfo.NotAfter != nil {
				expiry := r.Status.CertificateInfo.NotAfter.Time
				daysUntil := expiry.Sub(now).Hours() / 24

				switch {
				case daysUntil < 0:
					s.CertExpired++
				case daysUntil < 7:
					s.CertExpiring7d++
				case daysUntil < 30:
					s.CertExpiring30d++
				case daysUntil < 90:
					s.CertExpiring90d++
				}
				soonest = append(soonest, offenderFromReport(r, r.Status.OverallCipherGrade, &expiry))
			}
		}
		countCertTrust(&s, certTrustVerdict(r.Status.CertificateInfo))
	}

	s.WorstGrades = topWorstGrades(worst, topOffenderLimit)
	s.SoonestExpiry = topSoonestExpiry(soonest, topOffenderLimit)

	if s.TLSCapable > 0 {
		compliant := s.ByStatus[securityv1alpha1.ComplianceStatusCompliant]
		s.CompliancePercent = float64(compliant) / float64(s.TLSCapable) * 100
		s.ForwardSecrecyPercent = float64(s.ForwardSecrecyCount) / float64(s.TLSCapable) * 100
		// PQCFull endpoints also have a PQ key exchange, so they count as ready.
		s.PQCReadyPercent = float64(pqcReady) / float64(s.TLSCapable) * 100
	}

	graded := 0
	for _, count := range s.ByKeyStrength {
		graded += count
	}
	if graded > 0 {
		s.WeakKeyPercent = float64(s.KeyStrengthWeak) / float64(graded) * 100
	}

	return s
}

// errWriter wraps an io.Writer and captures the first write error.
type errWriter struct {
	w   io.Writer
	err error
}

func (ew *errWriter) printf(format string, args ...interface{}) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintf(ew.w, format, args...)
}

// WriteSummary writes a human-readable summary to the given writer.
func WriteSummary(w io.Writer, reports []securityv1alpha1.TLSComplianceReport) error {
	s := ComputeSummary(reports, time.Now())

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	ew := &errWriter{w: tw}

	ew.printf("TLS Compliance Summary\n")
	ew.printf("======================\n\n")
	ew.printf("Total Endpoints:\t%d\n", s.Total)
	ew.printf("TLS-Capable Endpoints:\t%d\n", s.TLSCapable)
	ew.printf("Compliance Rate:\t%.1f%%\n", s.CompliancePercent)
	if s.TLSCapable > 0 {
		ew.printf("Forward Secrecy:\t%d/%d (%.1f%%)\n", s.ForwardSecrecyCount, s.TLSCapable, s.ForwardSecrecyPercent)
	}
	ew.printf("\n")

	ew.printf("Status Breakdown\n")
	ew.printf("----------------\n")
	for _, status := range knownStatuses {
		count := s.ByStatus[status]
		if count > 0 {
			ew.printf("  %s:\t%d\n", status, count)
		}
	}

	ew.printf("\nSource Kind Breakdown\n")
	ew.printf("---------------------\n")
	for _, kind := range knownSourceKinds {
		count := s.BySourceKind[kind]
		if count > 0 {
			ew.printf("  %s:\t%d\n", kind, count)
		}
	}

	if len(s.ByGrade) > 0 {
		ew.printf("\nCipher Grade Distribution\n")
		ew.printf("-------------------------\n")
		for _, grade := range knownGrades {
			count := s.ByGrade[grade]
			if count > 0 {
				ew.printf("  %s:\t%d\n", grade, count)
			}
		}
	}

	if s.TLSAdherence != "" || s.TLSProfileSource != "" {
		ew.printf("\nTLS Security Profile\n")
		ew.printf("--------------------\n")
		if s.TLSProfileSource != "" {
			ew.printf("Profile Source:\t%s\n", s.TLSProfileSource)
		}
		if s.TLSAdherence != "" {
			ew.printf("TLS Adherence:\t%s\n", s.TLSAdherence)
		}
	}

	if len(s.ByPQCReadiness) > 0 {
		ew.printf("\nPost-Quantum Cryptography Readiness\n")
		ew.printf("------------------------------------\n")
		if s.FIPSDetected {
			ew.printf("FIPS Mode:\tActive -- ML-KEM key exchange unavailable\n")
		}
		ew.printf("PQC Ready Rate:\t%.1f%%\n", s.PQCReadyPercent)
		ew.printf("ML-KEM Supported (active probe):\t%d/%d\n", s.MLKEMProbeCount, s.TLSCapable)
		for _, readiness := range knownPQCReadiness {
			count := s.ByPQCReadiness[readiness]
			if count > 0 {
				ew.printf("  %s:\t%d\n", readiness, count)
			}
		}
		for _, chain := range knownChainPQC {
			if count := s.ByChainPQC[chain]; count > 0 {
				ew.printf("  PQ certificate chain %s:\t%d\n", chain, count)
			}
		}
	}

	if s.PQCPolicy != "" {
		title := fmt.Sprintf("PQC Policy (%s)", s.PQCPolicy)
		ew.printf("\n%s\n%s\n", title, strings.Repeat("-", len(title)))
		for _, status := range pqcpolicy.Statuses {
			ew.printf("  %s:\t%d\n", status, s.ByPQCPolicyStatus[string(status)])
		}
	}

	if len(s.ByKeyStrength) > 0 {
		ew.printf("\nCertificate Key Strength\n")
		ew.printf("------------------------\n")
		ew.printf("Weak Key Rate:\t%.1f%%\n", s.WeakKeyPercent)
		for _, strength := range tlscheck.KeyStrengthScale {
			count := s.ByKeyStrength[string(strength)]
			if count > 0 {
				ew.printf("  %s:\t%d\n", strength, count)
			}
		}
	}

	if s.CertExpired > 0 || s.CertExpiring7d > 0 || s.CertExpiring30d > 0 || s.CertExpiring90d > 0 {
		ew.printf("\nCertificate Expiry\n")
		ew.printf("------------------\n")
		if s.CertExpired > 0 {
			ew.printf("  Expired:\t%d\n", s.CertExpired)
		}
		if s.CertExpiring7d > 0 {
			ew.printf("  Expiring < 7 days:\t%d\n", s.CertExpiring7d)
		}
		if s.CertExpiring30d > 0 {
			ew.printf("  Expiring < 30 days:\t%d\n", s.CertExpiring30d)
		}
		if s.CertExpiring90d > 0 {
			ew.printf("  Expiring < 90 days:\t%d\n", s.CertExpiring90d)
		}
	}

	if hasTLSVersionCounts(s.ByTLSVersion) {
		ew.printf("\nTLS Version Support\n")
		ew.printf("-------------------\n")
		for _, label := range knownTLSVersions {
			count := s.ByTLSVersion[label]
			if count > 0 {
				ew.printf("  %s:\t%d\n", label, count)
			}
		}
	}

	if len(s.ByNamespace) > 0 {
		ew.printf("\nNamespace Breakdown\n")
		ew.printf("-------------------\n")
		for _, ns := range sortedNamespaceKeys(s.ByNamespace) {
			ew.printf("  %s:\t%d\n", namespaceLabel(ns), s.ByNamespace[ns])
		}
	}

	if s.HostnameMatch > 0 || s.HostnameMismatch > 0 || s.HostnameUnknown > 0 {
		ew.printf("\nHostname Match\n")
		ew.printf("--------------\n")
		if s.HostnameMatch > 0 {
			ew.printf("  Match:\t%d\n", s.HostnameMatch)
		}
		if s.HostnameMismatch > 0 {
			ew.printf("  Mismatch:\t%d\n", s.HostnameMismatch)
		}
		if s.HostnameUnknown > 0 {
			ew.printf("  Unknown:\t%d\n", s.HostnameUnknown)
		}
	}

	if s.CertTrusted > 0 || s.CertUntrusted > 0 || s.CertTrustUnknown > 0 {
		ew.printf("\nCertificate Chain Trust\n")
		ew.printf("----------------------\n")
		if s.CertTrusted > 0 {
			ew.printf("  Trusted:\t%d\n", s.CertTrusted)
		}
		if s.CertUntrusted > 0 {
			ew.printf("  Untrusted:\t%d\n", s.CertUntrusted)
		}
		if s.CertTrustUnknown > 0 {
			ew.printf("  Unknown:\t%d\n", s.CertTrustUnknown)
		}
	}

	if len(s.WorstGrades) > 0 || len(s.SoonestExpiry) > 0 {
		ew.printf("\nTop Offenders\n")
		ew.printf("-------------\n")
		if len(s.WorstGrades) > 0 {
			ew.printf("Worst cipher grades:\n")
			for _, o := range s.WorstGrades {
				ew.printf("  %s\t%s\t%s\n", o.Grade, offenderEndpoint(o), namespaceLabel(o.Namespace))
			}
		}
		if len(s.SoonestExpiry) > 0 {
			ew.printf("Soonest cert expiry:\n")
			for _, o := range s.SoonestExpiry {
				expiry := "-"
				if o.NotAfter != nil {
					expiry = o.NotAfter.Format("2006-01-02")
				}
				ew.printf("  %s\t%s\t%s\n", expiry, offenderEndpoint(o), namespaceLabel(o.Namespace))
			}
		}
	}

	if ew.err != nil {
		return ew.err
	}

	return tw.Flush()
}

func countTLSVersions(dst map[string]int, v securityv1alpha1.TLSVersionSupport) {
	if v.SSL30 {
		dst["SSL 3.0"]++
	}
	if v.TLS10 {
		dst["TLS 1.0"]++
	}
	if v.TLS11 {
		dst["TLS 1.1"]++
	}
	if v.TLS12 {
		dst["TLS 1.2"]++
	}
	if v.TLS13 {
		dst["TLS 1.3"]++
	}
}

func hasTLSVersionCounts(byVersion map[string]int) bool {
	for _, count := range byVersion {
		if count > 0 {
			return true
		}
	}
	return false
}

func countHostnameMatch(s *Summary, match *bool) {
	if match == nil {
		s.HostnameUnknown++
		return
	}
	if *match {
		s.HostnameMatch++
		return
	}
	s.HostnameMismatch++
}

// countCertTrust tallies the certificate chain verdict. A nil verdict means
// trust verification was not configured, so it is counted as unknown.
func countCertTrust(s *Summary, trusted *bool) {
	switch {
	case trusted == nil:
		s.CertTrustUnknown++
	case *trusted:
		s.CertTrusted++
	default:
		s.CertUntrusted++
	}
}

// certTrustVerdict returns the chain verdict, or nil when the report carries no
// certificate or no verdict.
func certTrustVerdict(cert *securityv1alpha1.CertificateInfo) *bool {
	if cert == nil {
		return nil
	}
	return cert.Trusted
}

func offenderFromReport(r *securityv1alpha1.TLSComplianceReport, grade string, notAfter *time.Time) SummaryOffender {
	return SummaryOffender{
		Host:      r.Spec.Host,
		Port:      r.Spec.Port,
		Namespace: r.Spec.SourceNamespace,
		Grade:     grade,
		NotAfter:  notAfter,
	}
}

func topWorstGrades(items []SummaryOffender, n int) []SummaryOffender {
	sort.SliceStable(items, func(i, j int) bool {
		ri, rj := gradeRank[items[i].Grade], gradeRank[items[j].Grade]
		if ri != rj {
			return ri > rj
		}
		return offenderEndpoint(items[i]) < offenderEndpoint(items[j])
	})
	return truncateOffenders(items, n)
}

func topSoonestExpiry(items []SummaryOffender, n int) []SummaryOffender {
	sort.SliceStable(items, func(i, j int) bool {
		ti, tj := distantFuture, distantFuture
		if items[i].NotAfter != nil {
			ti = *items[i].NotAfter
		}
		if items[j].NotAfter != nil {
			tj = *items[j].NotAfter
		}
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return offenderEndpoint(items[i]) < offenderEndpoint(items[j])
	})
	return truncateOffenders(items, n)
}

func truncateOffenders(items []SummaryOffender, n int) []SummaryOffender {
	if n <= 0 || len(items) <= n {
		return items
	}
	return items[:n]
}

func sortedNamespaceKeys(byNamespace map[string]int) []string {
	keys := make([]string, 0, len(byNamespace))
	for ns := range byNamespace {
		keys = append(keys, ns)
	}
	sort.Strings(keys)
	return keys
}

func offenderEndpoint(o SummaryOffender) string {
	return net.JoinHostPort(o.Host, strconv.Itoa(int(o.Port)))
}

func namespaceLabel(ns string) string {
	if ns == "" {
		return "(none)"
	}
	return ns
}
