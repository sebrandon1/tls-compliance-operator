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
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
)

// CSVHeader is the header row for CSV exports.
var CSVHeader = []string{
	"Host", "Port", "Source", "Namespace", "Name",
	"Compliance", "Grade", "ForwardSecrecy", "ServerPrefersOwnCiphers", "KeyExchange",
	"TLS1.3", "TLS1.2", "TLS1.1", "TLS1.0", "SSL3.0",
	"QuantumReady", "PQCReadiness", "MLKEMSupported",
	"CertExpiry", "CertIssuer",
	"PubKeyAlgorithm", "PubKeyBits", "SignatureAlgorithm", "ChainLength",
	"ALPNProtocols",
	"ScanDuration",
	"CertSerial", "CertFingerprint", "IPAddresses",
	"Trusted", "TrustError",
	"OverallKeyStrength", "KeyStrengthReasons",
	"PQCKeyExchangeGroups", "PQCPreferred", "ChainPQC",
	"PQCPolicy", "PQCPolicyStatus", "PQCPolicyReasons",
}

// WriteCSV writes TLSComplianceReport items as CSV to the given writer.
func WriteCSV(w io.Writer, reports []securityv1alpha1.TLSComplianceReport) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()

	if err := cw.Write(CSVHeader); err != nil {
		return fmt.Errorf("writing CSV header: %w", err)
	}

	for i := range reports {
		row := reportToCSVRow(&reports[i])
		if err := cw.Write(row); err != nil {
			return fmt.Errorf("writing CSV row: %w", err)
		}
	}

	return cw.Error()
}

// extractCertInfo returns the formatted expiry date and issuer from a report's certificate info.
func extractCertInfo(r *securityv1alpha1.TLSComplianceReport) (certExpiry, certIssuer string) {
	if r.Status.CertificateInfo != nil {
		if r.Status.CertificateInfo.NotAfter != nil {
			certExpiry = r.Status.CertificateInfo.NotAfter.Format("2006-01-02")
		}
		certIssuer = r.Status.CertificateInfo.Issuer
	}
	return
}

func formatKeyExchangeTypes(keTypes map[string]string) string {
	return formatUniqueMapValues(keTypes, true)
}

func formatALPNProtocols(alpn map[string]string) string {
	return formatUniqueMapValues(alpn, false)
}

// formatUniqueMapValues returns a compact, sorted, comma-joined string of
// unique values from a map[string]string. When splitCommas is true, each
// value is itself split on commas before deduplication (used for fields
// like KeyExchangeTypes where a single value can be "ECDHE,RSA").
func formatUniqueMapValues(m map[string]string, splitCommas bool) string {
	if len(m) == 0 {
		return ""
	}
	seen := make(map[string]bool)
	for _, v := range m {
		if splitCommas {
			for _, part := range strings.Split(v, ",") {
				seen[part] = true
			}
		} else {
			seen[v] = true
		}
	}
	unique := make([]string, 0, len(seen))
	for v := range seen {
		unique = append(unique, v)
	}
	sort.Strings(unique)
	return strings.Join(unique, ",")
}

func reportToCSVRow(r *securityv1alpha1.TLSComplianceReport) []string {
	certExpiry, certIssuer := extractCertInfo(r)

	pubKeyAlg, pubKeyBits, sigAlg, chainLen := "", "", "", ""
	serial, fingerprint, ipSANs := "", "", ""
	trusted, trustError := "", ""
	chainPQC := ""
	policy, policyStatus, policyReasons := "", "", []string(nil)
	if p := r.Status.PQCPolicy; p != nil {
		policy, policyStatus, policyReasons = p.Policy, p.Status, p.Reasons
	}
	if r.Status.CertificateInfo != nil {
		chainPQC = r.Status.CertificateInfo.ChainPQC
		pubKeyAlg = r.Status.CertificateInfo.PublicKeyAlgorithm
		if r.Status.CertificateInfo.PublicKeyBits > 0 {
			pubKeyBits = strconv.Itoa(r.Status.CertificateInfo.PublicKeyBits)
		}
		sigAlg = r.Status.CertificateInfo.SignatureAlgorithm
		if r.Status.CertificateInfo.ChainLength > 0 {
			chainLen = strconv.Itoa(r.Status.CertificateInfo.ChainLength)
		}
		serial = r.Status.CertificateInfo.SerialNumber
		fingerprint = r.Status.CertificateInfo.Fingerprint
		if len(r.Status.CertificateInfo.IPAddresses) > 0 {
			ipSANs = strings.Join(r.Status.CertificateInfo.IPAddresses, ",")
		}
		trusted = boolPointerString(r.Status.CertificateInfo.Trusted)
		trustError = r.Status.CertificateInfo.TrustError
	}

	return []string{
		r.Spec.Host,
		strconv.Itoa(int(r.Spec.Port)),
		string(r.Spec.SourceKind),
		r.Spec.SourceNamespace,
		r.Spec.SourceName,
		string(r.Status.ComplianceStatus),
		r.Status.OverallCipherGrade,
		strconv.FormatBool(r.Status.ForwardSecrecy),
		boolPointerString(r.Status.ServerPrefersOwnCiphers),
		formatKeyExchangeTypes(r.Status.KeyExchangeTypes),
		strconv.FormatBool(r.Status.TLSVersions.TLS13),
		strconv.FormatBool(r.Status.TLSVersions.TLS12),
		strconv.FormatBool(r.Status.TLSVersions.TLS11),
		strconv.FormatBool(r.Status.TLSVersions.TLS10),
		strconv.FormatBool(r.Status.TLSVersions.SSL30),
		strconv.FormatBool(r.Status.QuantumReady),
		string(r.Status.PQCReadiness),
		strconv.FormatBool(r.Status.MLKEMSupported),
		certExpiry,
		certIssuer,
		pubKeyAlg,
		pubKeyBits,
		sigAlg,
		chainLen,
		formatALPNProtocols(r.Status.ALPNProtocols),
		r.Status.ScanDuration,
		serial,
		fingerprint,
		ipSANs,
		trusted,
		trustError,
		r.Status.OverallKeyStrength,
		strings.Join(r.Status.KeyStrengthReasons, "; "),
		strings.Join(r.Status.PQCKeyExchangeGroups, ","),
		boolPointerString(r.Status.PQCPreferred),
		chainPQC,
		policy,
		policyStatus,
		strings.Join(policyReasons, "; "),
	}
}

func boolPointerString(value *bool) string {
	if value == nil {
		return ""
	}
	return strconv.FormatBool(*value)
}
