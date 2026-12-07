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
	"io"
	"net"
	"strconv"

	"github.com/sebrandon1/go-toolbox/cliout"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
)

// JSONReport is the structured representation of a single TLS compliance report,
// used by both JSON and YAML export (YAML is written with sigs.k8s.io/yaml,
// which honors the json tags).
type JSONReport struct {
	CRName                  string                            `json:"crName"`
	Host                    string                            `json:"host"`
	Port                    string                            `json:"port"`
	Source                  string                            `json:"source"`
	Namespace               string                            `json:"namespace"`
	Name                    string                            `json:"name"`
	Compliance              string                            `json:"compliance"`
	Grade                   string                            `json:"grade"`
	OverallKeyStrength      string                            `json:"overallKeyStrength,omitempty"`
	KeyStrengthReasons      []string                          `json:"keyStrengthReasons,omitempty"`
	ForwardSecrecy          bool                              `json:"forwardSecrecy"`
	ServerPrefersOwnCiphers *bool                             `json:"serverPrefersOwnCiphers,omitempty"`
	KeyExchangeTypes        map[string]string                 `json:"keyExchangeTypes,omitempty"`
	TLS13                   bool                              `json:"tls13"`
	TLS12                   bool                              `json:"tls12"`
	TLS11                   bool                              `json:"tls11"`
	TLS10                   bool                              `json:"tls10"`
	SSL30                   bool                              `json:"ssl30"`
	QuantumReady            bool                              `json:"quantumReady"`
	PQCReadiness            string                            `json:"pqcReadiness"`
	MLKEMSupported          bool                              `json:"mlkemSupported"`
	PQCKeyExchangeGroups    []string                          `json:"pqcKeyExchangeGroups,omitempty"`
	PQCPreferred            *bool                             `json:"pqcPreferred,omitempty"`
	ChainPQC                string                            `json:"chainPQC,omitempty"`
	ChainSignatureAlgs      []string                          `json:"chainSignatureAlgorithms,omitempty"`
	PQCPolicy               *securityv1alpha1.PQCPolicyResult `json:"pqcPolicy,omitempty"`
	CertExpiry              string                            `json:"certExpiry"`
	CertIssuer              string                            `json:"certIssuer"`
	PublicKeyAlgorithm      string                            `json:"publicKeyAlgorithm,omitempty"`
	PublicKeyBits           int                               `json:"publicKeyBits,omitempty"`
	SignatureAlgorithm      string                            `json:"signatureAlgorithm,omitempty"`
	ChainLength             int                               `json:"chainLength,omitempty"`
	CertSerial              string                            `json:"certSerial,omitempty"`
	CertFingerprint         string                            `json:"certFingerprint,omitempty"`
	Trusted                 *bool                             `json:"trusted,omitempty"`
	TrustError              string                            `json:"trustError,omitempty"`
	IPAddresses             []string                          `json:"ipAddresses,omitempty"`
	ALPNProtocols           map[string]string                 `json:"alpnProtocols,omitempty"`
	ScanDuration            string                            `json:"scanDuration,omitempty"`
	ListenAddresses         []string                          `json:"listenAddresses,omitempty"`
}

// ToJSONReports converts CRs to the flattened snapshot type used by JSON/YAML
// export and by snapshot diff.
func ToJSONReports(reports []securityv1alpha1.TLSComplianceReport) []JSONReport {
	out := make([]JSONReport, 0, len(reports))
	for i := range reports {
		out = append(out, reportToJSON(&reports[i]))
	}
	return out
}

// EndpointKey returns the host:port identity used to match endpoints across snapshots.
func (r *JSONReport) EndpointKey() string {
	return net.JoinHostPort(r.Host, r.Port)
}

// WriteJSON writes TLSComplianceReport items as pretty-printed JSON to the given writer.
func WriteJSON(w io.Writer, reports []securityv1alpha1.TLSComplianceReport) error {
	return cliout.PrintJSON(w, ToJSONReports(reports))
}

// WriteRawJSON writes the full TLSComplianceReport objects as pretty-printed JSON.
func WriteRawJSON(w io.Writer, reports []securityv1alpha1.TLSComplianceReport) error {
	return cliout.PrintJSON(w, withReportTypeMeta(reports))
}

func withReportTypeMeta(reports []securityv1alpha1.TLSComplianceReport) []securityv1alpha1.TLSComplianceReport {
	out := make([]securityv1alpha1.TLSComplianceReport, len(reports))
	copy(out, reports)
	gv := securityv1alpha1.GroupVersion.String()
	for i := range out {
		out[i].APIVersion = gv
		out[i].Kind = "TLSComplianceReport"
	}
	return out
}

func reportToJSON(r *securityv1alpha1.TLSComplianceReport) JSONReport {
	certExpiry, certIssuer := extractCertInfo(r)

	jr := JSONReport{
		CRName:                  r.Name,
		Host:                    r.Spec.Host,
		Port:                    strconv.Itoa(int(r.Spec.Port)),
		Source:                  string(r.Spec.SourceKind),
		Namespace:               r.Spec.SourceNamespace,
		Name:                    r.Spec.SourceName,
		Compliance:              string(r.Status.ComplianceStatus),
		Grade:                   r.Status.OverallCipherGrade,
		OverallKeyStrength:      r.Status.OverallKeyStrength,
		KeyStrengthReasons:      r.Status.KeyStrengthReasons,
		ForwardSecrecy:          r.Status.ForwardSecrecy,
		ServerPrefersOwnCiphers: r.Status.ServerPrefersOwnCiphers,
		KeyExchangeTypes:        r.Status.KeyExchangeTypes,
		TLS13:                   r.Status.TLSVersions.TLS13,
		TLS12:                   r.Status.TLSVersions.TLS12,
		TLS11:                   r.Status.TLSVersions.TLS11,
		TLS10:                   r.Status.TLSVersions.TLS10,
		SSL30:                   r.Status.TLSVersions.SSL30,
		QuantumReady:            r.Status.QuantumReady,
		PQCReadiness:            string(r.Status.PQCReadiness),
		MLKEMSupported:          r.Status.MLKEMSupported,
		PQCKeyExchangeGroups:    r.Status.PQCKeyExchangeGroups,
		PQCPreferred:            r.Status.PQCPreferred,
		PQCPolicy:               r.Status.PQCPolicy,
		CertExpiry:              certExpiry,
		CertIssuer:              certIssuer,
	}

	if r.Status.CertificateInfo != nil {
		jr.PublicKeyAlgorithm = r.Status.CertificateInfo.PublicKeyAlgorithm
		jr.PublicKeyBits = r.Status.CertificateInfo.PublicKeyBits
		jr.SignatureAlgorithm = r.Status.CertificateInfo.SignatureAlgorithm
		jr.ChainLength = r.Status.CertificateInfo.ChainLength
		jr.CertSerial = r.Status.CertificateInfo.SerialNumber
		jr.CertFingerprint = r.Status.CertificateInfo.Fingerprint
		jr.Trusted = r.Status.CertificateInfo.Trusted
		jr.TrustError = r.Status.CertificateInfo.TrustError
		jr.IPAddresses = r.Status.CertificateInfo.IPAddresses
		jr.ChainPQC = r.Status.CertificateInfo.ChainPQC
		jr.ChainSignatureAlgs = r.Status.CertificateInfo.ChainSignatureAlgorithms
	}

	jr.ALPNProtocols = r.Status.ALPNProtocols
	jr.ScanDuration = r.Status.ScanDuration
	jr.ListenAddresses = r.Status.ListenAddresses

	return jr
}
