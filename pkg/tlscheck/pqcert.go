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

package tlscheck

import (
	"crypto/x509"
	"encoding/asn1"
)

// ChainPQC classifies how much of a presented certificate chain uses
// post-quantum signatures.
type ChainPQC string

const (
	// ChainPQCFull means the leaf key and every signature in the presented
	// chain use a post-quantum algorithm (ML-DSA or SLH-DSA).
	ChainPQCFull ChainPQC = "Full"
	// ChainPQCPartial means some, but not all, of the leaf key and chain
	// signatures are post-quantum (for example a classical leaf issued by an
	// ML-DSA intermediate).
	ChainPQCPartial ChainPQC = "Partial"
	// ChainPQCNone means the chain uses only classical algorithms.
	ChainPQCNone ChainPQC = "None"
)

// pqAlgorithm describes a post-quantum signature algorithm and its NIST
// security category (1, 3 and 5 match AES-128/192/256; ML-DSA-44 is 2).
type pqAlgorithm struct {
	name     string
	category int
}

// pqAlgorithmsByOID maps the FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA)
// algorithm OIDs, which serve as both public key and signature algorithm
// identifiers. Go's crypto/x509 parses ML-DSA but not SLH-DSA, so names are
// taken from the raw OIDs.
var pqAlgorithmsByOID = map[string]pqAlgorithm{
	"2.16.840.1.101.3.4.3.17": {"ML-DSA-44", 2},
	"2.16.840.1.101.3.4.3.18": {"ML-DSA-65", 3},
	"2.16.840.1.101.3.4.3.19": {"ML-DSA-87", 5},
	"2.16.840.1.101.3.4.3.20": {"SLH-DSA-SHA2-128s", 1},
	"2.16.840.1.101.3.4.3.21": {"SLH-DSA-SHA2-128f", 1},
	"2.16.840.1.101.3.4.3.22": {"SLH-DSA-SHA2-192s", 3},
	"2.16.840.1.101.3.4.3.23": {"SLH-DSA-SHA2-192f", 3},
	"2.16.840.1.101.3.4.3.24": {"SLH-DSA-SHA2-256s", 5},
	"2.16.840.1.101.3.4.3.25": {"SLH-DSA-SHA2-256f", 5},
	"2.16.840.1.101.3.4.3.26": {"SLH-DSA-SHAKE-128s", 1},
	"2.16.840.1.101.3.4.3.27": {"SLH-DSA-SHAKE-128f", 1},
	"2.16.840.1.101.3.4.3.28": {"SLH-DSA-SHAKE-192s", 3},
	"2.16.840.1.101.3.4.3.29": {"SLH-DSA-SHAKE-192f", 3},
	"2.16.840.1.101.3.4.3.30": {"SLH-DSA-SHAKE-256s", 5},
	"2.16.840.1.101.3.4.3.31": {"SLH-DSA-SHAKE-256f", 5},
}

// pqCategoryByName indexes pqAlgorithmsByOID by algorithm name.
var pqCategoryByName = func() map[string]int {
	m := make(map[string]int, len(pqAlgorithmsByOID))
	for _, alg := range pqAlgorithmsByOID {
		m[alg.name] = alg.category
	}
	return m
}()

// IsPQSignatureAlgorithm reports whether name is an ML-DSA or SLH-DSA
// parameter set, as reported in certificate public key or signature fields.
func IsPQSignatureAlgorithm(name string) bool {
	_, ok := pqCategoryByName[name]
	return ok
}

// algorithmIdentifier, subjectPublicKeyInfo and certificateOuter mirror just
// enough of RFC 5280 to read the algorithm OIDs.
type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type subjectPublicKeyInfo struct {
	Algorithm algorithmIdentifier
	PublicKey asn1.BitString
}

type certificateOuter struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm algorithmIdentifier
	SignatureValue     asn1.BitString
}

// pqNameFromSPKI returns the PQ algorithm name of a DER SubjectPublicKeyInfo,
// or "" when the key is not ML-DSA or SLH-DSA.
func pqNameFromSPKI(der []byte) string {
	var spki subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return ""
	}
	return pqAlgorithmsByOID[spki.Algorithm.Algorithm.String()].name
}

// pqNameFromCertificate returns the PQ name of a DER certificate's signature
// algorithm, or "" when the signature is not ML-DSA or SLH-DSA.
func pqNameFromCertificate(der []byte) string {
	var cert certificateOuter
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		return ""
	}
	return pqAlgorithmsByOID[cert.SignatureAlgorithm.Algorithm.String()].name
}

// publicKeyAlgorithmName names the certificate's public key algorithm,
// including the parameter set for ML-DSA and SLH-DSA (e.g. "ML-DSA-65").
func publicKeyAlgorithmName(cert *x509.Certificate) string {
	if name := pqNameFromSPKI(cert.RawSubjectPublicKeyInfo); name != "" {
		return name
	}
	return cert.PublicKeyAlgorithm.String()
}

// signatureAlgorithmName names the algorithm the issuer used to sign the
// certificate, including SLH-DSA, which crypto/x509 reports as unknown.
func signatureAlgorithmName(cert *x509.Certificate) string {
	if name := pqNameFromCertificate(cert.Raw); name != "" {
		return name
	}
	return cert.SignatureAlgorithm.String()
}

// analyzeChain classifies the presented chain (leaf first) and returns the
// signature algorithm of each certificate in order.
func analyzeChain(chain []*x509.Certificate) (ChainPQC, []string) {
	if len(chain) == 0 {
		return "", nil
	}
	sigAlgs := make([]string, len(chain))
	pqSigs := 0
	for i, cert := range chain {
		sigAlgs[i] = signatureAlgorithmName(cert)
		if IsPQSignatureAlgorithm(sigAlgs[i]) {
			pqSigs++
		}
	}
	leafKeyPQ := IsPQSignatureAlgorithm(publicKeyAlgorithmName(chain[0]))
	switch {
	case leafKeyPQ && pqSigs == len(chain):
		return ChainPQCFull, sigAlgs
	case leafKeyPQ || pqSigs > 0:
		return ChainPQCPartial, sigAlgs
	default:
		return ChainPQCNone, sigAlgs
	}
}

// parsePeerChain builds CertificateDetails for the leaf of a presented chain
// and records the chain's length and post-quantum classification.
func parsePeerChain(chain []*x509.Certificate, hostname string) *CertificateDetails {
	if len(chain) == 0 {
		return nil
	}
	details := ParseCertificate(chain[0], hostname)
	details.ChainLength = len(chain)
	details.ChainPQC, details.ChainSignatureAlgorithms = analyzeChain(chain)
	return details
}
