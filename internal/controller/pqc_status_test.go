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
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/tlscheck"
)

func TestApplyCheckResult_PQGroupFields(t *testing.T) {
	ctx := context.Background()
	scheme := newTestScheme()
	crName := "test-pq-groups"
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
		SupportedPQGroups: []string{"SecP384r1MLKEM1024", "MLKEM1024"},
		PQPreferred:       new(true),
	}, nil)

	var got securityv1alpha1.TLSComplianceReport
	if err := cl.Get(ctx, types.NamespacedName{Name: crName}, &got); err != nil {
		t.Fatalf("get report: %v", err)
	}
	if !slices.Equal(got.Status.PQCKeyExchangeGroups, []string{"SecP384r1MLKEM1024", "MLKEM1024"}) {
		t.Errorf("PQCKeyExchangeGroups = %v", got.Status.PQCKeyExchangeGroups)
	}
	if got.Status.PQCPreferred == nil || !*got.Status.PQCPreferred {
		t.Errorf("PQCPreferred = %v, want true", got.Status.PQCPreferred)
	}
	if got.Status.PQCReadiness != securityv1alpha1.PQCReadinessPQCReady {
		t.Errorf("PQCReadiness = %s, want PQCReady", got.Status.PQCReadiness)
	}

	// A later scan without PQ support clears both fields.
	r.applyCheckResult(ctx, crName, "example.com", 443, &tlscheck.TLSCheckResult{
		SupportsTLS13:    true,
		NegotiatedCurves: map[string]string{"TLS 1.3": "X25519"},
	}, nil)
	if err := cl.Get(ctx, types.NamespacedName{Name: crName}, &got); err != nil {
		t.Fatalf("get report: %v", err)
	}
	if len(got.Status.PQCKeyExchangeGroups) != 0 || got.Status.PQCPreferred != nil {
		t.Errorf("expected PQ fields cleared, got groups=%v preferred=%v",
			got.Status.PQCKeyExchangeGroups, got.Status.PQCPreferred)
	}
}

func TestApplyCheckResult_PQCertificateFields(t *testing.T) {
	ctx := context.Background()
	scheme := newTestScheme()
	crName := "test-pq-cert"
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
		SupportsTLS13: true,
		Certificate: &tlscheck.CertificateDetails{
			PublicKeyAlgorithm:       "ML-DSA-87",
			SignatureAlgorithm:       "ML-DSA-87",
			ChainLength:              2,
			ChainPQC:                 tlscheck.ChainPQCFull,
			ChainSignatureAlgorithms: []string{"ML-DSA-87", "ML-DSA-87"},
		},
	}, nil)

	var got securityv1alpha1.TLSComplianceReport
	if err := cl.Get(ctx, types.NamespacedName{Name: crName}, &got); err != nil {
		t.Fatalf("get report: %v", err)
	}
	info := got.Status.CertificateInfo
	if info == nil {
		t.Fatal("expected CertificateInfo")
	}
	if info.ChainPQC != "Full" {
		t.Errorf("ChainPQC = %q, want Full", info.ChainPQC)
	}
	if !slices.Equal(info.ChainSignatureAlgorithms, []string{"ML-DSA-87", "ML-DSA-87"}) {
		t.Errorf("ChainSignatureAlgorithms = %v", info.ChainSignatureAlgorithms)
	}
	if got.Status.OverallKeyStrength != string(tlscheck.KeyStrengthStrong) {
		t.Errorf("OverallKeyStrength = %q, want Strong", got.Status.OverallKeyStrength)
	}
}
