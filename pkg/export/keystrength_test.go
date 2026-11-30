package export

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
)

func keyStrengthReports() []securityv1alpha1.TLSComplianceReport {
	return []securityv1alpha1.TLSComplianceReport{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "weak-443-abc"},
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host:            "weak.example",
				Port:            443,
				SourceKind:      securityv1alpha1.SourceKindService,
				SourceNamespace: "default",
				SourceName:      "weak",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus:   securityv1alpha1.ComplianceStatusCompliant,
				OverallCipherGrade: "A",
				OverallKeyStrength: "Weak",
				KeyStrengthReasons: []string{"RSA key is 1024 bits (2048+ required, 3072+ recommended)"},
				PQCReadiness:       securityv1alpha1.PQCReadinessPQCReady,
				ForwardSecrecy:     true,
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "ok-443-def"},
			Spec: securityv1alpha1.TLSComplianceReportSpec{
				Host:            "ok.example",
				Port:            443,
				SourceKind:      securityv1alpha1.SourceKindService,
				SourceNamespace: "default",
				SourceName:      "ok",
			},
			Status: securityv1alpha1.TLSComplianceReportStatus{
				ComplianceStatus:   securityv1alpha1.ComplianceStatusCompliant,
				OverallCipherGrade: "A",
				OverallKeyStrength: "Acceptable",
				PQCReadiness:       securityv1alpha1.PQCReadinessPQCReady,
				ForwardSecrecy:     true,
			},
		},
	}
}

func TestKeyStrengthJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, keyStrengthReports()); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var out []JSONReport
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("got %d reports, want 2", len(out))
	}
	if out[0].OverallKeyStrength != "Weak" {
		t.Errorf("overallKeyStrength = %q, want Weak", out[0].OverallKeyStrength)
	}
	if len(out[0].KeyStrengthReasons) != 1 {
		t.Errorf("keyStrengthReasons = %v, want one reason", out[0].KeyStrengthReasons)
	}
	if out[1].OverallKeyStrength != "Acceptable" {
		t.Errorf("overallKeyStrength = %q, want Acceptable", out[1].OverallKeyStrength)
	}
}

func TestKeyStrengthCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCSV(&buf, keyStrengthReports()); err != nil {
		t.Fatalf("WriteCSV: %v", err)
	}
	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("read csv: %v", err)
	}
	header := records[0]
	strengthIdx, reasonsIdx := -1, -1
	for i, h := range header {
		switch h {
		case "OverallKeyStrength":
			strengthIdx = i
		case "KeyStrengthReasons":
			reasonsIdx = i
		}
	}
	if strengthIdx < 0 || reasonsIdx < 0 {
		t.Fatalf("missing key strength columns in header: %v", header)
	}
	if got := records[1][strengthIdx]; got != "Weak" {
		t.Errorf("key strength = %q, want Weak", got)
	}
	if got := records[1][reasonsIdx]; !strings.Contains(got, "1024 bits") {
		t.Errorf("reasons = %q, want it to mention 1024 bits", got)
	}
}

func TestKeyStrengthMarkdown(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, keyStrengthReports()); err != nil {
		t.Fatalf("WriteMarkdown: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "KeyStrength") || !strings.Contains(out, "Weak") {
		t.Errorf("markdown missing key strength column/value:\n%s", out)
	}
}

func TestKeyStrengthHTML(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, keyStrengthReports()); err != nil {
		t.Fatalf("WriteHTML: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "KeyStrength") || !strings.Contains(out, "Weak") {
		t.Errorf("HTML missing key strength column/value")
	}
}

func TestKeyStrengthJUnit(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJUnit(&buf, keyStrengthReports()); err != nil {
		t.Fatalf("WriteJUnit: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, `name="keyStrength"`) || !strings.Contains(out, `value="Weak"`) {
		t.Errorf("JUnit missing keyStrength property:\n%s", out)
	}
}

func TestKeyStrengthSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, keyStrengthReports()); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}

	found := false
	for _, result := range log.Runs[0].Results {
		if result.RuleID == sarifRuleWeakKey {
			found = true
			if result.Level != "warning" {
				t.Errorf("weak-key level = %q, want warning", result.Level)
			}
		}
	}
	if !found {
		t.Fatal("expected a tls-weak-key SARIF result")
	}

	// RSA 2048 (Acceptable) must not produce a weak-key result.
	for _, result := range log.Runs[0].Results {
		if result.RuleID == sarifRuleWeakKey && strings.Contains(result.Locations[0].PhysicalLocation.ArtifactLocation.URI, "ok.example") {
			t.Errorf("Acceptable RSA-2048 endpoint was flagged as weak: %+v", result)
		}
	}
}

func TestComputeSummary_KeyStrength(t *testing.T) {
	s := ComputeSummary(keyStrengthReports(), time.Now())
	if s.ByKeyStrength["Weak"] != 1 {
		t.Errorf("ByKeyStrength[Weak] = %d, want 1", s.ByKeyStrength["Weak"])
	}
	if s.ByKeyStrength["Acceptable"] != 1 {
		t.Errorf("ByKeyStrength[Acceptable] = %d, want 1", s.ByKeyStrength["Acceptable"])
	}
	if s.KeyStrengthWeak != 1 {
		t.Errorf("KeyStrengthWeak = %d, want 1", s.KeyStrengthWeak)
	}
	if s.WeakKeyPercent != 50 {
		t.Errorf("WeakKeyPercent = %v, want 50", s.WeakKeyPercent)
	}
}

func TestWriteSummary_KeyStrengthBlock(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSummary(&buf, keyStrengthReports()); err != nil {
		t.Fatalf("WriteSummary: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "Certificate Key Strength") || !strings.Contains(out, "Weak Key Rate") {
		t.Errorf("summary missing key strength block:\n%s", out)
	}
}
