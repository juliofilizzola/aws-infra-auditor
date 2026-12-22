package report

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"aws-infra-auditor/internal/finding"
)

func sample() finding.Report {
	return finding.Report{
		GeneratedAt: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC),
		AccountID:   "123456789012",
		Regions:     []string{"us-east-1"},
		Summary:     map[string]int{"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 1},
		Findings: []finding.Finding{{RuleID: "SG-002", Severity: finding.Critical, Service: "sg",
			Region: "us-east-1", ResourceID: "sg-1", Message: "open to the world"}},
		Resources: []finding.Resource{{Service: "sg", Type: "security-group", ID: "sg-1", Region: "us-east-1",
			Tags: map[string]string{"Owner": "me"}}},
		Errors: []finding.ScanError{},
	}
}

func TestJSONRoundTrip(t *testing.T) {
	r := sample()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	p := t.TempDir() + "/r.json"
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadJSON(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, r) {
		t.Fatalf("round trip mismatch:\n got %#v\nwant %#v", got, r)
	}
}

func TestHTMLContainsFindings(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"SG-002", "sg-1", "CRITICAL", "123456789012", "Resumo"} {
		if !strings.Contains(out, want) {
			t.Errorf("html missing %q", want)
		}
	}
}

func TestHTMLEscapesInput(t *testing.T) {
	r := sample()
	r.Findings[0].ResourceID = "<script>alert(1)</script>"
	var buf bytes.Buffer
	if err := WriteHTML(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "<script>") || !strings.Contains(out, "&lt;script&gt;") {
		t.Fatal("resource id not escaped")
	}
}

func TestHTMLNoFindings(t *testing.T) {
	r := sample()
	r.Findings = []finding.Finding{}
	var buf bytes.Buffer
	if err := WriteHTML(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Nenhum problema encontrado") {
		t.Fatal("missing empty message")
	}
}
