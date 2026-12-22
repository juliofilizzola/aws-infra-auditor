package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aws-infra-auditor/internal/finding"
	"aws-infra-auditor/internal/report"
)

func writeReport(t *testing.T, name string, fs ...finding.Finding) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := report.WriteJSON(f, finding.Report{Findings: fs, Resources: []finding.Resource{}, Errors: []finding.ScanError{}}); err != nil {
		t.Fatal(err)
	}
	return p
}

func execute(args ...string) (string, int) {
	root := newRoot()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	code := run(root)
	return out.String(), code
}

func TestDiffCommand(t *testing.T) {
	a := finding.Finding{RuleID: "EBS-001", Severity: finding.Medium, Region: "r", ResourceID: "vol-old", Message: "m"}
	b := finding.Finding{RuleID: "S3-002", Severity: finding.Low, Region: "r", ResourceID: "bkt-new", Message: "m"}
	oldP, newP := writeReport(t, "o.json", a), writeReport(t, "n.json", b)

	out, code := execute("diff", oldP, newP)
	if code != 0 || !strings.Contains(out, "New=1 Resolved=1") || !strings.Contains(out, "bkt-new") || !strings.Contains(out, "vol-old") {
		t.Errorf("code %d out %q", code, out)
	}
	out, code = execute("diff", oldP, newP, "--format", "json")
	var d report.DiffResult
	if code != 0 || json.Unmarshal([]byte(out), &d) != nil || len(d.New) != 1 || len(d.Resolved) != 1 {
		t.Errorf("code %d out %q", code, out)
	}
}

func TestScanFlagsValidation(t *testing.T) {
	out, code := execute("scan", "--format", "xml")
	if code != 1 || !strings.Contains(out, "invalid format") || !strings.Contains(out, "Usage:") {
		t.Errorf("code %d out %q", code, out)
	}
}
