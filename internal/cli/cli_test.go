package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"context"

	"aws-infra-auditor/internal/app"
	"aws-infra-auditor/internal/finding"

	"aws-infra-auditor/internal/report"
	"github.com/alicebob/miniredis/v2"
	"github.com/aws/aws-sdk-go-v2/aws"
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

func TestScanEmptyFormatIsUsageError(t *testing.T) {
	out, code := execute("scan", "--format", "")
	if code != 1 || !strings.Contains(out, "Usage:") {
		t.Errorf("code %d out %q", code, out)
	}
}

func stubScan(t *testing.T, rep finding.Report, files []string) {
	t.Helper()
	old := scanFn
	scanFn = func(context.Context, aws.Config, app.ScanParams) (finding.Report, []string, error) {
		return rep, files, nil
	}
	t.Cleanup(func() { scanFn = old })
}

func TestScanAllFailedExitsOne(t *testing.T) {
	stubScan(t, finding.Report{Errors: []finding.ScanError{{Scanner: "sg", Region: "r", Message: "denied"}}}, nil)
	out, code := execute("scan")
	if code != 1 || !strings.Contains(out, "every scan job failed") || strings.Contains(out, "Usage:") {
		t.Errorf("code %d out %q", code, out)
	}
}

func TestScanPrintsAllFilePaths(t *testing.T) {
	stubScan(t, finding.Report{Summary: map[string]int{}}, []string{"/o/r.json", "/o/r.html"})
	out, code := execute("scan", "--format", "json,html")
	if code != 0 || !strings.Contains(out, "/o/r.json") || !strings.Contains(out, "/o/r.html") {
		t.Errorf("code %d out %q", code, out)
	}
}

func TestScanClearCache(t *testing.T) {
	m := miniredis.RunT(t)
	t.Setenv("REDIS_URL", "redis://"+m.Addr())
	stubScan(t, finding.Report{Cached: true}, nil)
	m.Set("auditor:cli:x", "{}")
	m.Set("auditor:web:x", "{}")
	if out, code := execute("scan"); code != 0 || !m.Exists("auditor:cli:x") || !strings.Contains(out, "from cache") {
		t.Errorf("plain scan: code %d out %q", code, out)
	}
	if out, code := execute("scan", "--clear-cache"); code != 0 || m.Exists("auditor:cli:x") || !m.Exists("auditor:web:x") {
		t.Errorf("clear: code %d out %q keys %v", code, out, m.Keys())
	}
}

func TestScanClearCacheNeedsRedis(t *testing.T) {
	t.Setenv("REDIS_URL", "")
	stubScan(t, finding.Report{}, nil)
	if out, code := execute("scan", "--clear-cache"); code != 1 || !strings.Contains(out, "REDIS_URL") {
		t.Errorf("code %d out %q", code, out)
	}
	if out, code := execute("scan"); code != 0 {
		t.Errorf("scan without redis: code %d out %q", code, out)
	}
}

// Both commands must hand their own cache scope to the scan.
func TestCommandsUseTheirCacheScope(t *testing.T) {
	m := miniredis.RunT(t)
	t.Setenv("REDIS_URL", "redis://"+m.Addr())
	old := scanFn
	t.Cleanup(func() { scanFn = old })
	scanFn = func(ctx context.Context, _ aws.Config, p app.ScanParams) (finding.Report, []string, error) {
		if p.Cache == nil {
			t.Error("scan got no cache")
		} else {
			p.Cache.Set(ctx, "k", finding.Report{})
		}
		return finding.Report{}, nil, nil
	}
	if out, code := execute("scan"); code != 0 || !m.Exists("auditor:cli:k") {
		t.Errorf("cli: code %d out %q keys %v", code, out, m.Keys())
	}
	m.FlushAll()
	run, err := apiScan(aws.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := run(context.Background(), app.ScanParams{}); err != nil || !m.Exists("auditor:web:k") {
		t.Errorf("api: err %v keys %v", err, m.Keys())
	}
}
