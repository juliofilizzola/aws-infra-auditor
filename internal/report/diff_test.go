package report

import (
	"reflect"
	"testing"

	"aws-infra-auditor/internal/finding"
)

func f(id string, s finding.Severity) finding.Finding {
	return finding.Finding{RuleID: id, Severity: s, Service: "sg", Region: "r", ResourceID: "x", Message: "m"}
}

// rep is a clean scan of region "r".
func rep(fs ...finding.Finding) finding.Report {
	return finding.Report{Regions: []string{"r"}, Findings: fs}
}

func TestDiff(t *testing.T) {
	a, b, c := f("A", finding.Low), f("B", finding.Low), f("C", finding.Low)
	d := Diff(rep(a, b), rep(b, c))
	if !reflect.DeepEqual(d.New, []finding.Finding{c}) || !reflect.DeepEqual(d.Resolved, []finding.Finding{a}) || d.Unchanged != 1 {
		t.Fatalf("got %+v", d)
	}
}

func TestDiff_SameKeyDifferentSeverity(t *testing.T) {
	d := Diff(rep(f("A", finding.Low)), rep(f("A", finding.High)))
	if len(d.New) != 0 || len(d.Resolved) != 0 || d.Unchanged != 1 {
		t.Fatalf("got %+v", d)
	}
}

func TestDiff_EmptyNonNilAndSorted(t *testing.T) {
	d := Diff(finding.Report{}, finding.Report{})
	if d.New == nil || d.Resolved == nil {
		t.Fatal("slices must be non-nil")
	}
	lo, hi, hi2 := f("L", finding.Low), f("H", finding.High), f("G", finding.High)
	d = Diff(rep(), rep(lo, hi, hi2))
	want := []finding.Finding{hi2, hi, lo}
	if !reflect.DeepEqual(d.New, want) {
		t.Fatalf("got %+v", d.New)
	}
}

func TestDiff_UncheckedIsNotResolvedNorNew(t *testing.T) {
	sg := f("SG-002", finding.High)
	bucket := finding.Finding{RuleID: "S3-001", Service: "s3", Region: "elsewhere", ResourceID: "b"}
	failed := func(scanner, region string) finding.Report {
		r := rep()
		r.Errors = []finding.ScanError{{Scanner: scanner, Region: region}}
		return r
	}
	for name, c := range map[string]struct {
		have       finding.Finding
		other      finding.Report
		unverified int
	}{
		"same scanner and region failed": {sg, failed("sg", "r"), 1},
		"region not scanned":             {sg, finding.Report{Regions: []string{"x"}}, 1},
		"other region failed":            {sg, failed("sg", "x"), 0},
		"other scanner failed":           {sg, failed("ebs", "r"), 0},
		"s3 is global: any error counts": {bucket, failed("s3", "r"), 1},
		"s3 ignores the region list":     {bucket, rep(), 0},
	} {
		if d := Diff(rep(c.have), c.other); d.Unverified != c.unverified || len(d.Resolved) != 1-c.unverified {
			t.Errorf("%s, resolved side: %+v", name, d)
		}
		if d := Diff(c.other, rep(c.have)); d.Unverified != c.unverified || len(d.New) != 1-c.unverified {
			t.Errorf("%s, new side: %+v", name, d)
		}
	}
}
