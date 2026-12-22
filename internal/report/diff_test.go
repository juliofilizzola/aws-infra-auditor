package report

import (
	"reflect"
	"testing"

	"aws-infra-auditor/internal/finding"
)

func f(id string, s finding.Severity) finding.Finding {
	return finding.Finding{RuleID: id, Severity: s, Service: "sg", Region: "r", ResourceID: "x", Message: "m"}
}

func TestDiff(t *testing.T) {
	a, b, c := f("A", finding.Low), f("B", finding.Low), f("C", finding.Low)
	d := Diff(finding.Report{Findings: []finding.Finding{a, b}}, finding.Report{Findings: []finding.Finding{b, c}})
	if !reflect.DeepEqual(d.New, []finding.Finding{c}) || !reflect.DeepEqual(d.Resolved, []finding.Finding{a}) || d.Unchanged != 1 {
		t.Fatalf("got %+v", d)
	}
}

func TestDiff_SameKeyDifferentSeverity(t *testing.T) {
	d := Diff(finding.Report{Findings: []finding.Finding{f("A", finding.Low)}},
		finding.Report{Findings: []finding.Finding{f("A", finding.High)}})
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
	d = Diff(finding.Report{}, finding.Report{Findings: []finding.Finding{lo, hi, hi2}})
	want := []finding.Finding{hi2, hi, lo}
	if !reflect.DeepEqual(d.New, want) {
		t.Fatalf("got %+v", d.New)
	}
}
