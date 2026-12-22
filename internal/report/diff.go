package report

import (
	"slices"
	"sort"

	"aws-infra-auditor/internal/finding"
)

type DiffResult struct {
	New        []finding.Finding `json:"new"`
	Resolved   []finding.Finding `json:"resolved"`
	Unchanged  int               `json:"unchanged"`
	Unverified int               `json:"unverified"`
}

// Diff compares findings by Key(), so a severity change alone is "unchanged".
func Diff(old, new finding.Report) DiffResult {
	oldM := map[string]finding.Finding{}
	for _, f := range old.Findings {
		oldM[f.Key()] = f
	}
	newM := map[string]finding.Finding{}
	for _, f := range new.Findings {
		newM[f.Key()] = f
	}
	d := DiffResult{New: []finding.Finding{}, Resolved: []finding.Finding{}}
	for k, f := range newM {
		if _, ok := oldM[k]; ok {
			d.Unchanged++
		} else if !checked(old, f) {
			d.Unverified++
		} else {
			d.New = append(d.New, f)
		}
	}
	for k, f := range oldM {
		if _, ok := newM[k]; ok {
			continue
		}
		if checked(new, f) {
			d.Resolved = append(d.Resolved, f)
		} else {
			d.Unverified++
		}
	}
	sortFindings(d.New)
	sortFindings(d.Resolved)
	return d
}

func checked(r finding.Report, f finding.Finding) bool {
	global := f.Service == "s3"
	for _, e := range r.Errors {
		if e.Scanner == f.Service && (global || e.Region == f.Region) {
			return false
		}
	}
	return global || slices.Contains(r.Regions, f.Region)
}

// Same order as the engine: severity desc, then Key().
func sortFindings(fs []finding.Finding) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity > fs[j].Severity
		}
		return fs[i].Key() < fs[j].Key()
	})
}
