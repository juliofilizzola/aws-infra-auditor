package engine

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aws-infra-auditor/internal/finding"
	"aws-infra-auditor/internal/scanner"
)

type fakeScanner struct {
	name   string
	global bool
	scan   func(region string) (scanner.Result, error)
	calls  atomic.Int32

	mu      sync.Mutex
	regions []string
}

func (f *fakeScanner) Name() string { return f.name }
func (f *fakeScanner) Global() bool { return f.global }
func (f *fakeScanner) Scan(_ context.Context, region string) (scanner.Result, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.regions = append(f.regions, region)
	f.mu.Unlock()
	if f.scan == nil {
		return scanner.Result{}, nil
	}
	return f.scan(region)
}

func fnd(rule string, sev finding.Severity, region, id string) finding.Finding {
	return finding.Finding{RuleID: rule, Severity: sev, Region: region, ResourceID: id, Message: "m"}
}

func TestRun_RegionalScannerRunsPerRegion(t *testing.T) {
	s := &fakeScanner{name: "sg"}
	Run(context.Background(), Options{Regions: []string{"us-east-1", "sa-east-1"}, Scanners: []scanner.Scanner{s}})
	if got := s.calls.Load(); got != 2 {
		t.Fatalf("calls = %d, want 2", got)
	}
}

func TestRun_GlobalScannerRunsOnce(t *testing.T) {
	s := &fakeScanner{name: "s3", global: true}
	Run(context.Background(), Options{Regions: []string{"us-east-1", "sa-east-1"}, HomeRegion: "us-east-1", Scanners: []scanner.Scanner{s}})
	if s.calls.Load() != 1 || s.regions[0] != "us-east-1" {
		t.Fatalf("calls=%d regions=%v", s.calls.Load(), s.regions)
	}
}

func TestRun_ErrorDoesNotStopOthers(t *testing.T) {
	s := &fakeScanner{name: "sg", scan: func(r string) (scanner.Result, error) {
		if r == "sa-east-1" {
			return scanner.Result{}, errors.New("AccessDenied")
		}
		return scanner.Result{Findings: []finding.Finding{fnd("SG-001", finding.High, r, "sg-1")}}, nil
	}}
	rep := Run(context.Background(), Options{Regions: []string{"us-east-1", "sa-east-1"}, Scanners: []scanner.Scanner{s}})
	if len(rep.Findings) != 1 || rep.Findings[0].Region != "us-east-1" {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	if len(rep.Errors) != 1 || rep.Errors[0].Scanner != "sg" || rep.Errors[0].Region != "sa-east-1" {
		t.Fatalf("errors = %+v", rep.Errors)
	}
}

func TestRun_PartialResultKeptWithError(t *testing.T) {
	s := &fakeScanner{name: "ec2", scan: func(r string) (scanner.Result, error) {
		return scanner.Result{Findings: []finding.Finding{fnd("TAG-001", finding.Low, r, "i-1")}}, errors.New("partial")
	}}
	rep := Run(context.Background(), Options{Regions: []string{"us-east-1"}, Scanners: []scanner.Scanner{s}})
	if len(rep.Findings) != 1 || len(rep.Errors) != 1 {
		t.Fatalf("findings=%d errors=%d", len(rep.Findings), len(rep.Errors))
	}
}

func TestRun_SummaryAndOrder(t *testing.T) {
	s := &fakeScanner{name: "sg", scan: func(r string) (scanner.Result, error) {
		return scanner.Result{Findings: []finding.Finding{
			fnd("TAG-001", finding.Low, r, "b"),
			fnd("SG-001", finding.High, r, "z"),
			fnd("SG-002", finding.Critical, r, "a"),
			fnd("SG-001", finding.High, r, "a"),
		}}, nil
	}}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rep := Run(context.Background(), Options{AccountID: "123", Regions: []string{"us-east-1"}, Scanners: []scanner.Scanner{s}, Now: func() time.Time { return now }})
	want := []string{"SG-002|us-east-1|a|m", "SG-001|us-east-1|a|m", "SG-001|us-east-1|z|m", "TAG-001|us-east-1|b|m"}
	for i, f := range rep.Findings {
		if f.Key() != want[i] {
			t.Fatalf("pos %d = %s, want %s", i, f.Key(), want[i])
		}
	}
	if rep.Summary["HIGH"] != 2 || rep.Summary["CRITICAL"] != 1 || rep.Summary["LOW"] != 1 || rep.Summary["MEDIUM"] != 0 {
		t.Fatalf("summary = %v", rep.Summary)
	}
	if rep.AccountID != "123" || !rep.GeneratedAt.Equal(now) {
		t.Fatalf("meta = %+v", rep)
	}
}

func TestRun_EmptyReportHasNonNilSlices(t *testing.T) {
	rep := Run(context.Background(), Options{})
	if rep.Findings == nil || rep.Resources == nil || rep.Errors == nil {
		t.Fatal("nil slice in report")
	}
	for _, k := range []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"} {
		if v, ok := rep.Summary[k]; !ok || v != 0 {
			t.Fatalf("summary[%s] = %d, %v", k, v, ok)
		}
	}
}

func TestRun_ConcurrencyLimit(t *testing.T) {
	var cur, peak atomic.Int32
	s := &fakeScanner{name: "sg", scan: func(string) (scanner.Result, error) {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		cur.Add(-1)
		return scanner.Result{}, nil
	}}
	Run(context.Background(), Options{Regions: []string{"a", "b", "c", "d", "e", "f"}, Scanners: []scanner.Scanner{s}, Concurrency: 2})
	if p := peak.Load(); p > 2 || p < 1 {
		t.Fatalf("peak = %d, want <= 2", p)
	}
}

func TestRun_PanicBecomesScanError(t *testing.T) {
	bad := &fakeScanner{name: "sg", scan: func(string) (scanner.Result, error) { panic("bug") }}
	good := &fakeScanner{name: "ebs", scan: func(r string) (scanner.Result, error) {
		return scanner.Result{Findings: []finding.Finding{fnd("EBS-001", finding.Medium, r, "vol-1")}}, nil
	}}
	rep := Run(context.Background(), Options{Regions: []string{"us-east-1"}, Scanners: []scanner.Scanner{bad, good}})
	if len(rep.Findings) != 1 || len(rep.Errors) != 1 || rep.Errors[0].Scanner != "sg" {
		t.Fatalf("findings=%+v errors=%+v", rep.Findings, rep.Errors)
	}
}
