// Package engine runs scanners across regions and assembles the Report.
package engine

import (
	"context"
	"errors"
	"log"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"aws-infra-auditor/internal/finding"
	"aws-infra-auditor/internal/scanner"
)

type Options struct {
	AccountID   string
	Regions     []string
	HomeRegion  string // used by Global scanners
	Scanners    []scanner.Scanner
	Concurrency int              // default 4 when <= 0
	Now         func() time.Time // default time.Now
}

// safeScan turns a panic into an error: scanners run in their own goroutines,
// where a panic would end the whole process, API included.
func safeScan(ctx context.Context, s scanner.Scanner, region string) (res scanner.Result, err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("scanner %s panicked in %s: %v\n%s", s.Name(), region, p, debug.Stack())
			err = errors.New("internal error")
		}
	}()
	return s.Scan(ctx, region)
}

func Run(ctx context.Context, opts Options) finding.Report {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	rep := finding.Report{
		GeneratedAt: opts.Now().UTC(),
		AccountID:   opts.AccountID,
		Regions:     opts.Regions,
		Findings:    []finding.Finding{},
		Resources:   []finding.Resource{},
		Errors:      []finding.ScanError{},
	}

	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, opts.Concurrency)
	)
	run := func(s scanner.Scanner, region string) {
		defer wg.Done()
		sem <- struct{}{}
		defer func() { <-sem }()

		// A partial Result is kept even when err != nil; errors never cancel other jobs.
		res, err := safeScan(ctx, s, region)
		mu.Lock()
		defer mu.Unlock()
		rep.Findings = append(rep.Findings, res.Findings...)
		rep.Resources = append(rep.Resources, res.Resources...)
		if err != nil {
			rep.Errors = append(rep.Errors, finding.ScanError{Scanner: s.Name(), Region: region, Message: err.Error()})
		}
	}
	for _, s := range opts.Scanners {
		if s.Global() {
			wg.Add(1)
			go run(s, opts.HomeRegion)
			continue
		}
		for _, r := range opts.Regions {
			wg.Add(1)
			go run(s, r)
		}
	}
	wg.Wait()

	// Total order so report output is stable across runs.
	sort.Slice(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		return a.Key() < b.Key()
	})
	sort.Slice(rep.Resources, func(i, j int) bool {
		a, b := rep.Resources[i], rep.Resources[j]
		if a.Service != b.Service {
			return a.Service < b.Service
		}
		if a.Region != b.Region {
			return a.Region < b.Region
		}
		return a.ID < b.ID
	})
	sort.Slice(rep.Errors, func(i, j int) bool {
		a, b := rep.Errors[i], rep.Errors[j]
		if a.Scanner != b.Scanner {
			return a.Scanner < b.Scanner
		}
		return a.Region < b.Region
	})

	rep.Summary = map[string]int{"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
	for _, f := range rep.Findings {
		rep.Summary[f.Severity.String()]++
	}
	return rep
}
