// Package app orchestrates a scan; it is shared by the CLI and the HTTP server.
package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"aws-infra-auditor/internal/engine"
	"aws-infra-auditor/internal/finding"
	"aws-infra-auditor/internal/report"
	"aws-infra-auditor/internal/scanner"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type ScanParams struct {
	Regions      string // "", "r1,r2" or "all"
	RequiredTags []string
	Formats      []string // "json", "html"
	OutDir       string
	Concurrency  int
	Cache        Cache // nil disables caching
}

// Cache keeps recent reports; implementations handle their own failures as misses.
type Cache interface {
	Get(ctx context.Context, key string) (finding.Report, bool)
	Set(ctx context.Context, key string, r finding.Report)
}

// cacheKey covers everything that changes a scan's result, whatever the order of the lists.
func cacheKey(who *sts.GetCallerIdentityOutput, regions, tags []string) string {
	// UserId is "<principal>:<session>" for roles; the session may change on every run.
	principal, _, _ := strings.Cut(aws.ToString(who.UserId), ":")
	b, _ := json.Marshal([]any{aws.ToString(who.Account), principal,
		slices.Sorted(slices.Values(regions)), slices.Sorted(slices.Values(tags))})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// IdentityAPI is the only STS call we make.
type IdentityAPI interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

// ReportID names report files, e.g. "report-20261222-153000".
func ReportID(t time.Time) string { return "report-" + t.UTC().Format("20060102-150405") }

// Scan returns the written file paths in --format order (Task 12: the .json one, or ReportID).
// Scan authenticates, resolves regions, runs all scanners and writes the requested files.
func Scan(ctx context.Context, cfg aws.Config, p ScanParams) (finding.Report, []string, error) {
	regional := func(r string) aws.Config { c := cfg.Copy(); c.Region = r; return c }
	return scan(ctx, cfg, p, sts.NewFromConfig(cfg),
		func(r string) scanner.EC2API { return ec2.NewFromConfig(regional(r)) },
		func(r string) scanner.S3API { return s3.NewFromConfig(regional(r)) })
}

func scan(ctx context.Context, cfg aws.Config, p ScanParams, id IdentityAPI, ef scanner.EC2Factory, sf scanner.S3Factory) (finding.Report, []string, error) {
	var zero finding.Report
	if err := ValidateFormats(p.Formats); err != nil {
		return zero, nil, err
	}
	who, err := id.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return zero, nil, fmt.Errorf("credenciais ausentes ou expiradas: %w", err)
	}
	regions, err := ResolveRegions(ctx, p.Regions, cfg.Region, ef(cfg.Region))
	if err != nil {
		return zero, nil, err
	}
	key := cacheKey(who, regions, p.RequiredTags)
	if p.Cache != nil {
		if rep, ok := p.Cache.Get(ctx, key); ok {
			rep.Cached = true
			files, err := writeReports(rep, p)
			return rep, files, err
		}
	}
	// Global S3 needs a real home region even when the profile has none.
	home := cfg.Region
	if home == "" {
		home = regions[0]
	}
	rep := engine.Run(ctx, engine.Options{
		AccountID:  aws.ToString(who.Account),
		Regions:    regions,
		HomeRegion: home,
		Scanners: []scanner.Scanner{
			scanner.NewSGScanner(ef, p.RequiredTags),
			scanner.NewEBSScanner(ef, p.RequiredTags),
			scanner.NewEC2Scanner(ef, p.RequiredTags),
			scanner.NewS3Scanner(sf, p.RequiredTags),
		},
		Concurrency: p.Concurrency,
	})
	// A partial report would hide a fixed permission or a transient error for the whole TTL.
	if p.Cache != nil && len(rep.Errors) == 0 {
		p.Cache.Set(ctx, key, rep)
	}
	files, err := writeReports(rep, p)
	return rep, files, err
}

func ValidateFormats(fs []string) error {
	if len(fs) == 0 {
		return fmt.Errorf("no format given: use json and/or html")
	}
	for _, f := range fs {
		if f != "json" && f != "html" {
			return fmt.Errorf("invalid format %q: use json and/or html", f)
		}
	}
	return nil
}

func writeReports(rep finding.Report, p ScanParams) ([]string, error) {
	if err := os.MkdirAll(p.OutDir, 0o755); err != nil {
		return nil, err
	}
	var files []string
	for _, f := range p.Formats {
		path := filepath.Join(p.OutDir, ReportID(rep.GeneratedAt)+"."+f)
		out, err := os.Create(path)
		if err != nil {
			return nil, err
		}
		if f == "json" {
			err = report.WriteJSON(out, rep)
		} else {
			err = report.WriteHTML(out, rep)
		}
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, err
		}
		files = append(files, path)
	}
	return files, nil
}

// ResolveRegions turns the --regions flag into a clean region list.
func ResolveRegions(ctx context.Context, flag, home string, c scanner.EC2API) ([]string, error) {
	flag = strings.TrimSpace(flag)
	all := strings.EqualFold(flag, "all")
	if (flag == "" || all) && home == "" {
		return nil, fmt.Errorf("no region configured: use --regions or AWS_REGION")
	}
	switch {
	case flag == "":
		return []string{home}, nil
	case all:
		out, err := c.DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
		if err != nil {
			return nil, fmt.Errorf("listing regions: %w", err)
		}
		var rs []string
		for _, r := range out.Regions {
			if s := aws.ToString(r.OptInStatus); s == "opt-in-not-required" || s == "opted-in" {
				rs = append(rs, aws.ToString(r.RegionName))
			}
		}
		if len(rs) == 0 {
			return nil, fmt.Errorf("no regions available for this account")
		}
		sort.Strings(rs)
		return rs, nil
	}
	rs := SplitList(flag)
	if len(rs) == 0 {
		return nil, fmt.Errorf("no valid region in --regions %q", flag)
	}
	return rs, nil
}

// SplitList splits on commas, trims, drops empties and duplicates, keeping order.
func SplitList(s string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// AllFailed is true when every job errored and nothing was found or inventoried.
func AllFailed(r finding.Report) bool {
	return len(r.Errors) > 0 && len(r.Findings) == 0 && len(r.Resources) == 0
}
