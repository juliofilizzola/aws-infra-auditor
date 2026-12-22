package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"aws-infra-auditor/internal/finding"
	"aws-infra-auditor/internal/report"
	"aws-infra-auditor/internal/scanner"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// emptyEC2 returns empty pages; only DescribeRegions has content.
type emptyEC2 struct{ regions []ec2types.Region }

func (e emptyEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{}, nil
}
func (e emptyEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return &ec2.DescribeSecurityGroupsOutput{}, nil
}
func (e emptyEC2) DescribeVolumes(context.Context, *ec2.DescribeVolumesInput, ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	return &ec2.DescribeVolumesOutput{}, nil
}
func (e emptyEC2) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	return &ec2.DescribeRegionsOutput{Regions: e.regions}, nil
}

type emptyS3 struct{}

func (emptyS3) GetAccountPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	return &s3control.GetPublicAccessBlockOutput{}, nil
}
func (emptyS3) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return &s3.ListBucketsOutput{}, nil
}
func (emptyS3) GetBucketLocation(context.Context, *s3.GetBucketLocationInput, ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	return &s3.GetBucketLocationOutput{}, nil
}
func (emptyS3) GetPublicAccessBlock(context.Context, *s3.GetPublicAccessBlockInput, ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	return &s3.GetPublicAccessBlockOutput{}, nil
}
func (emptyS3) GetBucketVersioning(context.Context, *s3.GetBucketVersioningInput, ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error) {
	return &s3.GetBucketVersioningOutput{}, nil
}
func (emptyS3) GetBucketTagging(context.Context, *s3.GetBucketTaggingInput, ...func(*s3.Options)) (*s3.GetBucketTaggingOutput, error) {
	return &s3.GetBucketTaggingOutput{}, nil
}

type fakeSTS struct {
	err    error
	userID string
}

func (f fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &sts.GetCallerIdentityOutput{Account: aws.String("123456789012"), UserId: aws.String(f.userID)}, nil
}

func TestResolveRegions(t *testing.T) {
	fake := emptyEC2{regions: []ec2types.Region{
		{RegionName: aws.String("us-east-1"), OptInStatus: aws.String("opt-in-not-required")},
		{RegionName: aws.String("af-south-1"), OptInStatus: aws.String("not-opted-in")},
		{RegionName: aws.String("eu-west-1"), OptInStatus: aws.String("opted-in")},
		{RegionName: aws.String("ap-east-1"), OptInStatus: aws.String("opted-in")},
	}}
	cases := []struct {
		flag, home string
		want       []string
	}{
		{"", "sa-east-1", []string{"sa-east-1"}},
		{"us-east-1, sa-east-1", "x", []string{"us-east-1", "sa-east-1"}},
		{"all", "x", []string{"ap-east-1", "eu-west-1", "us-east-1"}},
	}
	for _, c := range cases {
		got, err := ResolveRegions(context.Background(), c.flag, c.home, fake)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("flag %q: got %v, %v; want %v", c.flag, got, err, c.want)
		}
	}
	if _, err := ResolveRegions(context.Background(), "", "", fake); err == nil || !strings.Contains(err.Error(), "no region configured") {
		t.Errorf("want no-region error, got %v", err)
	}
}

func TestResolveRegionsAllEdgeCases(t *testing.T) {
	ctx := context.Background()
	// "all" with no home region must fail before any SDK call.
	if _, err := ResolveRegions(ctx, "all", "", emptyEC2{}); err == nil || !strings.Contains(err.Error(), "no region configured") {
		t.Errorf("want no-region error, got %v", err)
	}
	// zero usable regions is an error, not an empty scan.
	if _, err := ResolveRegions(ctx, "all", "us-east-1", emptyEC2{}); err == nil || !strings.Contains(err.Error(), "no regions") {
		t.Errorf("want no-regions error, got %v", err)
	}
	// case-insensitive.
	fake := emptyEC2{regions: []ec2types.Region{{RegionName: aws.String("us-east-1"), OptInStatus: aws.String("opt-in-not-required")}}}
	got, err := ResolveRegions(ctx, "ALL", "us-east-1", fake)
	if err != nil || !reflect.DeepEqual(got, []string{"us-east-1"}) {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestResolveRegionsEmptyExplicitList(t *testing.T) {
	// A flag with only commas/blanks must fail, with or without a home region.
	for _, flag := range []string{",", " , ", ",,"} {
		for _, home := range []string{"", "us-east-1"} {
			if _, err := ResolveRegions(context.Background(), flag, home, emptyEC2{}); err == nil || !strings.Contains(err.Error(), "no valid region") {
				t.Errorf("flag %q home %q: want no-valid-region error, got %v", flag, home, err)
			}
		}
	}
}

func TestSplitList(t *testing.T) {
	got := SplitList(" Owner, ,Environment,Owner ")
	if !reflect.DeepEqual(got, []string{"Owner", "Environment"}) {
		t.Errorf("got %v", got)
	}
}

func TestScanWritesFilesAndHandlesAuth(t *testing.T) {
	ef := func(string) scanner.EC2API { return emptyEC2{} }
	sf := func(string) scanner.S3API { return emptyS3{} }
	dir := filepath.Join(t.TempDir(), "nested", "out")
	cfg := aws.Config{Region: "us-east-1"}
	p := ScanParams{OutDir: dir, Formats: []string{"json", "html"}}

	rep, files, err := scan(context.Background(), cfg, p, fakeSTS{}, ef, sf)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, ReportID(rep.GeneratedAt)+".json")
	wantHTML := strings.TrimSuffix(want, "json") + "html"
	if !reflect.DeepEqual(files, []string{want, wantHTML}) || rep.AccountID != "123456789012" {
		t.Errorf("files %v account %q", files, rep.AccountID)
	}
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			t.Error(err)
		}
	}

	if _, _, err := scan(context.Background(), cfg, p, fakeSTS{err: errors.New("expired")}, ef, sf); err == nil || !strings.Contains(err.Error(), "credenciais ausentes ou expiradas") {
		t.Errorf("want credential error, got %v", err)
	}
	p.Formats = []string{"xml"}
	if _, _, err := scan(context.Background(), cfg, p, fakeSTS{}, ef, sf); err == nil {
		t.Error("want format error")
	}
	p.Formats = nil
	if _, _, err := scan(context.Background(), cfg, p, fakeSTS{}, ef, sf); err == nil {
		t.Error("want empty-format error")
	}
}

func TestReportID(t *testing.T) {
	if got := ReportID(time.Date(2026, 12, 22, 15, 30, 0, 0, time.UTC)); got != "report-20261222-153000" {
		t.Error(got)
	}
}

func TestScanRegionlessProfileUsesFirstRegionAsHome(t *testing.T) {
	var got []string
	ef := func(string) scanner.EC2API { return emptyEC2{} }
	sf := func(r string) scanner.S3API { got = append(got, r); return emptyS3{} }
	p := ScanParams{Regions: "us-east-1", OutDir: t.TempDir(), Formats: []string{"json"}}
	if _, _, err := scan(context.Background(), aws.Config{}, p, fakeSTS{}, ef, sf); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("S3 factory never called")
	}
	for _, r := range got {
		if r == "" {
			t.Fatalf("S3 client built with empty region: %v", got)
		}
	}
}

type memCache map[string]finding.Report

func (m memCache) Get(_ context.Context, k string) (finding.Report, bool) {
	r, ok := m[k]
	return r, ok
}
func (m memCache) Set(_ context.Context, k string, r finding.Report) { m[k] = r }

type deniedS3 struct{ emptyS3 }

func (deniedS3) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return nil, errors.New("denied")
}

func TestScanCache(t *testing.T) {
	ctx, cfg := context.Background(), aws.Config{Region: "us-east-1"}
	ef := func(string) scanner.EC2API { return emptyEC2{} }
	runs := 0
	sf := func(string) scanner.S3API { runs++; return emptyS3{} }
	c := memCache{}
	base := ScanParams{Regions: "us-east-1,sa-east-1", RequiredTags: []string{"A", "B"}, Formats: []string{"json"}, OutDir: t.TempDir(), Cache: c}
	do := func(p ScanParams, id fakeSTS) (finding.Report, []string) {
		t.Helper()
		rep, files, err := scan(ctx, cfg, p, id, ef, sf)
		if err != nil {
			t.Fatal(err)
		}
		return rep, files
	}
	first, _ := do(base, fakeSTS{userID: "AROA:s1"})
	if first.Cached {
		t.Fatal("first scan cannot be cached")
	}
	ran := runs

	p := base
	p.Regions, p.RequiredTags, p.Formats, p.OutDir = "sa-east-1,us-east-1", []string{"B", "A"}, []string{"html"}, t.TempDir()
	rep, files := do(p, fakeSTS{userID: "AROA:s2"})
	if !rep.Cached || runs != ran || !rep.GeneratedAt.Equal(first.GeneratedAt) || len(files) != 1 {
		t.Fatalf("want hit: cached=%v runs=%d/%d files=%v", rep.Cached, runs, ran, files)
	}
	if _, err := os.Stat(files[0]); err != nil {
		t.Error(err)
	}

	tags, regions := base, base
	tags.RequiredTags = []string{"A"}
	regions.Regions = "us-east-1"
	if r, _ := do(tags, fakeSTS{userID: "AROA:s1"}); r.Cached {
		t.Error("other tags hit")
	}
	if r, _ := do(regions, fakeSTS{userID: "AROA:s1"}); r.Cached {
		t.Error("other regions hit")
	}
	if r, _ := do(base, fakeSTS{userID: "AIDA2"}); r.Cached {
		t.Error("other principal hit")
	}
	if _, _, err := scan(ctx, cfg, base, fakeSTS{err: errors.New("expired")}, ef, sf); err == nil {
		t.Error("expired credentials must not be served from cache")
	}
}

func TestScanWithErrorsIsNotCached(t *testing.T) {
	c := memCache{}
	p := ScanParams{Formats: []string{"json"}, OutDir: t.TempDir(), Cache: c}
	rep, _, err := scan(context.Background(), aws.Config{Region: "us-east-1"}, p, fakeSTS{},
		func(string) scanner.EC2API { return emptyEC2{} }, func(string) scanner.S3API { return deniedS3{} })
	if err != nil || len(rep.Errors) == 0 || len(c) != 0 {
		t.Fatalf("err=%v errors=%v cached=%d", err, rep.Errors, len(c))
	}
}

func TestCachedReportIsNotRewritten(t *testing.T) {
	ef := func(string) scanner.EC2API { return emptyEC2{} }
	sf := func(string) scanner.S3API { return emptyS3{} }
	p := ScanParams{OutDir: t.TempDir(), Formats: []string{"json"}, Cache: memCache{}}
	cfg := aws.Config{Region: "us-east-1"}
	_, first, err := scan(context.Background(), cfg, p, fakeSTS{}, ef, sf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(first[0], 0o400); err != nil {
		t.Fatal(err)
	}
	rep, again, err := scan(context.Background(), cfg, p, fakeSTS{}, ef, sf)
	if err != nil || !rep.Cached || !reflect.DeepEqual(first, again) {
		t.Fatalf("err=%v cached=%v first=%v again=%v", err, rep.Cached, first, again)
	}
}

func TestWriteReportsNeverOverwrites(t *testing.T) {
	at := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	p := ScanParams{OutDir: t.TempDir(), Formats: []string{"json", "html"}}
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Go(func() {
			if _, _, err := writeReports(finding.Report{GeneratedAt: at, AccountID: fmt.Sprint(i)}, p); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	files, _ := filepath.Glob(filepath.Join(p.OutDir, "*.json"))
	accounts := map[string]bool{}
	for _, f := range files {
		r, err := report.ReadJSON(f)
		if err != nil || ReportID(r.GeneratedAt)+".json" != filepath.Base(f) {
			t.Errorf("%s: err=%v generated_at=%v", f, err, r.GeneratedAt)
		}
		accounts[r.AccountID] = true
	}
	if len(accounts) != 5 {
		t.Fatalf("reports lost, kept only %v", accounts)
	}
}

func TestScansInTheSameSecond(t *testing.T) {
	ef := func(string) scanner.EC2API { return emptyEC2{} }
	sf := func(string) scanner.S3API { return emptyS3{} }
	p := ScanParams{OutDir: t.TempDir(), Formats: []string{"json"}, Cache: memCache{}}
	ids := map[string]string{}
	for range 2 {
		for _, user := range []string{"A", "B", "C"} {
			rep, _, err := scan(context.Background(), aws.Config{Region: "us-east-1"}, p, fakeSTS{userID: user}, ef, sf)
			if err != nil {
				t.Fatal(err)
			}
			id := ReportID(rep.GeneratedAt)
			if owner, ok := ids[id]; ok && owner != user {
				t.Fatalf("%s used by %s and %s", id, owner, user)
			}
			ids[id] = user
		}
	}
	if len(ids) != 3 {
		t.Fatalf("want one report per user, got %v", ids)
	}
}
