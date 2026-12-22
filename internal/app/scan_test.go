package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"aws-infra-auditor/internal/scanner"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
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

type fakeSTS struct{ err error }

func (f fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &sts.GetCallerIdentityOutput{Account: aws.String("123456789012")}, nil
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

	rep, jsonPath, err := scan(context.Background(), cfg, p, fakeSTS{}, ef, sf)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, ReportID(rep.GeneratedAt)+".json")
	if jsonPath != want || rep.AccountID != "123456789012" {
		t.Errorf("jsonPath %q account %q", jsonPath, rep.AccountID)
	}
	for _, f := range []string{want, strings.TrimSuffix(want, "json") + "html"} {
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
