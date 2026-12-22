package scanner

import (
	"context"
	"errors"
	"fmt"

	"aws-infra-auditor/internal/finding"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

type s3Scanner struct {
	factory S3Factory
	tags    []string
}

func NewS3Scanner(f S3Factory, requiredTags []string) Scanner {
	return &s3Scanner{factory: f, tags: requiredTags}
}

func (s *s3Scanner) Name() string { return "s3" }
func (s *s3Scanner) Global() bool { return true }

// Scan lists buckets via the home region, then audits each in its own region.
// A failing bucket is skipped and its error joined; the others are still audited.
func (s *s3Scanner) Scan(ctx context.Context, region string) (Result, error) {
	s.factory = onePerRegion(s.factory)
	var res Result
	var errs []error
	homeC := s.factory(region)
	p := s3.NewListBucketsPaginator(homeC, &s3.ListBucketsInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			return res, errors.Join(append(errs, err)...) // keep earlier per-bucket errors
		}
		for _, b := range out.Buckets {
			name := deref(b.Name)
			if err := s.scanBucket(ctx, homeC, name, &res); err != nil {
				errs = append(errs, fmt.Errorf("bucket %s: %w", name, err))
			}
		}
	}
	return res, errors.Join(errs...)
}

// scanBucket appends to res only when every call succeeded, so a failure never yields partial findings.
func (s *s3Scanner) scanBucket(ctx context.Context, home S3API, name string, res *Result) error {
	loc, err := home.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: &name})
	if err != nil {
		return err
	}
	region := bucketRegion(loc.LocationConstraint)
	c := s.factory(region)

	var fs []finding.Finding
	newF := func(rule string, sev finding.Severity, msg string) finding.Finding {
		return finding.Finding{RuleID: rule, Severity: sev, Service: "s3", Region: region, ResourceID: name, Message: msg}
	}

	pab, err := c.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: &name})
	switch {
	case apiCode(err) == "NoSuchPublicAccessBlockConfiguration":
		fs = append(fs, newF("S3-001", finding.High, "public access block is not configured"))
	case err != nil:
		return err
	case !fullyBlocked(pab.PublicAccessBlockConfiguration):
		fs = append(fs, newF("S3-001", finding.High, "public access block has one or more flags disabled"))
	}

	ver, err := c.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: &name})
	if err != nil {
		return err
	}
	if ver.Status != s3types.BucketVersioningStatusEnabled {
		fs = append(fs, newF("S3-002", finding.Low, "versioning is not enabled"))
	}

	tags := map[string]string{}
	tg, err := c.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{Bucket: &name})
	if err != nil && apiCode(err) != "NoSuchTagSet" {
		return err
	}
	if err == nil {
		for _, t := range tg.TagSet {
			tags[deref(t.Key)] = deref(t.Value)
		}
	}

	r := finding.Resource{Service: "s3", Type: "bucket", ID: name, Region: region, Tags: tags}
	res.Resources = append(res.Resources, r)
	res.Findings = append(res.Findings, fs...)
	if f := MissingTags(r, s.tags); f != nil {
		res.Findings = append(res.Findings, *f)
	}
	return nil
}

// bucketRegion maps GetBucketLocation's legacy values ("" and "EU") to real regions.
func bucketRegion(c s3types.BucketLocationConstraint) string {
	switch c {
	case "":
		return "us-east-1"
	case "EU":
		return "eu-west-1"
	}
	return string(c)
}

func fullyBlocked(c *s3types.PublicAccessBlockConfiguration) bool {
	on := func(b *bool) bool { return b != nil && *b }
	return c != nil && on(c.BlockPublicAcls) && on(c.IgnorePublicAcls) && on(c.BlockPublicPolicy) && on(c.RestrictPublicBuckets)
}

func apiCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

// onePerRegion reuses clients: each new S3 client opens its own connections.
// Not safe for concurrent use; Scan audits one bucket at a time.
func onePerRegion(f S3Factory) S3Factory {
	clients := map[string]S3API{}
	return func(region string) S3API {
		c, ok := clients[region]
		if !ok {
			c = f(region)
			clients[region] = c
		}
		return c
	}
}
