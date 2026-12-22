package scanner

import (
	"context"
	"errors"
	"strings"
	"testing"

	"aws-infra-auditor/internal/finding"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	s3ctypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/aws/smithy-go"
)

func apiErr(code string) error { return &smithy.GenericAPIError{Code: code, Message: code} }

func bucketsOut(next *string, names ...string) *s3.ListBucketsOutput {
	o := &s3.ListBucketsOutput{ContinuationToken: next}
	for _, n := range names {
		o.Buckets = append(o.Buckets, s3types.Bucket{Name: aws.String(n)})
	}
	return o
}

func fullPAB() *s3.GetPublicAccessBlockOutput {
	return &s3.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{
		BlockPublicAcls: aws.Bool(true), IgnorePublicAcls: aws.Bool(true),
		BlockPublicPolicy: aws.Bool(true), RestrictPublicBuckets: aws.Bool(true),
	}}
}

func enabledVer() *s3.GetBucketVersioningOutput {
	return &s3.GetBucketVersioningOutput{Status: s3types.BucketVersioningStatusEnabled}
}

// goodS3 returns a fake with one fully compliant bucket "b".
func goodS3() *fakeS3 {
	return &fakeS3{
		Buckets:    []*s3.ListBucketsOutput{bucketsOut(nil, "b")},
		PAB:        map[string]*s3.GetPublicAccessBlockOutput{"b": fullPAB()},
		Versioning: map[string]*s3.GetBucketVersioningOutput{"b": enabledVer()},
		Tagging: map[string]*s3.GetBucketTaggingOutput{"b": {TagSet: []s3types.Tag{
			{Key: aws.String("Owner"), Value: aws.String("x")},
		}}},
	}
}

// scanS3 runs the scanner and records the regions the factory was called with.
func scanS3(t *testing.T, f *fakeS3, tags []string) (Result, error, []string) {
	t.Helper()
	var regions []string
	s := NewS3Scanner(func(r string) S3API { regions = append(regions, r); return f }, "123456789012", tags)
	if s.Name() != "s3" || !s.Global() {
		t.Fatalf("name=%q global=%v", s.Name(), s.Global())
	}
	res, err := s.Scan(context.Background(), "us-east-1")
	return res, err, regions
}

func byRule(res Result, id string) []finding.Finding {
	var out []finding.Finding
	for _, f := range res.Findings {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestS3_Compliant(t *testing.T) {
	res, err, _ := scanS3(t, goodS3(), []string{"Owner"})
	if err != nil || len(res.Findings) != 0 || len(res.Resources) != 1 {
		t.Fatalf("err=%v findings=%v resources=%v", err, res.Findings, res.Resources)
	}
	r := res.Resources[0]
	if r.Service != "s3" || r.Type != "bucket" || r.ID != "b" || r.Region != "us-east-1" {
		t.Fatalf("resource = %+v", r)
	}
}

func TestS3_NoPublicAccessBlock(t *testing.T) {
	f := goodS3()
	f.PABErr = map[string]error{"b": apiErr("NoSuchPublicAccessBlockConfiguration")}
	res, err, _ := scanS3(t, f, nil)
	got := byRule(res, "S3-001")
	if err != nil || len(got) != 1 || got[0].Severity != finding.High {
		t.Fatalf("err=%v findings=%v", err, res.Findings)
	}
}

func TestS3_PartialPublicAccessBlock(t *testing.T) {
	f := goodS3()
	p := fullPAB()
	p.PublicAccessBlockConfiguration.RestrictPublicBuckets = aws.Bool(false)
	f.PAB["b"] = p
	res, err, _ := scanS3(t, f, nil)
	if got := byRule(res, "S3-001"); err != nil || len(got) != 1 {
		t.Fatalf("err=%v findings=%v", err, res.Findings)
	}
}

func TestS3_VersioningOff(t *testing.T) {
	for _, st := range []s3types.BucketVersioningStatus{"", s3types.BucketVersioningStatusSuspended} {
		f := goodS3()
		f.Versioning["b"] = &s3.GetBucketVersioningOutput{Status: st}
		res, err, _ := scanS3(t, f, nil)
		got := byRule(res, "S3-002")
		if err != nil || len(got) != 1 || got[0].Severity != finding.Low {
			t.Fatalf("status %q: err=%v findings=%v", st, err, res.Findings)
		}
	}
}

func TestS3_NoTagSet(t *testing.T) {
	f := goodS3()
	f.Tagging = nil
	f.TaggingErr = map[string]error{"b": apiErr("NoSuchTagSet")}
	res, err, _ := scanS3(t, f, []string{"Owner"})
	got := byRule(res, "TAG-001")
	if err != nil || len(got) != 1 || !strings.Contains(got[0].Message, "Owner") {
		t.Fatalf("err=%v findings=%v", err, res.Findings)
	}
}

func TestS3_BucketRegionResolution(t *testing.T) {
	f := goodS3()
	f.Buckets = []*s3.ListBucketsOutput{bucketsOut(nil, "a", "b", "c")}
	f.Location = map[string]*s3.GetBucketLocationOutput{
		"a": {LocationConstraint: ""},
		"b": {LocationConstraint: "EU"},
		"c": {LocationConstraint: "sa-east-1"},
	}
	res, err, regions := scanS3(t, f, []string{"Owner"})
	if err != nil {
		t.Fatal(err)
	}
	// Factory call 0 is the home region for ListBuckets, then one per bucket.
	if got := strings.Join(regions[1:], ","); got != "us-east-1,eu-west-1,sa-east-1" {
		t.Fatalf("factory regions = %v", regions)
	}
	want := map[string]string{"a": "us-east-1", "b": "eu-west-1", "c": "sa-east-1"}
	for _, r := range res.Resources {
		if r.Region != want[r.ID] {
			t.Errorf("resource %s region %s, want %s", r.ID, r.Region, want[r.ID])
		}
	}
	for _, fd := range res.Findings {
		if fd.Region != want[fd.ResourceID] {
			t.Errorf("finding %s region %s, want %s", fd.ResourceID, fd.Region, want[fd.ResourceID])
		}
	}
}

func TestS3_Pagination(t *testing.T) {
	f := goodS3()
	f.Buckets = []*s3.ListBucketsOutput{bucketsOut(aws.String("t"), "a"), bucketsOut(nil, "b")}
	res, err, _ := scanS3(t, f, nil)
	if err != nil || len(res.Resources) != 2 || f.BucketsCalls != 2 {
		t.Fatalf("err=%v resources=%d calls=%d", err, len(res.Resources), f.BucketsCalls)
	}
}

func TestS3_BucketAccessDenied(t *testing.T) {
	f := goodS3()
	f.Buckets = []*s3.ListBucketsOutput{bucketsOut(nil, "first", "second")}
	f.PABErr = map[string]error{"first": apiErr("AccessDenied")}
	res, err, _ := scanS3(t, f, nil)
	if err == nil || !strings.Contains(err.Error(), "first") {
		t.Fatalf("err = %v", err)
	}
	// "second" has no PAB config in the fake -> empty output -> S3-001 for it only.
	for _, fd := range res.Findings {
		if fd.ResourceID != "second" {
			t.Fatalf("unexpected finding for failed bucket: %+v", fd)
		}
	}
	if len(byRule(res, "S3-001")) != 1 {
		t.Fatalf("findings = %v", res.Findings)
	}
	for _, r := range res.Resources {
		if r.ID == "first" {
			t.Fatalf("failed bucket present in resources: %+v", r)
		}
	}
}

func TestS3_PaginationErrorKeepsBucketErrors(t *testing.T) {
	f := goodS3()
	f.Buckets = []*s3.ListBucketsOutput{bucketsOut(aws.String("t"), "bad"), bucketsOut(nil, "b")}
	f.PABErr = map[string]error{"bad": apiErr("AccessDenied")}
	f.BucketsErr, f.BucketsErrOnCall = errors.New("page2 boom"), 2
	_, err, _ := scanS3(t, f, nil)
	if err == nil || !strings.Contains(err.Error(), "bucket bad") || !strings.Contains(err.Error(), "page2 boom") {
		t.Fatalf("err = %v", err)
	}
}

func TestS3_ListBucketsFails(t *testing.T) {
	f := &fakeS3{BucketsErr: errors.New("boom")}
	res, err, _ := scanS3(t, f, nil)
	if err == nil || len(res.Findings) != 0 || len(res.Resources) != 0 {
		t.Fatalf("err=%v res=%+v", err, res)
	}
}

func TestS3_AccountPublicAccessBlock(t *testing.T) {
	on := aws.Bool(true)
	full := &s3ctypes.PublicAccessBlockConfiguration{BlockPublicAcls: on, IgnorePublicAcls: on, BlockPublicPolicy: on, RestrictPublicBuckets: on}
	onlyRestrict := &s3ctypes.PublicAccessBlockConfiguration{RestrictPublicBuckets: on}
	unset := apiErr("NoSuchPublicAccessBlockConfiguration")

	for name, c := range map[string]struct {
		bucketErr  error // nil: every flag on but RestrictPublicBuckets
		account    *s3ctypes.PublicAccessBlockConfiguration
		accountErr error
		want       string
	}{
		"account blocks everything": {unset, full, nil, ""},
		"bucket and account add up": {nil, onlyRestrict, nil, ""},
		"account blocks only part":  {unset, onlyRestrict, nil, "one or more flags disabled"},
		"nothing configured":        {unset, nil, unset, "not configured"},
	} {
		f := goodS3()
		f.PAB["b"].PublicAccessBlockConfiguration.RestrictPublicBuckets = aws.Bool(false)
		if c.bucketErr != nil {
			f.PABErr = map[string]error{"b": c.bucketErr}
		}
		f.AccountPAB, f.AccountPABErr = c.account, c.accountErr
		res, err, _ := scanS3(t, f, nil)
		got := ""
		for _, fd := range byRule(res, "S3-001") {
			got += fd.Message
		}
		if err != nil || (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: err=%v S3-001=%q want %q", name, err, got, c.want)
		}
	}

	// Without the permission the buckets are still audited, and the error is reported.
	f := goodS3()
	f.AccountPABErr = apiErr("AccessDenied")
	res, err, _ := scanS3(t, f, nil)
	if err == nil || !strings.Contains(err.Error(), "account public access block") || len(res.Resources) != 1 {
		t.Errorf("err=%v resources=%v", err, res.Resources)
	}
}
