package scanner

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	s3ctypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
)

// page returns queued[*i] and advances; the last page repeats if the queue is exhausted.
func page[T any](queued []*T, i *int) *T {
	if len(queued) == 0 {
		return new(T)
	}
	p := queued[*i]
	if *i < len(queued)-1 {
		*i++
	}
	return p
}

// fakeEC2 returns queued pages in order per method; set err to fail a method.
// Tests assert paging via the *Calls counters.
type fakeEC2 struct {
	Instances []*ec2.DescribeInstancesOutput
	SGs       []*ec2.DescribeSecurityGroupsOutput
	Vols      []*ec2.DescribeVolumesOutput
	Regions   []*ec2.DescribeRegionsOutput

	InstancesErr, SGsErr, VolsErr, RegionsErr error

	InstancesCalls, SGsCalls, VolsCalls, RegionsCalls int
	i, s, v, r                                        int
}

func (f *fakeEC2) DescribeInstances(_ context.Context, _ *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	f.InstancesCalls++
	if f.InstancesErr != nil {
		return nil, f.InstancesErr
	}
	return page(f.Instances, &f.i), nil
}

func (f *fakeEC2) DescribeSecurityGroups(_ context.Context, _ *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	f.SGsCalls++
	if f.SGsErr != nil {
		return nil, f.SGsErr
	}
	return page(f.SGs, &f.s), nil
}

func (f *fakeEC2) DescribeVolumes(_ context.Context, _ *ec2.DescribeVolumesInput, _ ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	f.VolsCalls++
	if f.VolsErr != nil {
		return nil, f.VolsErr
	}
	return page(f.Vols, &f.v), nil
}

func (f *fakeEC2) DescribeRegions(_ context.Context, _ *ec2.DescribeRegionsInput, _ ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	f.RegionsCalls++
	if f.RegionsErr != nil {
		return nil, f.RegionsErr
	}
	return page(f.Regions, &f.r), nil
}

// fakeS3 serves ListBuckets as queued pages; per-bucket calls are keyed by bucket name.
// A missing key returns an empty output; an Err entry takes precedence.
type fakeS3 struct {
	AccountPAB    *s3ctypes.PublicAccessBlockConfiguration
	AccountPABErr error

	Buckets    []*s3.ListBucketsOutput
	BucketsErr error
	// BucketsErrOnCall, when > 0, limits BucketsErr to that 1-based ListBuckets call.
	BucketsErrOnCall int

	Location    map[string]*s3.GetBucketLocationOutput
	LocationErr map[string]error
	PAB         map[string]*s3.GetPublicAccessBlockOutput
	PABErr      map[string]error
	Versioning  map[string]*s3.GetBucketVersioningOutput
	VersionErr  map[string]error
	Tagging     map[string]*s3.GetBucketTaggingOutput
	TaggingErr  map[string]error

	BucketsCalls int
	b            int
}

func (f *fakeS3) ListBuckets(_ context.Context, _ *s3.ListBucketsInput, _ ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	f.BucketsCalls++
	if f.BucketsErr != nil && (f.BucketsErrOnCall == 0 || f.BucketsErrOnCall == f.BucketsCalls) {
		return nil, f.BucketsErr
	}
	return page(f.Buckets, &f.b), nil
}

// perBucket resolves a keyed response/error pair for the bucket in the input.
func perBucket[T any](bucket *string, out map[string]*T, errs map[string]error) (*T, error) {
	name := deref(bucket)
	if err := errs[name]; err != nil {
		return nil, err
	}
	if o := out[name]; o != nil {
		return o, nil
	}
	return new(T), nil
}

func (f *fakeS3) GetBucketLocation(_ context.Context, in *s3.GetBucketLocationInput, _ ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	return perBucket(in.Bucket, f.Location, f.LocationErr)
}

func (f *fakeS3) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	return perBucket(in.Bucket, f.PAB, f.PABErr)
}

func (f *fakeS3) GetBucketVersioning(_ context.Context, in *s3.GetBucketVersioningInput, _ ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error) {
	return perBucket(in.Bucket, f.Versioning, f.VersionErr)
}

func (f *fakeS3) GetBucketTagging(_ context.Context, in *s3.GetBucketTaggingInput, _ ...func(*s3.Options)) (*s3.GetBucketTaggingOutput, error) {
	return perBucket(in.Bucket, f.Tagging, f.TaggingErr)
}

// Compile-time checks that the fakes satisfy the interfaces.
var (
	_ EC2API = (*fakeEC2)(nil)
	_ S3API  = (*fakeS3)(nil)
)

func (f *fakeS3) GetAccountPublicAccessBlock(_ context.Context, in *s3control.GetPublicAccessBlockInput, _ ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	if in.AccountId == nil || *in.AccountId != "123456789012" {
		return nil, errors.New("wrong account")
	}
	return &s3control.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: f.AccountPAB}, f.AccountPABErr
}
