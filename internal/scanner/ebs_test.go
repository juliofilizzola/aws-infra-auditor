package scanner

import (
	"context"
	"strings"
	"testing"

	"aws-infra-auditor/internal/finding"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func volOut(next *string, vols ...ec2types.Volume) *ec2.DescribeVolumesOutput {
	return &ec2.DescribeVolumesOutput{Volumes: vols, NextToken: next}
}

func scanEBS(t *testing.T, f *fakeEC2) Result {
	t.Helper()
	s := NewEBSScanner(func(string) EC2API { return f }, nil)
	if s.Name() != "ebs" || s.Global() {
		t.Fatalf("name=%q global=%v", s.Name(), s.Global())
	}
	res, err := s.Scan(context.Background(), "us-east-1")
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestEBS_UnattachedVolume(t *testing.T) {
	res := scanEBS(t, &fakeEC2{Vols: []*ec2.DescribeVolumesOutput{
		volOut(nil, ec2types.Volume{VolumeId: aws.String("vol-1"), State: ec2types.VolumeStateAvailable, Size: aws.Int32(100)}),
	}})
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.RuleID != "EBS-001" || f.Severity != finding.Medium || f.Service != "ebs" || f.ResourceID != "vol-1" || !strings.Contains(f.Message, "100 GiB") {
		t.Fatalf("finding = %+v", f)
	}
	r := res.Resources[0]
	if r.Type != "volume" || r.State != "available" || r.Service != "ebs" || r.Region != "us-east-1" {
		t.Fatalf("resource = %+v", r)
	}
}

func TestEBS_AttachedIgnored(t *testing.T) {
	res := scanEBS(t, &fakeEC2{Vols: []*ec2.DescribeVolumesOutput{
		volOut(nil, ec2types.Volume{VolumeId: aws.String("vol-1"), State: ec2types.VolumeStateInUse}),
	}})
	if len(res.Findings) != 0 || len(res.Resources) != 1 {
		t.Fatalf("res = %+v", res)
	}
}

func TestEBS_Pagination(t *testing.T) {
	f := &fakeEC2{Vols: []*ec2.DescribeVolumesOutput{
		volOut(aws.String("n"), ec2types.Volume{VolumeId: aws.String("vol-1")}),
		volOut(nil, ec2types.Volume{VolumeId: aws.String("vol-2")}),
	}}
	res := scanEBS(t, f)
	if len(res.Resources) != 2 || f.VolsCalls != 2 {
		t.Fatalf("resources=%d calls=%d", len(res.Resources), f.VolsCalls)
	}
}

func TestEBS_MissingTags(t *testing.T) {
	f := &fakeEC2{Vols: []*ec2.DescribeVolumesOutput{volOut(nil, ec2types.Volume{VolumeId: aws.String("vol-1")})}}
	s := NewEBSScanner(func(string) EC2API { return f }, []string{"Owner"})
	res, _ := s.Scan(context.Background(), "r")
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "TAG-001" {
		t.Fatalf("findings = %+v", res.Findings)
	}
}
