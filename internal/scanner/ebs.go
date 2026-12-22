package scanner

import (
	"context"
	"fmt"

	"aws-infra-auditor/internal/finding"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

type ebsScanner struct {
	factory EC2Factory
	tags    []string
}

func NewEBSScanner(f EC2Factory, requiredTags []string) Scanner {
	return &ebsScanner{factory: f, tags: requiredTags}
}

func (s *ebsScanner) Name() string { return "ebs" }
func (s *ebsScanner) Global() bool { return false }

func (s *ebsScanner) Scan(ctx context.Context, region string) (Result, error) {
	var res Result
	p := ec2.NewDescribeVolumesPaginator(s.factory(region), &ec2.DescribeVolumesInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			return res, err
		}
		for _, v := range out.Volumes {
			id := deref(v.VolumeId)
			r := finding.Resource{Service: "ebs", Type: "volume", ID: id, Region: region, State: string(v.State), Tags: ec2Tags(v.Tags)}
			res.Resources = append(res.Resources, r)
			if v.State == ec2types.VolumeStateAvailable {
				var size int32
				if v.Size != nil {
					size = *v.Size
				}
				res.Findings = append(res.Findings, finding.Finding{
					RuleID: "EBS-001", Severity: finding.Medium, Service: "ebs", Region: region, ResourceID: id,
					Message: fmt.Sprintf("unattached volume %d GiB", size),
				})
			}
			if f := MissingTags(r, s.tags); f != nil {
				res.Findings = append(res.Findings, *f)
			}
		}
	}
	return res, nil
}
