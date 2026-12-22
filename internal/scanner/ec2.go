package scanner

import (
	"context"

	"aws-infra-auditor/internal/finding"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

type ec2Scanner struct {
	factory EC2Factory
	tags    []string
}

func NewEC2Scanner(f EC2Factory, requiredTags []string) Scanner {
	return &ec2Scanner{factory: f, tags: requiredTags}
}

func (s *ec2Scanner) Name() string { return "ec2" }
func (s *ec2Scanner) Global() bool { return false }

func (s *ec2Scanner) Scan(ctx context.Context, region string) (Result, error) {
	var res Result
	p := ec2.NewDescribeInstancesPaginator(s.factory(region), &ec2.DescribeInstancesInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			return res, err
		}
		for _, rsv := range out.Reservations {
			for _, i := range rsv.Instances {
				var state ec2types.InstanceStateName
				if i.State != nil {
					state = i.State.Name
				}
				if state == ec2types.InstanceStateNameTerminated {
					continue
				}
				r := finding.Resource{Service: "ec2", Type: "instance", ID: deref(i.InstanceId), Region: region, State: string(state), Tags: ec2Tags(i.Tags)}
				res.Resources = append(res.Resources, r)
				if f := MissingTags(r, s.tags); f != nil {
					res.Findings = append(res.Findings, *f)
				}
			}
		}
	}
	return res, nil
}
