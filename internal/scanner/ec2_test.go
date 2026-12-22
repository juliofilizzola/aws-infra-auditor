package scanner

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func inst(id string, st ec2types.InstanceStateName, tags ...ec2types.Tag) ec2types.Instance {
	return ec2types.Instance{InstanceId: aws.String(id), State: &ec2types.InstanceState{Name: st}, Tags: tags}
}

func instOut(next *string, rs ...[]ec2types.Instance) *ec2.DescribeInstancesOutput {
	o := &ec2.DescribeInstancesOutput{NextToken: next}
	for _, r := range rs {
		o.Reservations = append(o.Reservations, ec2types.Reservation{Instances: r})
	}
	return o
}

func scanEC2(t *testing.T, f *fakeEC2, tags []string) Result {
	t.Helper()
	s := NewEC2Scanner(func(string) EC2API { return f }, tags)
	if s.Name() != "ec2" || s.Global() {
		t.Fatalf("name=%q global=%v", s.Name(), s.Global())
	}
	res, err := s.Scan(context.Background(), "us-east-1")
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestEC2_ListsInstances(t *testing.T) {
	owner := ec2types.Tag{Key: aws.String("Owner"), Value: aws.String("me")}
	res := scanEC2(t, &fakeEC2{Instances: []*ec2.DescribeInstancesOutput{
		instOut(nil,
			[]ec2types.Instance{inst("i-1", ec2types.InstanceStateNameRunning, owner)},
			[]ec2types.Instance{inst("i-2", ec2types.InstanceStateNameStopped), inst("i-3", ec2types.InstanceStateNameRunning)}),
	}}, nil)
	if len(res.Resources) != 3 {
		t.Fatalf("resources = %+v", res.Resources)
	}
	r := res.Resources[0]
	if r.Service != "ec2" || r.Type != "instance" || r.ID != "i-1" || r.State != "running" || r.Region != "us-east-1" || r.Tags["Owner"] != "me" {
		t.Fatalf("resource = %+v", r)
	}
	if res.Resources[1].State != "stopped" {
		t.Fatalf("state = %q", res.Resources[1].State)
	}
}

func TestEC2_MissingTags(t *testing.T) {
	res := scanEC2(t, &fakeEC2{Instances: []*ec2.DescribeInstancesOutput{
		instOut(nil, []ec2types.Instance{inst("i-1", ec2types.InstanceStateNameRunning)}),
	}}, []string{"Owner"})
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "TAG-001" || res.Findings[0].Service != "ec2" || res.Findings[0].ResourceID != "i-1" {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestEC2_TerminatedSkipped(t *testing.T) {
	res := scanEC2(t, &fakeEC2{Instances: []*ec2.DescribeInstancesOutput{
		instOut(nil, []ec2types.Instance{inst("i-1", ec2types.InstanceStateNameTerminated)}),
	}}, []string{"Owner"})
	if len(res.Resources) != 0 || len(res.Findings) != 0 {
		t.Fatalf("res = %+v", res)
	}
}

func TestEC2_Pagination(t *testing.T) {
	f := &fakeEC2{Instances: []*ec2.DescribeInstancesOutput{
		instOut(aws.String("n"), []ec2types.Instance{inst("i-1", ec2types.InstanceStateNameRunning)}),
		instOut(nil, []ec2types.Instance{inst("i-2", ec2types.InstanceStateNameRunning)}),
	}}
	res := scanEC2(t, f, nil)
	if len(res.Resources) != 2 || f.InstancesCalls != 2 {
		t.Fatalf("resources=%d calls=%d", len(res.Resources), f.InstancesCalls)
	}
}
