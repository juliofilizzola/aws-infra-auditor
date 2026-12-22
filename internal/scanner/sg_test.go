package scanner

import (
	"context"
	"testing"

	"aws-infra-auditor/internal/finding"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func sgOut(next *string, sgs ...ec2types.SecurityGroup) *ec2.DescribeSecurityGroupsOutput {
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: sgs, NextToken: next}
}

func sgWith(id string, perms ...ec2types.IpPermission) ec2types.SecurityGroup {
	return ec2types.SecurityGroup{
		GroupId:       aws.String(id),
		IpPermissions: perms,
		Tags: []ec2types.Tag{
			{Key: aws.String("Owner"), Value: aws.String("a")},
			{Key: aws.String("Environment"), Value: aws.String("b")},
		},
	}
}

func perm(proto string, from, to int32, v4, v6 string) ec2types.IpPermission {
	p := ec2types.IpPermission{IpProtocol: aws.String(proto)}
	if proto != "-1" {
		p.FromPort, p.ToPort = aws.Int32(from), aws.Int32(to)
	}
	if v4 != "" {
		p.IpRanges = []ec2types.IpRange{{CidrIp: aws.String(v4)}}
	}
	if v6 != "" {
		p.Ipv6Ranges = []ec2types.Ipv6Range{{CidrIpv6: aws.String(v6)}}
	}
	return p
}

func scanSG(t *testing.T, f *fakeEC2) Result {
	t.Helper()
	s := NewSGScanner(func(string) EC2API { return f }, []string{"Owner", "Environment"})
	if s.Name() != "sg" || s.Global() {
		t.Fatalf("name=%q global=%v", s.Name(), s.Global())
	}
	res, err := s.Scan(context.Background(), "us-east-1")
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestSG_SSHOpenToWorld(t *testing.T) {
	res := scanSG(t, &fakeEC2{SGs: []*ec2.DescribeSecurityGroupsOutput{
		sgOut(nil, sgWith("sg-1", perm("tcp", 22, 22, "0.0.0.0/0", ""))),
	}})
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.RuleID != "SG-001" || f.Severity != finding.High || f.ResourceID != "sg-1" || f.Service != "sg" || f.Region != "us-east-1" {
		t.Fatalf("finding = %+v", f)
	}
}

func TestSG_DatabaseOpenIPv6(t *testing.T) {
	res := scanSG(t, &fakeEC2{SGs: []*ec2.DescribeSecurityGroupsOutput{
		sgOut(nil, sgWith("sg-1", perm("tcp", 5432, 5432, "", "::/0"))),
	}})
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "SG-001" || res.Findings[0].Severity != finding.Critical {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestSG_PortRangeCoversSensitive(t *testing.T) {
	res := scanSG(t, &fakeEC2{SGs: []*ec2.DescribeSecurityGroupsOutput{
		sgOut(nil, sgWith("sg-1", perm("tcp", 0, 65535, "0.0.0.0/0", ""))),
	}})
	if len(res.Findings) != 10 {
		t.Fatalf("want 10 findings, got %d", len(res.Findings))
	}
}

func TestSG_DedupPerPort(t *testing.T) {
	res := scanSG(t, &fakeEC2{SGs: []*ec2.DescribeSecurityGroupsOutput{
		sgOut(nil, sgWith("sg-1",
			perm("tcp", 22, 22, "0.0.0.0/0", "::/0"),
			perm("tcp", 20, 30, "0.0.0.0/0", ""))),
	}})
	if len(res.Findings) != 1 {
		t.Fatalf("want 1 finding, got %+v", res.Findings)
	}
}

func TestSG_AllTraffic(t *testing.T) {
	res := scanSG(t, &fakeEC2{SGs: []*ec2.DescribeSecurityGroupsOutput{
		sgOut(nil, sgWith("sg-1", perm("-1", 0, 0, "0.0.0.0/0", "::/0"))),
	}})
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "SG-002" || res.Findings[0].Severity != finding.Critical {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestSG_PrivateCIDRIgnored(t *testing.T) {
	res := scanSG(t, &fakeEC2{SGs: []*ec2.DescribeSecurityGroupsOutput{
		sgOut(nil, sgWith("sg-1", perm("tcp", 22, 22, "10.0.0.0/8", ""))),
	}})
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestSG_UDPIgnored(t *testing.T) {
	res := scanSG(t, &fakeEC2{SGs: []*ec2.DescribeSecurityGroupsOutput{
		sgOut(nil, sgWith("sg-1", perm("udp", 22, 22, "0.0.0.0/0", ""))),
	}})
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestSG_MissingTagsAndResource(t *testing.T) {
	res := scanSG(t, &fakeEC2{SGs: []*ec2.DescribeSecurityGroupsOutput{
		sgOut(nil, ec2types.SecurityGroup{GroupId: aws.String("sg-1")}),
	}})
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "TAG-001" || res.Findings[0].Service != "sg" {
		t.Fatalf("findings = %+v", res.Findings)
	}
	r := res.Resources[0]
	if r.Service != "sg" || r.Type != "security-group" || r.ID != "sg-1" || r.Region != "us-east-1" {
		t.Fatalf("resource = %+v", r)
	}
}

func TestSG_Pagination(t *testing.T) {
	f := &fakeEC2{SGs: []*ec2.DescribeSecurityGroupsOutput{
		sgOut(aws.String("n"), sgWith("sg-1")),
		sgOut(nil, sgWith("sg-2")),
	}}
	res := scanSG(t, f)
	if len(res.Resources) != 2 || f.SGsCalls != 2 {
		t.Fatalf("resources=%d calls=%d", len(res.Resources), f.SGsCalls)
	}
}

func TestSG_MemcachedOverUDP(t *testing.T) {
	res := scanSG(t, &fakeEC2{SGs: []*ec2.DescribeSecurityGroupsOutput{
		sgOut(nil, sgWith("sg-1",
			perm("udp", 0, 65535, "0.0.0.0/0", ""),
			perm("tcp", 11211, 11211, "0.0.0.0/0", ""))),
	}})
	// Two findings: closing only one protocol must not hide the other.
	if len(res.Findings) != 2 || res.Findings[0].Severity != finding.Critical ||
		res.Findings[0].Message != "port 11211/udp open to 0.0.0.0/0" || res.Findings[1].Message != "port 11211 open to 0.0.0.0/0" {
		t.Fatalf("findings = %+v", res.Findings)
	}
}
