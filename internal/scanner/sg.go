package scanner

import (
	"context"
	"fmt"

	"aws-infra-auditor/internal/finding"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// sensitivePorts maps each audited port to the severity of exposing it.
var sensitivePorts = map[int32]finding.Severity{
	22: finding.High, 3389: finding.High,
	3306: finding.Critical, 5432: finding.Critical, 1433: finding.Critical, 1521: finding.Critical,
	6379: finding.Critical, 27017: finding.Critical, 9200: finding.Critical, 11211: finding.Critical,
}

type sgScanner struct {
	factory EC2Factory
	tags    []string
}

func NewSGScanner(f EC2Factory, requiredTags []string) Scanner {
	return &sgScanner{factory: f, tags: requiredTags}
}

func (s *sgScanner) Name() string { return "sg" }
func (s *sgScanner) Global() bool { return false }

func (s *sgScanner) Scan(ctx context.Context, region string) (Result, error) {
	var res Result
	p := ec2.NewDescribeSecurityGroupsPaginator(s.factory(region), &ec2.DescribeSecurityGroupsInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			return res, err
		}
		for _, sg := range out.SecurityGroups {
			id := deref(sg.GroupId)
			r := finding.Resource{Service: "sg", Type: "security-group", ID: id, Region: region, Tags: ec2Tags(sg.Tags)}
			res.Resources = append(res.Resources, r)

			add := func(rule string, sev finding.Severity, msg string) {
				res.Findings = append(res.Findings, finding.Finding{
					RuleID: rule, Severity: sev, Service: "sg", Region: region, ResourceID: id, Message: msg,
				})
			}
			seen := map[string]bool{} // dedup per port and protocol across rules and IP families
			allTraffic := false
			for _, perm := range sg.IpPermissions {
				cidr := openCIDR(perm.IpRanges, perm.Ipv6Ranges)
				if cidr == "" {
					continue
				}
				switch proto := deref(perm.IpProtocol); proto {
				case "-1":
					if !allTraffic {
						allTraffic = true
						add("SG-002", finding.Critical, fmt.Sprintf("all traffic open to %s", cidr))
					}
				case "tcp", "udp":
					if perm.FromPort == nil || perm.ToPort == nil {
						continue
					}
					for port, sev := range sensitivePorts {
						name := fmt.Sprint(port)
						if proto == "udp" {
							if port != 11211 { // memcached is the only one here that is served over UDP
								continue
							}
							name += "/udp"
						}
						if *perm.FromPort <= port && port <= *perm.ToPort && !seen[name] {
							seen[name] = true
							add("SG-001", sev, fmt.Sprintf("port %s open to %s", name, cidr))
						}
					}
				}
			}
			if f := MissingTags(r, s.tags); f != nil {
				res.Findings = append(res.Findings, *f)
			}
		}
	}
	return res, nil
}

// openCIDR returns the first world-open CIDR in the rule, or "".
func openCIDR(v4 []ec2types.IpRange, v6 []ec2types.Ipv6Range) string {
	for _, r := range v4 {
		if deref(r.CidrIp) == "0.0.0.0/0" {
			return "0.0.0.0/0"
		}
	}
	for _, r := range v6 {
		if deref(r.CidrIpv6) == "::/0" {
			return "::/0"
		}
	}
	return ""
}
