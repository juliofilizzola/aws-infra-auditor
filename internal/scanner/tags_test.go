package scanner

import (
	"strings"
	"testing"

	"aws-infra-auditor/internal/finding"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func TestMissingTags(t *testing.T) {
	req := []string{"Owner", "Environment"}
	base := finding.Resource{Service: "ec2", Type: "instance", ID: "i-1", Region: "us-east-1"}

	r := base
	r.Tags = map[string]string{"Owner": "x"}
	f := MissingTags(r, req)
	if f == nil {
		t.Fatal("expected finding")
	}
	if f.RuleID != "TAG-001" || f.Severity != finding.Low || f.Service != "ec2" || f.Region != "us-east-1" || f.ResourceID != "i-1" {
		t.Errorf("unexpected finding %+v", f)
	}
	if !strings.Contains(f.Message, "Environment") || strings.Contains(f.Message, "Owner") {
		t.Errorf("message should list only Environment: %q", f.Message)
	}

	r.Tags = map[string]string{"Owner": "x", "Environment": "prod"}
	if MissingTags(r, req) != nil {
		t.Error("expected nil when all tags present")
	}

	r.Tags = map[string]string{"Owner": "x", "Environment": ""}
	if f := MissingTags(r, req); f == nil || !strings.Contains(f.Message, "Environment") {
		t.Errorf("empty value must count as missing, got %+v", f)
	}

	if MissingTags(base, nil) != nil {
		t.Error("no required tags -> nil")
	}
}

func TestEC2Tags(t *testing.T) {
	got := ec2Tags([]ec2types.Tag{{Key: aws.String("Owner"), Value: aws.String("x")}, {Key: nil, Value: aws.String("y")}})
	if len(got) != 1 || got["Owner"] != "x" {
		t.Errorf("got %v", got)
	}
}
