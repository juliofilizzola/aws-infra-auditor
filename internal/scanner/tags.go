package scanner

import (
	"fmt"
	"strings"

	"aws-infra-auditor/internal/finding"

	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func ec2Tags(tags []ec2types.Tag) map[string]string {
	m := make(map[string]string, len(tags))
	for _, t := range tags {
		if t.Key != nil {
			m[*t.Key] = deref(t.Value)
		}
	}
	return m
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// MissingTags returns TAG-001 for r, or nil when every required tag has a non-empty value.
func MissingTags(r finding.Resource, required []string) *finding.Finding {
	var missing []string
	for _, k := range required {
		if r.Tags[k] == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return &finding.Finding{
		RuleID:     "TAG-001",
		Severity:   finding.Low,
		Service:    r.Service,
		Region:     r.Region,
		ResourceID: r.ID,
		Message:    fmt.Sprintf("missing required tags: %s", strings.Join(missing, ", ")),
	}
}
