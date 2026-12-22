// Package finding holds the domain model shared by scanners, engine and reports.
package finding

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type Severity int

const (
	Low Severity = iota + 1
	Medium
	High
	Critical
)

var severityNames = map[Severity]string{Low: "LOW", Medium: "MEDIUM", High: "HIGH", Critical: "CRITICAL"}

func (s Severity) String() string {
	if n, ok := severityNames[s]; ok {
		return n
	}
	return fmt.Sprintf("Severity(%d)", int(s))
}

func ParseSeverity(s string) (Severity, error) {
	up := strings.ToUpper(strings.TrimSpace(s))
	for sev, n := range severityNames {
		if n == up {
			return sev, nil
		}
	}
	return 0, fmt.Errorf("invalid severity %q", s)
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return err
	}
	v, err := ParseSeverity(str)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

type Finding struct {
	RuleID     string   `json:"rule_id"`
	Severity   Severity `json:"severity"`
	Service    string   `json:"service"` // "ec2", "sg", "ebs", "s3"
	Region     string   `json:"region"`
	ResourceID string   `json:"resource_id"`
	Message    string   `json:"message"`
}

// Key identifies a finding across reports. Only SG-001 needs Message: it yields one
// finding per port. Elsewhere the text may change while the problem is the same.
func (f Finding) Key() string {
	k := f.RuleID + "|" + f.Region + "|" + f.ResourceID
	if f.RuleID == "SG-001" {
		k += "|" + f.Message
	}
	return k
}

type Resource struct {
	Service string            `json:"service"`
	Type    string            `json:"type"` // "instance", "volume", "security-group", "bucket"
	ID      string            `json:"id"`
	Region  string            `json:"region"`
	State   string            `json:"state,omitempty"`
	Tags    map[string]string `json:"tags,omitempty"`
}

type ScanError struct {
	Scanner string `json:"scanner"`
	Region  string `json:"region"`
	Message string `json:"message"`
}

type Report struct {
	GeneratedAt time.Time      `json:"generated_at"`
	AccountID   string         `json:"account_id"`
	Regions     []string       `json:"regions"`
	Summary     map[string]int `json:"summary"` // count per severity
	Findings    []Finding      `json:"findings"`
	Resources   []Resource     `json:"resources"`
	Errors      []ScanError    `json:"errors"`
}
