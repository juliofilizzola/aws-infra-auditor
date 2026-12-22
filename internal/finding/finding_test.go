package finding

import (
	"encoding/json"
	"testing"
)

func TestSeverityJSONRoundTrip(t *testing.T) {
	b, err := json.Marshal(High)
	if err != nil || string(b) != `"HIGH"` {
		t.Fatalf("marshal = %s, %v", b, err)
	}
	var s Severity
	if err := json.Unmarshal(b, &s); err != nil || s != High {
		t.Fatalf("unmarshal = %v, %v", s, err)
	}
}

func TestParseSeverity(t *testing.T) {
	if s, err := ParseSeverity("critical"); err != nil || s != Critical {
		t.Fatalf("got %v, %v", s, err)
	}
	if _, err := ParseSeverity("x"); err == nil {
		t.Fatal("expected error")
	}
}

func TestSeverityOrder(t *testing.T) {
	if !(Critical > High && High > Medium && Medium > Low) {
		t.Fatal("wrong order")
	}
}

func TestFindingKey(t *testing.T) {
	f := Finding{RuleID: "SG-001", Region: "us-east-1", ResourceID: "sg-1", Message: "port 22"}
	if got := f.Key(); got != "SG-001|us-east-1|sg-1|port 22" {
		t.Fatalf("key = %q", got)
	}
}
