package cache

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"aws-infra-auditor/internal/finding"

	"github.com/alicebob/miniredis/v2"
)

func open(t *testing.T, url, scope string) *Redis {
	t.Helper()
	c, err := New(url, scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestRoundTripAndExpiry(t *testing.T) {
	m := miniredis.RunT(t)
	c, ctx := open(t, "redis://"+m.Addr(), "cli"), context.Background()
	if _, ok := c.Get(ctx, "k"); ok {
		t.Fatal("hit on empty cache")
	}
	want := finding.Report{GeneratedAt: time.Now().UTC(), AccountID: "123", Regions: []string{"us-east-1"},
		Summary: map[string]int{"HIGH": 1}, Findings: []finding.Finding{{RuleID: "SG-001", Severity: finding.High}},
		Resources: []finding.Resource{}, Errors: []finding.ScanError{}}
	c.Set(ctx, "k", want)
	m.FastForward(29 * time.Minute)
	if got, ok := c.Get(ctx, "k"); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("ok=%v got %+v", ok, got)
	}
	m.FastForward(time.Minute)
	if _, ok := c.Get(ctx, "k"); ok {
		t.Fatal("entry must expire after 30 minutes")
	}
}

func TestClearOnlyOwnScope(t *testing.T) {
	m := miniredis.RunT(t)
	cli, web, ctx := open(t, "redis://"+m.Addr(), "cli"), open(t, "redis://"+m.Addr(), "web"), context.Background()
	cli.Set(ctx, "a", finding.Report{})
	cli.Set(ctx, "b", finding.Report{})
	web.Set(ctx, "a", finding.Report{})
	if err := cli.Clear(ctx); err != nil {
		t.Fatal(err)
	}
	if keys := m.Keys(); !reflect.DeepEqual(keys, []string{"auditor:web:a"}) {
		t.Fatalf("keys left: %v", keys)
	}
}

func TestRedisDown(t *testing.T) {
	m := miniredis.RunT(t)
	c, ctx := open(t, "redis://"+m.Addr(), "cli"), context.Background()
	m.Close()
	c.Set(ctx, "k", finding.Report{})
	if _, ok := c.Get(ctx, "k"); ok {
		t.Error("hit with redis down")
	}
	if c.Clear(ctx) == nil {
		t.Error("clear must report that redis is down")
	}
}

func TestInvalidURLDoesNotLeakPassword(t *testing.T) {
	_, err := New("redis://:s3cret@host:bad", "cli")
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("got %v", err)
	}
}
