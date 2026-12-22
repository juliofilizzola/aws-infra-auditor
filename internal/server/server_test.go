package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aws-infra-auditor/internal/app"
	"aws-infra-auditor/internal/finding"
	"aws-infra-auditor/internal/report"
)

func writeReport(t *testing.T, dir string, at time.Time, fs ...finding.Finding) string {
	t.Helper()
	id := app.ReportID(at)
	f, err := os.Create(filepath.Join(dir, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r := finding.Report{GeneratedAt: at, AccountID: "123", Regions: []string{"us-east-1", "r"},
		Summary: map[string]int{"HIGH": len(fs)}, Findings: fs}
	if err := report.WriteJSON(f, r); err != nil {
		t.Fatal(err)
	}
	return id
}

func do(h http.Handler, method, url, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, url, strings.NewReader(body))
	req.Host = "localhost:8080"
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func noScan(context.Context, app.ScanParams) (finding.Report, []string, error) {
	return finding.Report{}, nil, nil
}

func TestListReports_SortedDesc(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	old := writeReport(t, dir, t0)
	nw := writeReport(t, dir, t0.Add(time.Hour))
	os.WriteFile(filepath.Join(dir, "report-20260101-100000.html"), nil, 0o644)
	os.WriteFile(filepath.Join(dir, "report-bad.json"), []byte("{"), 0o644)
	w := do(New(dir, noScan, nil), "GET", "/api/reports", "")
	var got []struct{ ID string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got) != 2 || got[0].ID != nw || got[1].ID != old {
		t.Fatalf("code=%d body=%s", w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type %q", ct)
	}
}

func TestListReports_Empty(t *testing.T) {
	w := do(New(t.TempDir(), noScan, nil), "GET", "/api/reports", "")
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("code=%d body=%s", w.Code, w.Body)
	}
}

func TestGetReport_InvalidID(t *testing.T) {
	w := do(New(t.TempDir(), noScan, nil), "GET", "/api/reports/..%2Fetc%2Fpasswd", "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("code=%d", w.Code)
	}
}

func TestGetReport_NotFound(t *testing.T) {
	w := do(New(t.TempDir(), noScan, nil), "GET", "/api/reports/report-20260101-100000", "")
	var e map[string]string
	if w.Code != http.StatusNotFound || json.Unmarshal(w.Body.Bytes(), &e) != nil || e["error"] == "" {
		t.Fatalf("code=%d body=%s", w.Code, w.Body)
	}
}

func TestDiffEndpoint(t *testing.T) {
	dir := t.TempDir()
	a := finding.Finding{RuleID: "A", Severity: finding.High, Region: "r", ResourceID: "1", Message: "m"}
	b := finding.Finding{RuleID: "B", Severity: finding.High, Region: "r", ResourceID: "2", Message: "m"}
	t0 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	o := writeReport(t, dir, t0, a)
	n := writeReport(t, dir, t0.Add(time.Hour), b)
	h := New(dir, noScan, nil)
	w := do(h, "GET", "/api/diff?old="+o+"&new="+n, "")
	var d report.DiffResult
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &d) != nil || len(d.New) != 1 || d.New[0].RuleID != "B" || len(d.Resolved) != 1 || d.Resolved[0].RuleID != "A" {
		t.Fatalf("code=%d body=%s", w.Code, w.Body)
	}
	for url, want := range map[string]int{
		"/api/diff?old=" + o:                                 http.StatusBadRequest,
		"/api/diff?old=" + o + "&new=..":                     http.StatusBadRequest,
		"/api/diff?old=" + o + "&new=report-20200101-000000": http.StatusNotFound,
	} {
		if c := do(h, "GET", url, "").Code; c != want {
			t.Errorf("%s: %d want %d", url, c, want)
		}
	}
}

type scanStatus struct{ ID, Status, ReportID, Error string }

func status(t *testing.T, h http.Handler, id string) scanStatus {
	t.Helper()
	var s struct {
		ID       string `json:"id"`
		Status   string `json:"status"`
		ReportID string `json:"report_id"`
		Error    string `json:"error"`
	}
	w := do(h, "GET", "/api/scans/"+id, "")
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &s) != nil {
		t.Fatalf("code=%d body=%s", w.Code, w.Body)
	}
	return scanStatus(s)
}

func waitStatus(t *testing.T, h http.Handler, id, want string) scanStatus {
	t.Helper()
	for i := 0; i < 200; i++ {
		if s := status(t, h, id); s.Status == want {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("scan never reached %s", want)
	return scanStatus{}
}

func startScan(t *testing.T, h http.Handler) string {
	t.Helper()
	w := do(h, "POST", "/api/scans", `{"regions":"us-east-1","required_tags":[" Owner","Owner"]}`)
	var r struct{ ID, Status string }
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Status != "running" || !strings.HasPrefix(r.ID, "scan-") {
		t.Fatalf("code=%d body=%s", w.Code, w.Body)
	}
	return r.ID
}

func TestScanLifecycle(t *testing.T) {
	release := make(chan struct{})
	var got app.ScanParams
	at := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	h := New("out", func(_ context.Context, p app.ScanParams) (finding.Report, []string, error) {
		got = p
		<-release
		return finding.Report{GeneratedAt: at}, []string{"out/x.json"}, nil
	}, nil)
	id := startScan(t, h)
	if s := status(t, h, id); s.Status != "running" {
		t.Fatalf("status %q", s.Status)
	}
	close(release)
	s := waitStatus(t, h, id, "done")
	if s.ReportID != app.ReportID(at) {
		t.Fatalf("report_id %q", s.ReportID)
	}
	if got.OutDir != "out" || got.Regions != "us-east-1" || len(got.RequiredTags) != 1 || got.RequiredTags[0] != "Owner" || len(got.Formats) != 2 {
		t.Fatalf("params %+v", got)
	}
}

func TestScanConflict(t *testing.T) {
	release := make(chan struct{})
	h := New(t.TempDir(), func(context.Context, app.ScanParams) (finding.Report, []string, error) {
		<-release
		return finding.Report{}, nil, nil
	}, nil)
	startScan(t, h)
	if c := do(h, "POST", "/api/scans", `{}`).Code; c != http.StatusConflict {
		t.Fatalf("code=%d", c)
	}
	close(release)
}

func TestScanFailed(t *testing.T) {
	h := New(t.TempDir(), func(context.Context, app.ScanParams) (finding.Report, []string, error) {
		return finding.Report{}, nil, errors.New("boom")
	}, nil)
	id := startScan(t, h)
	if s := waitStatus(t, h, id, "failed"); s.Error != "boom" {
		t.Fatalf("error %q", s.Error)
	}
}

func TestScanBadRequests(t *testing.T) {
	h := New(t.TempDir(), noScan, nil)
	if c := do(h, "POST", "/api/scans", `{`).Code; c != http.StatusBadRequest {
		t.Fatalf("bad json: %d", c)
	}
	if c := do(h, "GET", "/api/scans/scan-nope", "").Code; c != http.StatusNotFound {
		t.Fatalf("unknown scan: %d", c)
	}
	if w := do(h, "GET", "/api/health", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok"`) {
		t.Fatalf("health %d %s", w.Code, w.Body)
	}
}

func doReq(h http.Handler, method, url, host, ctype, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, url, strings.NewReader(body))
	req.Host = host
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestHostAllowlist(t *testing.T) {
	h := New(t.TempDir(), noScan, []string{"auditor"})
	for host, want := range map[string]int{
		"localhost": http.StatusOK, "127.0.0.1:8080": http.StatusOK, "[::1]:8080": http.StatusOK, "auditor:8080": http.StatusOK,
		"evil.example.com": http.StatusForbidden, "evil.example.com:8080": http.StatusForbidden,
	} {
		w := doReq(h, "GET", "/api/health", host, "", "")
		if w.Code != want {
			t.Errorf("host %q: code=%d want %d", host, w.Code, want)
		}
		if want == http.StatusForbidden && !strings.Contains(w.Body.String(), "host not allowed") {
			t.Errorf("host %q: body %s", host, w.Body)
		}
	}
}

func TestPostScanRequiresJSON(t *testing.T) {
	h := New(t.TempDir(), noScan, nil)
	if c := doReq(h, "POST", "/api/scans", "localhost:8080", "text/plain", `{}`).Code; c != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: %d", c)
	}
	if c := doReq(h, "POST", "/api/scans", "localhost:8080", "", `{}`).Code; c != http.StatusUnsupportedMediaType {
		t.Fatalf("no type: %d", c)
	}
	if c := doReq(h, "POST", "/api/scans", "localhost:8080", "application/json; charset=utf-8", `{}`).Code; c != http.StatusAccepted {
		t.Fatalf("json: %d", c)
	}
}

func TestScanAllJobsFailed(t *testing.T) {
	h := New(t.TempDir(), func(context.Context, app.ScanParams) (finding.Report, []string, error) {
		return finding.Report{GeneratedAt: time.Now(), Errors: []finding.ScanError{{Message: "denied"}}}, []string{"x.json"}, nil
	}, nil)
	s := waitStatus(t, h, startScan(t, h), "failed")
	if s.Error != "denied" || s.ReportID == "" {
		t.Fatalf("%+v", s)
	}
}

func TestScanPanicMarksFailed(t *testing.T) {
	calls := 0
	h := New(t.TempDir(), func(context.Context, app.ScanParams) (finding.Report, []string, error) {
		if calls++; calls == 1 {
			panic("kaboom")
		}
		return finding.Report{}, nil, nil
	}, nil)
	s := waitStatus(t, h, startScan(t, h), "failed")
	if s.Error != "internal error" {
		t.Fatalf("%+v", s)
	}
	startScan(t, h)
}

func TestCrossOriginRejectedWithJSON(t *testing.T) {
	h := New(t.TempDir(), noScan, nil)
	req := httptest.NewRequest("POST", "/api/scans", strings.NewReader(`{}`))
	req.Host = "localhost:8080"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var body map[string]string
	if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" ||
		json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != "cross-origin request rejected" {
		t.Fatalf("code=%d type=%q body=%s", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
}
