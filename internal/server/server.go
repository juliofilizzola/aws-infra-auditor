// Package server exposes the audit reports and scans over HTTP for the web front.
package server

import (
	"encoding/json"
	"errors"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"aws-infra-auditor/internal/app"
	"aws-infra-auditor/internal/finding"
	"aws-infra-auditor/internal/report"
)

// idRe is the only accepted report id; it also blocks path traversal.
var idRe = regexp.MustCompile(`^report-\d{8}-\d{6}$`)

const maxBody = 1 << 20

type srv struct {
	dir   string
	scan  ScanFunc
	scans *scans
}

// New builds the API handler. Reports are read from reportsDir.
// Requests whose Host is not loopback or in allowedHosts get 403 (DNS rebinding).
func New(reportsDir string, scan ScanFunc, allowedHosts []string) http.Handler {
	s := &srv{dir: reportsDir, scan: scan, scans: &scans{byID: map[string]*scanState{}}}
	m := http.NewServeMux()
	m.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	m.HandleFunc("GET /api/reports", s.listReports)
	m.HandleFunc("GET /api/reports/{id}", s.getReport)
	m.HandleFunc("GET /api/diff", s.diff)
	m.HandleFunc("POST /api/scans", s.postScan)
	m.HandleFunc("GET /api/scans/{id}", s.getScan)
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeErr(w, 403, "cross-origin request rejected")
	}))
	return hostGuard(allowedHosts, cop.Handler(m))
}

// hostGuard rejects any Host (port ignored) outside loopback and extra.
func hostGuard(extra []string, next http.Handler) http.Handler {
	ok := map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
	for _, h := range extra {
		ok[strings.ToLower(strings.TrimSpace(h))] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Host
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		if !ok[strings.ToLower(strings.Trim(h, "[]"))] {
			writeErr(w, 403, "host not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// load returns the report for id, or the HTTP status and message to send.
func (s *srv) load(id string) (finding.Report, int, string) {
	if !idRe.MatchString(id) {
		return finding.Report{}, 400, "invalid report id"
	}
	r, err := report.ReadJSON(filepath.Join(s.dir, id+".json"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return r, 404, "report not found"
	case err != nil:
		return r, 500, "cannot read report"
	}
	return r, 0, ""
}

type summary struct {
	ID          string         `json:"id"`
	GeneratedAt time.Time      `json:"generated_at"`
	AccountID   string         `json:"account_id"`
	Regions     []string       `json:"regions"`
	Summary     map[string]int `json:"summary"`
}

func (s *srv) listReports(w http.ResponseWriter, _ *http.Request) {
	out := []summary{}
	files, _ := filepath.Glob(filepath.Join(s.dir, "report-*.json"))
	for _, f := range files {
		id := filepath.Base(f)
		id = id[:len(id)-len(".json")]
		if !idRe.MatchString(id) {
			continue
		}
		r, err := report.ReadJSON(f)
		if err != nil {
			continue // unreadable file must not break the list
		}
		if r.Regions == nil {
			r.Regions = []string{}
		}
		if r.Summary == nil {
			r.Summary = map[string]int{}
		}
		out = append(out, summary{id, r.GeneratedAt, r.AccountID, r.Regions, r.Summary})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GeneratedAt.After(out[j].GeneratedAt) })
	writeJSON(w, 200, out)
}

func (s *srv) getReport(w http.ResponseWriter, r *http.Request) {
	rep, code, msg := s.load(r.PathValue("id"))
	if code != 0 {
		writeErr(w, code, msg)
		return
	}
	writeJSON(w, 200, rep)
}

func (s *srv) diff(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("old") == "" || q.Get("new") == "" {
		writeErr(w, 400, "old and new are required")
		return
	}
	o, code, msg := s.load(q.Get("old"))
	if code != 0 {
		writeErr(w, code, msg)
		return
	}
	n, code, msg := s.load(q.Get("new"))
	if code != 0 {
		writeErr(w, code, msg)
		return
	}
	writeJSON(w, 200, report.Diff(o, n))
}

func (s *srv) postScan(w http.ResponseWriter, r *http.Request) {
	// Blocks "simple" cross-site POSTs (text/plain forms) that skip CORS preflight.
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeErr(w, 415, "Content-Type must be application/json")
		return
	}
	var body struct {
		Regions      string   `json:"regions"`
		RequiredTags []string `json:"required_tags"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	tags := []string{"Owner", "Environment"} // same default as the CLI
	if body.RequiredTags != nil {
		tags = app.SplitList(strings.Join(body.RequiredTags, ","))
	}
	st, ok := s.scans.start(s.scan, app.ScanParams{
		Regions: body.Regions, RequiredTags: tags,
		Formats: []string{"json", "html"}, OutDir: s.dir, Concurrency: 4,
	})
	if !ok {
		writeErr(w, 409, "a scan is already running")
		return
	}
	writeJSON(w, 202, map[string]string{"id": st.ID, "status": st.Status})
}

func (s *srv) getScan(w http.ResponseWriter, r *http.Request) {
	st, ok := s.scans.get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "scan not found")
		return
	}
	writeJSON(w, 200, st)
}
