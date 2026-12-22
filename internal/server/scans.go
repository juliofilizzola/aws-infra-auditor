package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"aws-infra-auditor/internal/app"
	"aws-infra-auditor/internal/finding"
)

// ScanFunc runs one scan and returns the report and the written file paths.
type ScanFunc func(ctx context.Context, p app.ScanParams) (finding.Report, []string, error)

const scanTimeout = 30 * time.Minute

type scanState struct {
	ID       string `json:"id"`
	Status   string `json:"status"` // running | done | failed
	ReportID string `json:"report_id"`
	Error    string `json:"error"`
}

// scans keeps every scan in memory (lost on restart); only one may run at a time.
type scans struct {
	mu      sync.Mutex
	byID    map[string]*scanState
	running bool
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "scan-" + hex.EncodeToString(b)
}

// start returns false when a scan is already running.
func (s *scans) start(run ScanFunc, p app.ScanParams) (scanState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return scanState{}, false
	}
	st := &scanState{ID: newID(), Status: "running"}
	s.byID[st.ID] = st
	s.running = true
	snap := *st
	go func() {
		// Not the request context: it ends when the handler returns.
		ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
		defer cancel()
		defer func() {
			if recover() != nil {
				s.mu.Lock()
				st.Status, st.Error = "failed", "internal error"
				s.running = false
				s.mu.Unlock()
			}
		}()
		rep, files, err := run(ctx, p)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.running = false
		if len(files) > 0 {
			st.ReportID = app.ReportID(rep.GeneratedAt)
		}
		switch {
		case err != nil:
			st.Status, st.Error = "failed", err.Error()
		case app.AllFailed(rep):
			st.Status, st.Error = "failed", "every scan job failed"
			if len(rep.Errors) > 0 {
				st.Error = rep.Errors[0].Message
			}
		default:
			st.Status = "done"
		}
	}()
	return snap, true
}

func (s *scans) get(id string) (scanState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.byID[id]
	if !ok {
		return scanState{}, false
	}
	return *st, true
}
