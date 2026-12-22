// Package report renders and compares audit Reports.
package report

import (
	"encoding/json"
	"io"
	"os"

	"aws-infra-auditor/internal/finding"
)

func WriteJSON(w io.Writer, r finding.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func ReadJSON(path string) (finding.Report, error) {
	var r finding.Report
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	err = json.Unmarshal(b, &r)
	return r, err
}
