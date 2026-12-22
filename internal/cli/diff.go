package cli

import (
	"encoding/json"
	"fmt"

	"aws-infra-auditor/internal/report"

	"github.com/spf13/cobra"
)

func newDiffCmd() *cobra.Command {
	var format string
	c := &cobra.Command{
		Use:   "diff <antigo.json> <novo.json>",
		Short: "Compare two JSON reports",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "text" && format != "json" {
				return fmt.Errorf("invalid format %q: use text or json", format)
			}
			cmd.SilenceUsage = true
			oldR, err := report.ReadJSON(args[0])
			if err != nil {
				return err
			}
			newR, err := report.ReadJSON(args[1])
			if err != nil {
				return err
			}
			d := report.Diff(oldR, newR)
			w := cmd.OutOrStdout()
			if format == "json" {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(d)
			}
			fmt.Fprintf(w, "New=%d Resolved=%d Unchanged=%d Unverified=%d\n", len(d.New), len(d.Resolved), d.Unchanged, d.Unverified)
			for _, f := range d.New {
				fmt.Fprintf(w, "+ [%s] %s %s\n", f.Severity, f.RuleID, f.ResourceID)
			}
			for _, f := range d.Resolved {
				fmt.Fprintf(w, "- [%s] %s %s\n", f.Severity, f.RuleID, f.ResourceID)
			}
			return nil
		},
	}
	c.Flags().StringVar(&format, "format", "text", "text or json")
	return c
}
