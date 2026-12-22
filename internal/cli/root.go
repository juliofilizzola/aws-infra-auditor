package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newRoot() *cobra.Command {
	root := &cobra.Command{Use: "auditor", Short: "Read-only AWS infrastructure auditor", SilenceErrors: true}
	root.PersistentFlags().String("profile", "", "AWS shared config profile")
	root.AddCommand(newScanCmd(), newDiffCmd(), newServeCmd())
	return root
}

func Execute() int { return run(newRoot()) }

func run(root *cobra.Command) int {
	if err := root.Execute(); err != nil {
		fmt.Fprintln(root.ErrOrStderr(), "error:", err)
		return 1
	}
	return 0
}
