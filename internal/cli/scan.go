package cli

import (
	"fmt"

	"aws-infra-auditor/internal/app"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/spf13/cobra"
)

// scanFn is swapped in tests so they never touch AWS.
var scanFn = app.Scan

func newScanCmd() *cobra.Command {
	var regions, tags, formats, out string
	var conc int
	c := &cobra.Command{
		Use:   "scan",
		Short: "Scan the account and write reports",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p := app.ScanParams{
				Regions: regions, RequiredTags: app.SplitList(tags),
				Formats: app.SplitList(formats), OutDir: out, Concurrency: conc,
			}
			// Flag problems are usage errors: cobra prints usage for them.
			if err := app.ValidateFormats(p.Formats); err != nil {
				return err
			}
			cmd.SilenceUsage = true
			profile, _ := cmd.Flags().GetString("profile")
			var opts []func(*config.LoadOptions) error
			if profile != "" {
				opts = append(opts, config.WithSharedConfigProfile(profile))
			}
			cfg, err := config.LoadDefaultConfig(cmd.Context(), opts...)
			if err != nil {
				return err
			}
			rep, files, err := scanFn(cmd.Context(), cfg, p)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "account %s, regions %v\n", rep.AccountID, rep.Regions)
			for _, s := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"} {
				fmt.Fprintf(w, "%-8s %d\n", s, rep.Summary[s])
			}
			fmt.Fprintf(w, "resources %d, scan errors %d\n", len(rep.Resources), len(rep.Errors))
			for _, f := range files {
				fmt.Fprintln(w, "wrote:", f)
			}
			if app.AllFailed(rep) {
				return fmt.Errorf("every scan job failed (first: %s)", rep.Errors[0].Message)
			}
			return nil
		},
	}
	f := c.Flags()
	f.StringVar(&regions, "regions", "", "comma-separated regions or \"all\" (default: configured region)")
	f.StringVar(&tags, "required-tags", "Owner,Environment", "tags every resource must have")
	f.StringVar(&formats, "format", "json", "report formats: json,html")
	f.StringVar(&out, "out", "./reports", "output directory")
	f.IntVar(&conc, "concurrency", 4, "parallel scan jobs")
	return c
}
