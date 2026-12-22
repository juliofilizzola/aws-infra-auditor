package cli

import (
	"fmt"
	"os"

	"aws-infra-auditor/internal/app"
	"aws-infra-auditor/internal/cache"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/spf13/cobra"
)

// scanFn is swapped in tests so they never touch AWS.
var scanFn = app.Scan

// openCache returns nil when REDIS_URL is unset: caching is optional.
func openCache(scope string) (*cache.Redis, error) {
	url := os.Getenv("REDIS_URL")
	if url == "" {
		return nil, nil
	}
	return cache.New(url, scope)
}

func newScanCmd() *cobra.Command {
	var regions, tags, formats, out string
	var conc int
	var clearCache bool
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
			rc, err := openCache("cli")
			if err != nil {
				return err
			}
			if rc != nil {
				defer rc.Close()
				p.Cache = rc
			}
			if clearCache {
				if rc == nil {
					return fmt.Errorf("--clear-cache needs REDIS_URL")
				}
				if err := rc.Clear(cmd.Context()); err != nil {
					return fmt.Errorf("clearing cache: %w", err)
				}
			}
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
			if rep.Cached {
				fmt.Fprintf(w, "from cache, scanned at %s (use --clear-cache to scan again)\n", rep.GeneratedAt.Local().Format("15:04:05"))
			}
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
	f.BoolVar(&clearCache, "clear-cache", false, "drop the CLI's cached reports before scanning (needs REDIS_URL)")
	return c
}
