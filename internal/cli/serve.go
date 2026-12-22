package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"aws-infra-auditor/internal/app"
	"aws-infra-auditor/internal/finding"
	"aws-infra-auditor/internal/server"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/spf13/cobra"
)

// apiScan is the scan the API runs, cached apart from the CLI's.
func apiScan(cfg aws.Config) (server.ScanFunc, error) {
	rc, err := openCache("web")
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, p app.ScanParams) (finding.Report, []string, error) {
		if rc != nil {
			p.Cache = rc
		}
		return scanFn(ctx, cfg, p)
	}, nil
}

func newServeCmd() *cobra.Command {
	var addr, dir string
	var allowed []string
	c := &cobra.Command{
		Use:   "serve",
		Short: "Serve the HTTP API used by the web front",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			profile, _ := cmd.Flags().GetString("profile")
			var opts []func(*config.LoadOptions) error
			if profile != "" {
				opts = append(opts, config.WithSharedConfigProfile(profile))
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			cfg, err := config.LoadDefaultConfig(ctx, opts...)
			if err != nil {
				return err
			}
			// Fail fast on bad credentials, like scan does.
			if _, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); err != nil {
				return fmt.Errorf("credenciais ausentes ou expiradas: %w", err)
			}
			run, err := apiScan(cfg)
			if err != nil {
				return err
			}
			srv := &http.Server{
				Addr: addr, Handler: server.New(dir, run, allowed),
				ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
				WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute,
			}
			errc := make(chan error, 1)
			go func() { errc <- srv.ListenAndServe() }()
			fmt.Fprintln(cmd.OutOrStdout(), "listening on", addr)
			select {
			case err := <-errc:
				return err
			case <-ctx.Done():
			}
			sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	c.Flags().StringVar(&addr, "addr", "127.0.0.1:8080", "listen address")
	c.Flags().StringVar(&dir, "reports-dir", "./reports", "directory with report files")
	c.Flags().StringSliceVar(&allowed, "allowed-hosts", nil, "extra Host names accepted besides localhost, 127.0.0.1 and ::1 (e.g. a Docker service name)")
	return c
}
