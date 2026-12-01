// Package cmd is repo-guard's command line.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/USA-RedDragon/configulator/v2"
	"github.com/USA-RedDragon/repo-guard/internal/config"
	"github.com/USA-RedDragon/repo-guard/internal/github"
	"github.com/USA-RedDragon/repo-guard/internal/guard"
	"github.com/USA-RedDragon/repo-guard/internal/server"
	"github.com/lmittmann/tint"
	"github.com/spf13/cobra"
)

// ErrSweepFailures is returned when a one-off sweep could not bring every repository to the policy.
var ErrSweepFailures = errors.New("some repositories failed")

// NewCommand returns the root command.
func NewCommand(version, commit string) *cobra.Command {
	root := &cobra.Command{
		Use:               "repo-guard",
		Short:             "Keeps repository settings, fork approval and rulesets at a fixed policy",
		Version:           fmt.Sprintf("%s - %s", version, commit),
		Annotations:       map[string]string{"version": version, "commit": commit},
		RunE:              runServe,
		SilenceErrors:     true,
		SilenceUsage:      true,
		DisableAutoGenTag: true,
	}
	root.AddCommand(&cobra.Command{
		Use:           "sweep",
		Short:         "Check every repository once and exit",
		Args:          cobra.NoArgs,
		RunE:          runSweep,
		SilenceErrors: true,
		SilenceUsage:  true,
	})
	return root
}

func setup(cmd *cobra.Command) (*config.Config, *guard.Guard, *slog.Logger, error) {
	c, err := configulator.FromContext[config.Config](cmd.Context())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("get config from context: %w", err)
	}
	cfg, err := c.Load()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load config: %w", err)
	}
	level := map[config.LogLevel]slog.Level{
		config.LogLevelDebug: slog.LevelDebug,
		config.LogLevelInfo:  slog.LevelInfo,
		config.LogLevelWarn:  slog.LevelWarn,
		config.LogLevelError: slog.LevelError,
	}[cfg.LogLevel]
	log := slog.New(tint.NewTextHandler(os.Stdout, &tint.Options{Level: level}))
	slog.SetDefault(log)
	client, err := github.NewClient(cfg.GitHub.APIURL, cfg.GitHub.AppID, cfg.GitHub.PrivateKey, cfg.GitHub.Owner)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create github client: %w", err)
	}
	return cfg, guard.New(client, cfg.Policy, cfg.DryRun, log), log, nil
}

func runServe(cmd *cobra.Command, _ []string) error {
	cfg, g, log, err := setup(cmd)
	if err != nil {
		return err
	}
	log.Info("repo-guard", "version", cmd.Annotations["version"], "dry_run", cfg.DryRun)
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	srv := server.New(g, cfg.GitHub.Owner, cfg.GitHub.WebhookSecret, cfg.HTTP.Host, cfg.HTTP.Port,
		cfg.Sweep.Interval, cfg.Sweep.Concurrency, log)
	return srv.Run(ctx)
}

func runSweep(cmd *cobra.Command, _ []string) error {
	cfg, g, log, err := setup(cmd)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	sum, err := g.Sweep(ctx, cfg.Sweep.Concurrency)
	if err != nil {
		return err
	}
	log.Info("sweep finished", "checked", sum.Checked, "changed", sum.Changed, "skipped", sum.Skipped, "failed", sum.Failed, "dry_run", cfg.DryRun)
	if sum.Failed > 0 {
		return fmt.Errorf("%w: %d", ErrSweepFailures, sum.Failed)
	}
	return nil
}
