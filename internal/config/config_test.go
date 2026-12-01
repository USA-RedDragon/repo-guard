package config_test

import (
	"errors"
	"testing"

	"github.com/USA-RedDragon/configulator/v2"
	"github.com/USA-RedDragon/repo-guard/internal/config"
)

func TestDefaults(t *testing.T) {
	t.Parallel()
	cfg, err := configulator.New(config.ConfigSchema()).Default()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	p := cfg.Policy
	if p.ForkApproval != config.ForkApprovalAllExternal || p.AllowMergeCommit || !p.AllowSquashMerge || !p.AllowRebaseMerge ||
		!p.AllowAutoMerge || !p.DeleteBranchOnMerge || !p.AllowUpdateBranch || !p.Ruleset.Enabled || p.Ruleset.BypassIntegration != 2006392 {
		t.Errorf("unexpected default policy %+v", p)
	}
	if cfg.GitHub.Owner != "USA-RedDragon" || cfg.DryRun {
		t.Errorf("unexpected defaults %+v", cfg)
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	base, err := configulator.New(config.ConfigSchema()).Default()
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*config.Config){
		"log level":     func(c *config.Config) { c.LogLevel = "loud" },
		"fork approval": func(c *config.Config) { c.Policy.ForkApproval = "nobody" },
		"concurrency":   func(c *config.Config) { c.Sweep.Concurrency = 0 },
		"no merge method": func(c *config.Config) {
			c.Policy.AllowSquashMerge, c.Policy.AllowRebaseMerge = false, false
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := base
			mutate(&cfg)
			if err := cfg.Validate(); !errors.Is(err, config.ErrInvalid) {
				t.Errorf("Validate() = %v, want ErrInvalid", err)
			}
		})
	}
}
