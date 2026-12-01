package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/USA-RedDragon/configulator/v2"
	cpflag "github.com/USA-RedDragon/configulator/v2/flags/pflag"
	"github.com/USA-RedDragon/repo-guard/cmd"
	"github.com/USA-RedDragon/repo-guard/internal/config"
	"github.com/goccy/go-yaml"
)

// https://goreleaser.com/cookbooks/using-main.version/
//
//nolint:gochecknoglobals
var (
	version = "dev"
	commit  = "none"
)

func main() {
	rootCmd := cmd.NewCommand(version, commit)

	c := configulator.New(config.ConfigSchema()).
		WithEnvironmentVariables(&configulator.EnvironmentVariableOptions{
			Prefix:    "REPO_GUARD_",
			Separator: "_",
		}).
		WithFile(&configulator.FileOptions{
			Search: []string{"config.yaml"},
			Decoders: configulator.Decoders{
				".yaml": yaml.Unmarshal,
				".yml":  yaml.Unmarshal,
			},
		})
	cpflag.Bind(c, rootCmd.PersistentFlags(), config.ConfigPFlagHooks(), nil)

	rootCmd.SetContext(c.WithContext(context.Background()))

	if err := rootCmd.Execute(); err != nil {
		slog.Error("Encountered an error.", "error", err.Error())
		os.Exit(1)
	}
}
