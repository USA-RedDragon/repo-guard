// Package config holds repo-guard's configuration.
package config

//go:generate go tool configulator -type Config

import (
	"errors"
	"fmt"
	"time"
)

// LogLevel is a log verbosity.
type LogLevel string

// Log levels.
const (
	LogLevelDebug LogLevel = "debug"
	LogLevelInfo  LogLevel = "info"
	LogLevelWarn  LogLevel = "warn"
	LogLevelError LogLevel = "error"
)

// Fork PR approval policies, as GitHub names them.
const (
	ForkApprovalFirstTimeNewToGitHub = "first_time_contributors_new_to_github"
	ForkApprovalFirstTime            = "first_time_contributors"
	ForkApprovalAllExternal          = "all_external_contributors"
)

// Config is repo-guard's configuration.
type Config struct {
	LogLevel LogLevel `name:"log-level" default:"info" description:"log level: debug, info, warn or error"`
	DryRun   bool     `name:"dry-run" default:"false" description:"log the changes that would be made without making them"`
	HTTP     HTTP     `name:"http"`
	GitHub   GitHub   `name:"github"`
	Sweep    Sweep    `name:"sweep"`
	Policy   Policy   `name:"policy"`
}

// HTTP is the webhook listener configuration.
type HTTP struct {
	Host string `name:"host" default:"[::]" description:"listen address"`
	Port uint16 `name:"port" short:"p" default:"8080" description:"listen port"`
}

// GitHub is the GitHub App and account configuration.
type GitHub struct {
	APIURL        string `name:"api-url" default:"https://api.github.com" description:"GitHub API base URL"`
	Owner         string `name:"owner" default:"USA-RedDragon" description:"account whose repositories are guarded"`
	AppID         int64  `name:"app-id" required:"true" description:"GitHub App ID"`
	PrivateKey    string `name:"private-key" required:"true" secret:"true" description:"GitHub App private key, PEM"`
	WebhookSecret string `name:"webhook-secret" required:"true" secret:"true" description:"secret GitHub signs webhook deliveries with"`
}

// Sweep is the periodic full check of every repository.
type Sweep struct {
	Interval    time.Duration `name:"interval" default:"24h" description:"time between full checks of every repository; 0 turns the periodic check off"`
	Concurrency int           `name:"concurrency" default:"4" description:"repositories checked at the same time"`
}

// Policy is the state every public, non-archived repository is held to.
type Policy struct {
	ForkApproval        string  `name:"fork-approval" default:"all_external_contributors" description:"who needs approval before fork pull request workflows run: first_time_contributors_new_to_github, first_time_contributors or all_external_contributors"`
	AllowMergeCommit    bool    `name:"allow-merge-commit" default:"false" description:"allow merge commits on pull requests"`
	AllowSquashMerge    bool    `name:"allow-squash-merge" default:"true" description:"allow squash merging pull requests"`
	AllowRebaseMerge    bool    `name:"allow-rebase-merge" default:"true" description:"allow rebase merging pull requests"`
	AllowAutoMerge      bool    `name:"allow-auto-merge" default:"true" description:"allow auto-merge on pull requests"`
	DeleteBranchOnMerge bool    `name:"delete-branch-on-merge" default:"true" description:"delete head branches after pull requests merge"`
	AllowUpdateBranch   bool    `name:"allow-update-branch" default:"true" description:"always suggest updating pull request branches"`
	Ruleset             Ruleset `name:"ruleset"`
}

// Ruleset is the default-branch ruleset created on repositories that have no protection.
type Ruleset struct {
	Enabled           bool     `name:"enabled" default:"true" description:"create a default-branch ruleset on repositories that have no ruleset or branch protection for it"`
	Name              string   `name:"name" default:"main" description:"name of the ruleset to create"`
	BypassIntegration int64    `name:"bypass-integration" default:"2006392" description:"GitHub App ID allowed to bypass the ruleset; 0 for none"`
	Exclude           []string `name:"exclude" description:"repository names that never get a ruleset, such as ones a workflow pushes to the default branch of"`
}

// ErrInvalid is returned for an invalid configuration value.
var ErrInvalid = errors.New("invalid configuration")

// Validate checks what tags can't. Load calls it after every layer.
func (c Config) Validate() error {
	switch c.LogLevel {
	case LogLevelDebug, LogLevelInfo, LogLevelWarn, LogLevelError:
	default:
		return fmt.Errorf("%w: log-level %q", ErrInvalid, c.LogLevel)
	}
	switch c.Policy.ForkApproval {
	case ForkApprovalFirstTimeNewToGitHub, ForkApprovalFirstTime, ForkApprovalAllExternal:
	default:
		return fmt.Errorf("%w: policy.fork-approval %q", ErrInvalid, c.Policy.ForkApproval)
	}
	if c.Sweep.Concurrency < 1 {
		return fmt.Errorf("%w: sweep.concurrency must be at least 1", ErrInvalid)
	}
	if !c.Policy.AllowSquashMerge && !c.Policy.AllowRebaseMerge && !c.Policy.AllowMergeCommit {
		return fmt.Errorf("%w: policy must allow at least one merge method", ErrInvalid)
	}
	return nil
}
