// Package guard brings repositories to the configured policy.
package guard

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/USA-RedDragon/repo-guard/internal/config"
	"github.com/USA-RedDragon/repo-guard/internal/github"
)

const (
	adminRoleID    = 5
	targetBranch   = "branch"
	defaultBranch  = "~DEFAULT_BRANCH"
	allBranches    = "~ALL"
	enforceActive  = "active"
	actorRole      = "RepositoryRole"
	actorIntegr    = "Integration"
	bypassAlways   = "always"
	ruleDeletion   = "deletion"
	ruleNonFF      = "non_fast_forward"
	rulePullReq    = "pull_request"
	skipPrivate    = "private"
	skipArchived   = "archived"
	rulesetCreated = "create ruleset "
)

// API is the GitHub calls the guard makes.
type API interface {
	InstallationRepos(ctx context.Context) ([]github.Repo, error)
	Repo(ctx context.Context, fullName string) (github.Repo, error)
	UpdateRepo(ctx context.Context, fullName string, changes map[string]any) error
	ForkApproval(ctx context.Context, fullName string) (string, error)
	SetForkApproval(ctx context.Context, fullName, policy string) error
	Rulesets(ctx context.Context, fullName string) ([]github.Ruleset, error)
	CreateRuleset(ctx context.Context, fullName string, rs github.Ruleset) error
	BranchProtected(ctx context.Context, fullName, branch string) (bool, error)
}

// Guard reconciles repositories against a policy.
type Guard struct {
	api    API
	policy config.Policy
	dryRun bool
	log    *slog.Logger
}

// New returns a Guard. With dryRun it only reports the changes it would make.
func New(api API, policy config.Policy, dryRun bool, log *slog.Logger) *Guard {
	return &Guard{api: api, policy: policy, dryRun: dryRun, log: log}
}

// Result is what reconciling one repository did.
type Result struct {
	Repo    string
	Skipped string
	Changes []string
	Err     error
}

// Reconcile brings one repository to the policy.
func (g *Guard) Reconcile(ctx context.Context, fullName string) Result {
	res := Result{Repo: fullName}
	repo, err := g.api.Repo(ctx, fullName)
	if err != nil {
		res.Err = fmt.Errorf("get repo: %w", err)
		return res
	}
	switch {
	case repo.Archived:
		res.Skipped = skipArchived
		return res
	case repo.Private:
		res.Skipped = skipPrivate
		return res
	}

	if !repo.Fork {
		if err := g.settings(ctx, repo, &res); err != nil {
			res.Err = err
			return res
		}
	}
	if err := g.forkApproval(ctx, repo, &res); err != nil {
		res.Err = err
		return res
	}
	if !repo.Fork && g.policy.Ruleset.Enabled && !g.excluded(repo.Name) {
		if err := g.ruleset(ctx, repo, &res); err != nil {
			res.Err = err
			return res
		}
	}
	return res
}

func (g *Guard) excluded(name string) bool {
	return slices.ContainsFunc(g.policy.Ruleset.Exclude, func(e string) bool { return strings.EqualFold(e, name) })
}

func (g *Guard) settings(ctx context.Context, repo github.Repo, res *Result) error {
	want := map[string]bool{
		"allow_merge_commit":     g.policy.AllowMergeCommit,
		"allow_squash_merge":     g.policy.AllowSquashMerge,
		"allow_rebase_merge":     g.policy.AllowRebaseMerge,
		"allow_auto_merge":       g.policy.AllowAutoMerge,
		"delete_branch_on_merge": g.policy.DeleteBranchOnMerge,
		"allow_update_branch":    g.policy.AllowUpdateBranch,
	}
	have := map[string]bool{
		"allow_merge_commit":     repo.AllowMergeCommit,
		"allow_squash_merge":     repo.AllowSquashMerge,
		"allow_rebase_merge":     repo.AllowRebaseMerge,
		"allow_auto_merge":       repo.AllowAutoMerge,
		"delete_branch_on_merge": repo.DeleteBranchOnMerge,
		"allow_update_branch":    repo.AllowUpdateBranch,
	}
	changes := map[string]any{}
	var names []string
	for k, v := range want {
		if have[k] != v {
			changes[k] = v
			names = append(names, fmt.Sprintf("%s=%t", k, v))
		}
	}
	if len(changes) == 0 {
		return nil
	}
	sort.Strings(names)
	if !g.dryRun {
		if err := g.api.UpdateRepo(ctx, repo.FullName, changes); err != nil {
			return fmt.Errorf("update repo: %w", err)
		}
	}
	res.Changes = append(res.Changes, names...)
	return nil
}

func (g *Guard) forkApproval(ctx context.Context, repo github.Repo, res *Result) error {
	have, err := g.api.ForkApproval(ctx, repo.FullName)
	if err != nil {
		return fmt.Errorf("get fork approval: %w", err)
	}
	if have == g.policy.ForkApproval {
		return nil
	}
	if !g.dryRun {
		if err := g.api.SetForkApproval(ctx, repo.FullName, g.policy.ForkApproval); err != nil {
			return fmt.Errorf("set fork approval: %w", err)
		}
	}
	res.Changes = append(res.Changes, "fork_approval="+g.policy.ForkApproval)
	return nil
}

func (g *Guard) ruleset(ctx context.Context, repo github.Repo, res *Result) error {
	existing, err := g.api.Rulesets(ctx, repo.FullName)
	if err != nil {
		return fmt.Errorf("list rulesets: %w", err)
	}
	for _, rs := range existing {
		if coversDefault(rs, repo.DefaultBranch) {
			return nil
		}
	}
	if repo.DefaultBranch != "" {
		protected, err := g.api.BranchProtected(ctx, repo.FullName, repo.DefaultBranch)
		if err != nil {
			return err
		}
		if protected {
			return nil
		}
	}
	if !g.dryRun {
		if err := g.api.CreateRuleset(ctx, repo.FullName, g.desiredRuleset()); err != nil {
			return fmt.Errorf("create ruleset: %w", err)
		}
	}
	res.Changes = append(res.Changes, rulesetCreated+g.policy.Ruleset.Name)
	return nil
}

func coversDefault(rs github.Ruleset, branch string) bool {
	if rs.Target != targetBranch || rs.Conditions == nil {
		return false
	}
	inc := rs.Conditions.RefName.Include
	return slices.Contains(inc, defaultBranch) || slices.Contains(inc, allBranches) ||
		(branch != "" && slices.Contains(inc, "refs/heads/"+branch))
}

func (g *Guard) desiredRuleset() github.Ruleset {
	bypass := []github.BypassActor{{ActorID: adminRoleID, ActorType: actorRole, BypassMode: bypassAlways}}
	if id := g.policy.Ruleset.BypassIntegration; id != 0 {
		bypass = append(bypass, github.BypassActor{ActorID: id, ActorType: actorIntegr, BypassMode: bypassAlways})
	}
	var methods []string
	if g.policy.AllowMergeCommit {
		methods = append(methods, "merge")
	}
	if g.policy.AllowSquashMerge {
		methods = append(methods, "squash")
	}
	if g.policy.AllowRebaseMerge {
		methods = append(methods, "rebase")
	}
	return github.Ruleset{
		Name:        g.policy.Ruleset.Name,
		Target:      targetBranch,
		Enforcement: enforceActive,
		Conditions:  &github.Conditions{RefName: github.RefName{Include: []string{defaultBranch}, Exclude: []string{}}},
		Bypass:      bypass,
		Rules: []github.Rule{
			{Type: ruleDeletion},
			{Type: ruleNonFF},
			{Type: rulePullReq, Parameters: map[string]any{
				"allowed_merge_methods":             methods,
				"dismiss_stale_reviews_on_push":     true,
				"require_code_owner_review":         false,
				"require_last_push_approval":        false,
				"required_approving_review_count":   0,
				"required_review_thread_resolution": true,
			}},
		},
	}
}

// Summary counts the outcomes of a sweep.
type Summary struct {
	Checked, Changed, Skipped, Failed int
}

// Sweep reconciles every repository the app can see, concurrency at a time.
func (g *Guard) Sweep(ctx context.Context, concurrency int) (Summary, error) {
	repos, err := g.api.InstallationRepos(ctx)
	if err != nil {
		return Summary{}, fmt.Errorf("list repositories: %w", err)
	}
	var (
		mu  sync.Mutex
		sum Summary
		wg  sync.WaitGroup
	)
	sem := make(chan struct{}, concurrency)
	for _, r := range repos {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res := g.Reconcile(ctx, r.FullName)
			g.Log(res)
			mu.Lock()
			defer mu.Unlock()
			sum.Checked++
			switch {
			case res.Err != nil:
				sum.Failed++
			case res.Skipped != "":
				sum.Skipped++
			case len(res.Changes) > 0:
				sum.Changed++
			}
		}()
	}
	wg.Wait()
	return sum, nil
}

// Log writes a reconcile result.
func (g *Guard) Log(res Result) {
	switch {
	case res.Err != nil:
		g.log.Error("reconcile failed", "repo", res.Repo, "error", res.Err)
	case res.Skipped != "":
		g.log.Debug("skipped", "repo", res.Repo, "reason", res.Skipped)
	case len(res.Changes) > 0:
		g.log.Info("reconciled", "repo", res.Repo, "changes", res.Changes, "dry_run", g.dryRun)
	default:
		g.log.Debug("already compliant", "repo", res.Repo)
	}
}
