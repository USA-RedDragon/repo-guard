package github

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

const pageSize = 100

// Repo is the part of a repository this tool reads.
type Repo struct {
	Name                string `json:"name"`
	FullName            string `json:"full_name"`
	DefaultBranch       string `json:"default_branch"`
	Private             bool   `json:"private"`
	Fork                bool   `json:"fork"`
	Archived            bool   `json:"archived"`
	AllowMergeCommit    bool   `json:"allow_merge_commit"`
	AllowSquashMerge    bool   `json:"allow_squash_merge"`
	AllowRebaseMerge    bool   `json:"allow_rebase_merge"`
	AllowAutoMerge      bool   `json:"allow_auto_merge"`
	DeleteBranchOnMerge bool   `json:"delete_branch_on_merge"`
	AllowUpdateBranch   bool   `json:"allow_update_branch"`
}

// Ruleset is a repository ruleset.
type Ruleset struct {
	ID          int64         `json:"id,omitempty"`
	Name        string        `json:"name"`
	Target      string        `json:"target"`
	Enforcement string        `json:"enforcement"`
	Conditions  *Conditions   `json:"conditions,omitempty"`
	Bypass      []BypassActor `json:"bypass_actors"`
	Rules       []Rule        `json:"rules"`
}

// Conditions selects the refs a ruleset applies to.
type Conditions struct {
	RefName RefName `json:"ref_name"`
}

// RefName lists ref patterns.
type RefName struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

// BypassActor may bypass a ruleset.
type BypassActor struct {
	ActorID    int64  `json:"actor_id"`
	ActorType  string `json:"actor_type"`
	BypassMode string `json:"bypass_mode"`
}

// Rule is one ruleset rule.
type Rule struct {
	Type       string         `json:"type"`
	Parameters map[string]any `json:"parameters,omitempty"`
}

// InstallationRepos lists every repository the app can see.
func (c *Client) InstallationRepos(ctx context.Context) ([]Repo, error) {
	var all []Repo
	for page := 1; ; page++ {
		var resp struct {
			Repositories []Repo `json:"repositories"`
		}
		path := "/installation/repositories?per_page=" + strconv.Itoa(pageSize) + "&page=" + strconv.Itoa(page)
		if err := c.Do(ctx, http.MethodGet, path, nil, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Repositories...)
		if len(resp.Repositories) < pageSize {
			return all, nil
		}
	}
}

// Repo fetches one repository.
func (c *Client) Repo(ctx context.Context, fullName string) (Repo, error) {
	var r Repo
	err := c.Do(ctx, http.MethodGet, "/repos/"+fullName, nil, &r)
	return r, err
}

// UpdateRepo changes repository settings.
func (c *Client) UpdateRepo(ctx context.Context, fullName string, changes map[string]any) error {
	return c.Do(ctx, http.MethodPatch, "/repos/"+fullName, changes, nil)
}

// ForkApproval returns the fork pull request approval policy.
func (c *Client) ForkApproval(ctx context.Context, fullName string) (string, error) {
	var resp struct {
		Policy string `json:"approval_policy"`
	}
	err := c.Do(ctx, http.MethodGet, "/repos/"+fullName+"/actions/permissions/fork-pr-contributor-approval", nil, &resp)
	return resp.Policy, err
}

// SetForkApproval sets the fork pull request approval policy.
func (c *Client) SetForkApproval(ctx context.Context, fullName, policy string) error {
	return c.Do(ctx, http.MethodPut, "/repos/"+fullName+"/actions/permissions/fork-pr-contributor-approval",
		map[string]string{"approval_policy": policy}, nil)
}

// Rulesets returns every branch ruleset of the repository with its conditions.
func (c *Client) Rulesets(ctx context.Context, fullName string) ([]Ruleset, error) {
	var list []Ruleset
	if err := c.Do(ctx, http.MethodGet, "/repos/"+fullName+"/rulesets?includes_parents=false&per_page=100", nil, &list); err != nil {
		return nil, err
	}
	out := make([]Ruleset, 0, len(list))
	for _, item := range list {
		var full Ruleset
		if err := c.Do(ctx, http.MethodGet, "/repos/"+fullName+"/rulesets/"+strconv.FormatInt(item.ID, 10), nil, &full); err != nil {
			return nil, err
		}
		out = append(out, full)
	}
	return out, nil
}

// CreateRuleset creates a ruleset.
func (c *Client) CreateRuleset(ctx context.Context, fullName string, rs Ruleset) error {
	return c.Do(ctx, http.MethodPost, "/repos/"+fullName+"/rulesets", rs, nil)
}

// BranchProtected reports whether classic branch protection exists on the branch.
func (c *Client) BranchProtected(ctx context.Context, fullName, branch string) (bool, error) {
	err := c.Do(ctx, http.MethodGet, "/repos/"+fullName+"/branches/"+url.PathEscape(branch)+"/protection", nil, nil)
	switch {
	case err == nil:
		return true, nil
	case IsStatus(err, http.StatusNotFound):
		return false, nil
	default:
		return false, fmt.Errorf("branch protection: %w", err)
	}
}
