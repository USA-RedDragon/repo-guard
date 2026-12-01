package guard_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/USA-RedDragon/repo-guard/internal/config"
	"github.com/USA-RedDragon/repo-guard/internal/github"
	"github.com/USA-RedDragon/repo-guard/internal/guard"
)

const branchTarget = "branch"

var errBoom = errors.New("boom")

type fakeAPI struct {
	mu         sync.Mutex
	repos      map[string]github.Repo
	forkPolicy map[string]string
	rulesets   map[string][]github.Ruleset
	protected  map[string]bool
	updates    map[string]map[string]any
	created    map[string]github.Ruleset
	policySet  map[string]string
	failRepo   string
}

func newFake(repos ...github.Repo) *fakeAPI {
	f := &fakeAPI{
		repos:      map[string]github.Repo{},
		forkPolicy: map[string]string{},
		rulesets:   map[string][]github.Ruleset{},
		protected:  map[string]bool{},
		updates:    map[string]map[string]any{},
		created:    map[string]github.Ruleset{},
		policySet:  map[string]string{},
	}
	for _, r := range repos {
		f.repos[r.FullName] = r
		f.forkPolicy[r.FullName] = config.ForkApprovalFirstTime
	}
	return f
}

func (f *fakeAPI) InstallationRepos(context.Context) ([]github.Repo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]github.Repo, 0, len(f.repos))
	for _, r := range f.repos {
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeAPI) Repo(_ context.Context, n string) (github.Repo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n == f.failRepo {
		return github.Repo{}, errBoom
	}
	return f.repos[n], nil
}

func (f *fakeAPI) UpdateRepo(_ context.Context, n string, c map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates[n] = c
	return nil
}

func (f *fakeAPI) ForkApproval(_ context.Context, n string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.forkPolicy[n], nil
}

func (f *fakeAPI) SetForkApproval(_ context.Context, n, p string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.policySet[n] = p
	return nil
}

func (f *fakeAPI) Rulesets(_ context.Context, n string) ([]github.Ruleset, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rulesets[n], nil
}

func (f *fakeAPI) CreateRuleset(_ context.Context, n string, rs github.Ruleset) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created[n] = rs
	return nil
}

func (f *fakeAPI) BranchProtected(_ context.Context, n, _ string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.protected[n], nil
}

func policy() config.Policy {
	return config.Policy{
		ForkApproval:        config.ForkApprovalAllExternal,
		AllowSquashMerge:    true,
		AllowRebaseMerge:    true,
		AllowAutoMerge:      true,
		DeleteBranchOnMerge: true,
		AllowUpdateBranch:   true,
		Ruleset:             config.Ruleset{Enabled: true, Name: "main", BypassIntegration: 2006392},
	}
}

func compliant(name string) github.Repo {
	return github.Repo{
		Name: name, FullName: "alice/" + name, DefaultBranch: "main",
		AllowSquashMerge: true, AllowRebaseMerge: true, AllowAutoMerge: true,
		DeleteBranchOnMerge: true, AllowUpdateBranch: true,
	}
}

func newGuard(f *fakeAPI, dry bool) *guard.Guard {
	return guard.New(f, policy(), dry, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestReconcileFixesEverything(t *testing.T) {
	t.Parallel()
	r := compliant("new")
	r.AllowMergeCommit = true
	r.AllowAutoMerge = false
	r.DeleteBranchOnMerge = false
	f := newFake(r)
	res := newGuard(f, false).Reconcile(context.Background(), "alice/new")
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	want := map[string]any{"allow_merge_commit": false, "allow_auto_merge": true, "delete_branch_on_merge": true}
	got := f.updates["alice/new"]
	if len(got) != len(want) {
		t.Fatalf("updates = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("update %s = %v, want %v", k, got[k], v)
		}
	}
	if f.policySet["alice/new"] != config.ForkApprovalAllExternal {
		t.Errorf("fork approval = %q", f.policySet["alice/new"])
	}
	rs, ok := f.created["alice/new"]
	if !ok {
		t.Fatal("ruleset not created")
	}
	if rs.Conditions.RefName.Include[0] != "~DEFAULT_BRANCH" || len(rs.Bypass) != 2 || len(rs.Rules) != 3 {
		t.Errorf("unexpected ruleset %+v", rs)
	}
	methods, _ := rs.Rules[2].Parameters["allowed_merge_methods"].([]string)
	if len(methods) != 2 || methods[0] != "squash" || methods[1] != "rebase" {
		t.Errorf("merge methods = %v", methods)
	}
	if len(res.Changes) != 5 {
		t.Errorf("changes = %v", res.Changes)
	}
}

func TestReconcileNoopWhenCompliant(t *testing.T) {
	t.Parallel()
	f := newFake(compliant("ok"))
	f.forkPolicy["alice/ok"] = config.ForkApprovalAllExternal
	f.rulesets["alice/ok"] = []github.Ruleset{{Target: branchTarget, Conditions: &github.Conditions{RefName: github.RefName{Include: []string{"~DEFAULT_BRANCH"}}}}}
	res := newGuard(f, false).Reconcile(context.Background(), "alice/ok")
	if res.Err != nil || len(res.Changes) != 0 || len(f.updates)+len(f.policySet)+len(f.created) != 0 {
		t.Fatalf("expected no writes: %+v %v %v %v", res, f.updates, f.policySet, f.created)
	}
}

func TestReconcileSkips(t *testing.T) {
	t.Parallel()
	priv := compliant("priv")
	priv.Private = true
	arch := compliant("arch")
	arch.Archived = true
	f := newFake(priv, arch)
	g := newGuard(f, false)
	if res := g.Reconcile(context.Background(), "alice/priv"); res.Skipped != "private" {
		t.Errorf("private: %+v", res)
	}
	if res := g.Reconcile(context.Background(), "alice/arch"); res.Skipped != "archived" {
		t.Errorf("archived: %+v", res)
	}
	if len(f.updates)+len(f.policySet)+len(f.created) != 0 {
		t.Error("skipped repos were written")
	}
}

func TestForkOnlyGetsForkApproval(t *testing.T) {
	t.Parallel()
	r := compliant("forked")
	r.Fork = true
	r.AllowMergeCommit = true
	f := newFake(r)
	res := newGuard(f, false).Reconcile(context.Background(), "alice/forked")
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	if len(f.updates) != 0 || len(f.created) != 0 {
		t.Error("fork got settings or ruleset")
	}
	if f.policySet["alice/forked"] != config.ForkApprovalAllExternal {
		t.Error("fork approval not set on fork")
	}
}

func TestRulesetSkippedWhenProtected(t *testing.T) {
	t.Parallel()
	covered := compliant("covered")
	classic := compliant("classic")
	other := compliant("other")
	f := newFake(covered, classic, other)
	f.rulesets["alice/covered"] = []github.Ruleset{{Target: branchTarget, Conditions: &github.Conditions{RefName: github.RefName{Include: []string{"refs/heads/main"}}}}}
	f.protected["alice/classic"] = true
	f.rulesets["alice/other"] = []github.Ruleset{{Target: branchTarget, Conditions: &github.Conditions{RefName: github.RefName{Include: []string{"refs/heads/fdroid"}}}}}
	g := newGuard(f, false)
	for _, n := range []string{"covered", "classic", "other"} {
		if res := g.Reconcile(context.Background(), "alice/"+n); res.Err != nil {
			t.Fatal(res.Err)
		}
	}
	if _, ok := f.created["alice/covered"]; ok {
		t.Error("created over an existing ruleset")
	}
	if _, ok := f.created["alice/classic"]; ok {
		t.Error("created over classic protection")
	}
	if _, ok := f.created["alice/other"]; !ok {
		t.Error("ruleset for another branch should not count")
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	t.Parallel()
	r := compliant("dry")
	r.AllowMergeCommit = true
	f := newFake(r)
	res := newGuard(f, true).Reconcile(context.Background(), "alice/dry")
	if len(res.Changes) != 3 {
		t.Errorf("changes = %v", res.Changes)
	}
	if len(f.updates)+len(f.policySet)+len(f.created) != 0 {
		t.Error("dry run wrote")
	}
}

func TestSweepSummary(t *testing.T) {
	t.Parallel()
	a := compliant("a")
	b := compliant("b")
	c := compliant("c")
	c.Private = true
	d := compliant("d")
	f := newFake(a, b, c, d)
	f.failRepo = "alice/d"
	f.forkPolicy["alice/b"] = config.ForkApprovalAllExternal
	f.rulesets["alice/b"] = []github.Ruleset{{Target: branchTarget, Conditions: &github.Conditions{RefName: github.RefName{Include: []string{"~ALL"}}}}}
	sum, err := newGuard(f, false).Sweep(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if sum != (guard.Summary{Checked: 4, Changed: 1, Skipped: 1, Failed: 1}) {
		t.Errorf("summary = %+v", sum)
	}
}

func TestRulesetExclude(t *testing.T) {
	t.Parallel()
	f := newFake(compliant("pushed-to"), compliant("normal"))
	p := policy()
	p.Ruleset.Exclude = []string{"Pushed-To"}
	g := guard.New(f, p, false, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, n := range []string{"pushed-to", "normal"} {
		if res := g.Reconcile(context.Background(), "alice/"+n); res.Err != nil {
			t.Fatal(res.Err)
		}
	}
	if _, ok := f.created["alice/pushed-to"]; ok {
		t.Error("excluded repo got a ruleset")
	}
	if _, ok := f.created["alice/normal"]; !ok {
		t.Error("other repo did not get a ruleset")
	}
	if f.policySet["alice/pushed-to"] == "" {
		t.Error("excluded repo should still get fork approval")
	}
}
