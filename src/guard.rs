//! Brings repositories to the configured policy.

use std::future::Future;
use std::sync::Arc;

use serde_json::json;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

use crate::config::Policy;
use crate::github::{
    self, BypassActor, Client, Conditions, Protection, RefName, Repo, Rule, Ruleset,
};

const ADMIN_ROLE_ID: u64 = 5;
const DEFAULT_BRANCH: &str = "~DEFAULT_BRANCH";
const ALL_BRANCHES: &str = "~ALL";

/// The GitHub calls the guard makes.
pub trait Api: Send + Sync + 'static {
    fn installation_repos(&self) -> impl Future<Output = github::Result<Vec<Repo>>> + Send;
    fn repo(&self, full_name: &str) -> impl Future<Output = github::Result<Repo>> + Send;
    fn update_repo(
        &self,
        full_name: &str,
        changes: &serde_json::Value,
    ) -> impl Future<Output = github::Result<()>> + Send;
    fn fork_approval(&self, full_name: &str)
    -> impl Future<Output = github::Result<String>> + Send;
    fn set_fork_approval(
        &self,
        full_name: &str,
        policy: &str,
    ) -> impl Future<Output = github::Result<()>> + Send;
    fn rulesets(
        &self,
        full_name: &str,
    ) -> impl Future<Output = github::Result<Vec<Ruleset>>> + Send;
    fn create_ruleset(
        &self,
        full_name: &str,
        ruleset: &Ruleset,
    ) -> impl Future<Output = github::Result<()>> + Send;
    fn branch_protection(
        &self,
        full_name: &str,
        branch: &str,
    ) -> impl Future<Output = github::Result<Option<Protection>>> + Send;
    fn delete_branch_protection(
        &self,
        full_name: &str,
        branch: &str,
    ) -> impl Future<Output = github::Result<()>> + Send;
}

impl Api for Client {
    async fn installation_repos(&self) -> github::Result<Vec<Repo>> {
        Client::installation_repos(self).await
    }
    async fn repo(&self, full_name: &str) -> github::Result<Repo> {
        Client::repo(self, full_name).await
    }
    async fn update_repo(
        &self,
        full_name: &str,
        changes: &serde_json::Value,
    ) -> github::Result<()> {
        Client::update_repo(self, full_name, changes).await
    }
    async fn fork_approval(&self, full_name: &str) -> github::Result<String> {
        Client::fork_approval(self, full_name).await
    }
    async fn set_fork_approval(&self, full_name: &str, policy: &str) -> github::Result<()> {
        Client::set_fork_approval(self, full_name, policy).await
    }
    async fn rulesets(&self, full_name: &str) -> github::Result<Vec<Ruleset>> {
        Client::rulesets(self, full_name).await
    }
    async fn create_ruleset(&self, full_name: &str, ruleset: &Ruleset) -> github::Result<()> {
        Client::create_ruleset(self, full_name, ruleset).await
    }
    async fn branch_protection(
        &self,
        full_name: &str,
        branch: &str,
    ) -> github::Result<Option<Protection>> {
        Client::branch_protection(self, full_name, branch).await
    }
    async fn delete_branch_protection(&self, full_name: &str, branch: &str) -> github::Result<()> {
        Client::delete_branch_protection(self, full_name, branch).await
    }
}

/// What reconciling one repository did.
#[derive(Debug)]
pub struct Outcome {
    pub repo: String,
    pub skipped: Option<&'static str>,
    pub changes: Vec<String>,
    pub warnings: Vec<String>,
    pub error: Option<github::Error>,
}

/// The outcomes of a sweep, counted.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub checked: usize,
    pub changed: usize,
    pub skipped: usize,
    pub failed: usize,
}

/// Reconciles repositories against a policy.
pub struct Guard<A: Api> {
    api: A,
    policy: Policy,
    dry_run: bool,
}

impl<A: Api> Guard<A> {
    /// With `dry_run` the guard only reports the changes it would make.
    pub fn new(api: A, policy: Policy, dry_run: bool) -> Self {
        Self {
            api,
            policy,
            dry_run,
        }
    }

    /// Brings one repository to the policy.
    pub async fn reconcile(&self, full_name: &str) -> Outcome {
        let mut out = Outcome {
            repo: full_name.to_string(),
            skipped: None,
            changes: Vec::new(),
            warnings: Vec::new(),
            error: None,
        };
        match self.run(full_name, &mut out).await {
            Ok(()) => {}
            Err(e) => out.error = Some(e),
        }
        out
    }

    async fn run(&self, full_name: &str, out: &mut Outcome) -> github::Result<()> {
        let repo = self.api.repo(full_name).await?;
        if repo.archived {
            out.skipped = Some("archived");
            return Ok(());
        }
        if repo.private {
            out.skipped = Some("private");
            return Ok(());
        }
        if !repo.fork {
            self.settings(&repo, out).await?;
        }
        self.fork_approval(&repo, out).await?;
        if !repo.fork && self.policy.ruleset.enabled && !self.excluded(&repo.name) {
            self.ruleset(&repo, out).await?;
        }
        Ok(())
    }

    fn excluded(&self, name: &str) -> bool {
        self.policy
            .ruleset
            .exclude
            .iter()
            .any(|e| e.eq_ignore_ascii_case(name))
    }

    async fn settings(&self, repo: &Repo, out: &mut Outcome) -> github::Result<()> {
        let p = &self.policy;
        let fields = [
            (
                "allow_auto_merge",
                repo.allow_auto_merge,
                p.allow_auto_merge,
            ),
            (
                "allow_merge_commit",
                repo.allow_merge_commit,
                p.allow_merge_commit,
            ),
            (
                "allow_rebase_merge",
                repo.allow_rebase_merge,
                p.allow_rebase_merge,
            ),
            (
                "allow_squash_merge",
                repo.allow_squash_merge,
                p.allow_squash_merge,
            ),
            (
                "allow_update_branch",
                repo.allow_update_branch,
                p.allow_update_branch,
            ),
            (
                "delete_branch_on_merge",
                repo.delete_branch_on_merge,
                p.delete_branch_on_merge,
            ),
        ];
        let mut changes = serde_json::Map::new();
        let mut names = Vec::new();
        for (key, have, want) in fields {
            if have != want {
                changes.insert(key.to_string(), json!(want));
                names.push(format!("{key}={want}"));
            }
        }
        if names.is_empty() {
            return Ok(());
        }
        if !self.dry_run {
            self.api
                .update_repo(&repo.full_name, &serde_json::Value::Object(changes))
                .await?;
        }
        out.changes.extend(names);
        Ok(())
    }

    async fn fork_approval(&self, repo: &Repo, out: &mut Outcome) -> github::Result<()> {
        let have = self.api.fork_approval(&repo.full_name).await?;
        if have == self.policy.fork_approval {
            return Ok(());
        }
        if !self.dry_run {
            self.api
                .set_fork_approval(&repo.full_name, &self.policy.fork_approval)
                .await?;
        }
        out.changes
            .push(format!("fork_approval={}", self.policy.fork_approval));
        Ok(())
    }

    async fn ruleset(&self, repo: &Repo, out: &mut Outcome) -> github::Result<()> {
        let existing = self.api.rulesets(&repo.full_name).await?;
        if existing
            .iter()
            .any(|rs| covers_default(rs, &repo.default_branch))
        {
            return Ok(());
        }
        let classic = if repo.default_branch.is_empty() {
            None
        } else {
            self.api
                .branch_protection(&repo.full_name, &repo.default_branch)
                .await?
        };
        let Some(classic) = classic else {
            if !self.dry_run {
                self.api
                    .create_ruleset(&repo.full_name, &self.desired_ruleset())
                    .await?;
            }
            out.changes
                .push(format!("create ruleset {}", self.policy.ruleset.name));
            return Ok(());
        };
        if !self.policy.ruleset.convert_classic {
            return Ok(());
        }
        let ruleset = match self.converted_ruleset(&classic) {
            Ok(rs) => rs,
            Err(reason) => {
                out.warnings
                    .push(format!("classic protection not converted: {reason}"));
                return Ok(());
            }
        };
        if !self.dry_run {
            self.api.create_ruleset(&repo.full_name, &ruleset).await?;
            self.api
                .delete_branch_protection(&repo.full_name, &repo.default_branch)
                .await?;
        }
        out.changes.push(format!(
            "convert classic protection to ruleset {}",
            self.policy.ruleset.name
        ));
        if classic.required_pull_request_reviews.is_none()
            && Protection::on(&classic.required_conversation_resolution)
        {
            out.warnings.push(
                "conversation resolution dropped: rulesets only enforce it with required pull requests".into(),
            );
        }
        Ok(())
    }

    fn bypass_actors(&self) -> Vec<BypassActor> {
        let mut bypass = vec![BypassActor {
            actor_id: Some(ADMIN_ROLE_ID),
            actor_type: "RepositoryRole".into(),
            bypass_mode: "always".into(),
        }];
        if self.policy.ruleset.bypass_integration != 0 {
            bypass.push(BypassActor {
                actor_id: Some(self.policy.ruleset.bypass_integration),
                actor_type: "Integration".into(),
                bypass_mode: "always".into(),
            });
        }
        bypass
    }

    fn merge_methods(&self) -> Vec<&'static str> {
        let p = &self.policy;
        [
            (p.allow_merge_commit, "merge"),
            (p.allow_squash_merge, "squash"),
            (p.allow_rebase_merge, "rebase"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect()
    }

    fn base_ruleset(&self, rules: Vec<Rule>) -> Ruleset {
        Ruleset {
            id: 0,
            name: self.policy.ruleset.name.clone(),
            target: "branch".into(),
            enforcement: "active".into(),
            conditions: Some(Conditions {
                ref_name: RefName {
                    include: vec![DEFAULT_BRANCH.into()],
                    exclude: Vec::new(),
                },
            }),
            bypass: self.bypass_actors(),
            rules,
        }
    }

    /// The ruleset that enforces what the classic protection does, with admins and the bypass app exempt.
    pub fn converted_ruleset(&self, p: &Protection) -> Result<Ruleset, &'static str> {
        if Protection::on(&p.enforce_admins) {
            return Err("it applies to admins, which a ruleset with admin bypass would not");
        }
        if p.restrictions.is_some() {
            return Err("it restricts who can push");
        }
        if Protection::on(&p.lock_branch) {
            return Err("the branch is locked");
        }
        if Protection::on(&p.block_creations) {
            return Err("it blocks branch creation");
        }
        let mut rules = Vec::new();
        if !Protection::on(&p.allow_deletions) {
            rules.push(Rule {
                kind: "deletion".into(),
                parameters: None,
            });
        }
        if !Protection::on(&p.allow_force_pushes) {
            rules.push(Rule {
                kind: "non_fast_forward".into(),
                parameters: None,
            });
        }
        if Protection::on(&p.required_linear_history) {
            rules.push(Rule {
                kind: "required_linear_history".into(),
                parameters: None,
            });
        }
        if Protection::on(&p.required_signatures) {
            rules.push(Rule {
                kind: "required_signatures".into(),
                parameters: None,
            });
        }
        if let Some(sc) = &p.required_status_checks
            && !sc.checks.is_empty()
        {
            let checks: Vec<serde_json::Value> = sc
                .checks
                .iter()
                .map(|c| match c.app_id {
                    Some(id) if id > 0 => json!({"context": c.context, "integration_id": id}),
                    _ => json!({"context": c.context}),
                })
                .collect();
            rules.push(Rule {
                kind: "required_status_checks".into(),
                parameters: Some(json!({
                    "strict_required_status_checks_policy": sc.strict,
                    "do_not_enforce_on_create": false,
                    "required_status_checks": checks,
                })),
            });
        }
        if let Some(r) = &p.required_pull_request_reviews {
            rules.push(Rule {
                kind: "pull_request".into(),
                parameters: Some(json!({
                    "allowed_merge_methods": self.merge_methods(),
                    "dismiss_stale_reviews_on_push": r.dismiss_stale_reviews,
                    "require_code_owner_review": r.require_code_owner_reviews,
                    "require_last_push_approval": r.require_last_push_approval,
                    "required_approving_review_count": r.required_approving_review_count,
                    "required_review_thread_resolution": Protection::on(&p.required_conversation_resolution),
                })),
            });
        }
        if rules.is_empty() {
            return Err("it enforces nothing a ruleset can hold");
        }
        Ok(self.base_ruleset(rules))
    }

    fn desired_ruleset(&self) -> Ruleset {
        self.base_ruleset(vec![
            Rule {
                kind: "deletion".into(),
                parameters: None,
            },
            Rule {
                kind: "non_fast_forward".into(),
                parameters: None,
            },
            Rule {
                kind: "pull_request".into(),
                parameters: Some(json!({
                    "allowed_merge_methods": self.merge_methods(),
                    "dismiss_stale_reviews_on_push": true,
                    "require_code_owner_review": false,
                    "require_last_push_approval": false,
                    "required_approving_review_count": 0,
                    "required_review_thread_resolution": true,
                })),
            },
        ])
    }

    /// Logs an outcome at the level it deserves.
    pub fn log(&self, out: &Outcome) {
        for w in &out.warnings {
            warn!(repo = %out.repo, warning = %w, "needs a look");
        }
        if let Some(e) = &out.error {
            error!(repo = %out.repo, error = %e, "reconcile failed");
        } else if let Some(reason) = out.skipped {
            debug!(repo = %out.repo, reason, "skipped");
        } else if !out.changes.is_empty() {
            info!(repo = %out.repo, changes = ?out.changes, dry_run = self.dry_run, "reconciled");
        } else {
            debug!(repo = %out.repo, "already compliant");
        }
    }

    /// Reconciles every repository the app can see, `concurrency` at a time.
    pub async fn sweep(self: &Arc<Self>, concurrency: usize) -> github::Result<Summary> {
        let repos = self.api.installation_repos().await?;
        let sem = Arc::new(Semaphore::new(concurrency.max(1)));
        let mut set = JoinSet::new();
        for repo in repos {
            let guard = Arc::clone(self);
            let sem = Arc::clone(&sem);
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                let out = guard.reconcile(&repo.full_name).await;
                guard.log(&out);
                out
            });
        }
        let mut sum = Summary::default();
        while let Some(joined) = set.join_next().await {
            let Ok(out) = joined else {
                sum.failed += 1;
                continue;
            };
            sum.checked += 1;
            if out.error.is_some() {
                sum.failed += 1;
            } else if out.skipped.is_some() {
                sum.skipped += 1;
            } else if !out.changes.is_empty() {
                sum.changed += 1;
            }
        }
        Ok(sum)
    }
}

fn covers_default(rs: &Ruleset, branch: &str) -> bool {
    if rs.target != "branch" {
        return false;
    }
    let Some(cond) = &rs.conditions else {
        return false;
    };
    let inc = &cond.ref_name.include;
    inc.iter().any(|i| i == DEFAULT_BRANCH || i == ALL_BRANCHES)
        || (!branch.is_empty() && inc.iter().any(|i| *i == format!("refs/heads/{branch}")))
}
