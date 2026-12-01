use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use repo_guard::config::{
    FORK_APPROVAL_ALL_EXTERNAL, FORK_APPROVAL_FIRST_TIME, Policy, RulesetPolicy,
};
use repo_guard::github::{
    self, Check, Conditions, Enabled, Protection, RefName, Repo, Reviews, Ruleset, StatusChecks,
};
use repo_guard::guard::{Api, Guard, Summary};
use serde_json::{Value, json};

#[derive(Default)]
struct State {
    repos: HashMap<String, Repo>,
    fork_policy: HashMap<String, String>,
    rulesets: HashMap<String, Vec<Ruleset>>,
    protected: HashMap<String, Protection>,
    unprotected: Vec<String>,
    updates: HashMap<String, Value>,
    created: HashMap<String, Ruleset>,
    policy_set: HashMap<String, String>,
    fail: Option<String>,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<State>>);

impl Fake {
    fn with(repos: Vec<Repo>) -> Self {
        let f = Fake::default();
        {
            let mut s = f.0.lock().unwrap();
            for r in repos {
                s.fork_policy
                    .insert(r.full_name.clone(), FORK_APPROVAL_FIRST_TIME.to_string());
                s.repos.insert(r.full_name.clone(), r);
            }
        }
        f
    }
    fn state<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.0.lock().unwrap())
    }
    fn writes(&self) -> usize {
        self.state(|s| s.updates.len() + s.created.len() + s.policy_set.len() + s.unprotected.len())
    }
}

fn boom() -> github::Error {
    github::Error::Api {
        method: reqwest::Method::GET,
        path: "/x".into(),
        status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        message: "boom".into(),
    }
}

impl Api for Fake {
    async fn installation_repos(&self) -> github::Result<Vec<Repo>> {
        Ok(self.state(|s| s.repos.values().cloned().collect()))
    }
    async fn repo(&self, n: &str) -> github::Result<Repo> {
        self.state(|s| {
            if s.fail.as_deref() == Some(n) {
                Err(boom())
            } else {
                Ok(s.repos[n].clone())
            }
        })
    }
    async fn update_repo(&self, n: &str, c: &Value) -> github::Result<()> {
        self.state(|s| s.updates.insert(n.into(), c.clone()));
        Ok(())
    }
    async fn fork_approval(&self, n: &str) -> github::Result<String> {
        Ok(self.state(|s| s.fork_policy[n].clone()))
    }
    async fn set_fork_approval(&self, n: &str, p: &str) -> github::Result<()> {
        self.state(|s| s.policy_set.insert(n.into(), p.into()));
        Ok(())
    }
    async fn rulesets(&self, n: &str) -> github::Result<Vec<Ruleset>> {
        Ok(self.state(|s| s.rulesets.get(n).cloned().unwrap_or_default()))
    }
    async fn create_ruleset(&self, n: &str, r: &Ruleset) -> github::Result<()> {
        self.state(|s| s.created.insert(n.into(), r.clone()));
        Ok(())
    }
    async fn branch_protection(&self, n: &str, _: &str) -> github::Result<Option<Protection>> {
        Ok(self.state(|s| s.protected.get(n).cloned()))
    }
    async fn delete_branch_protection(&self, n: &str, _: &str) -> github::Result<()> {
        self.state(|s| {
            s.protected.remove(n);
            s.unprotected.push(n.into());
        });
        Ok(())
    }
}

fn policy() -> Policy {
    Policy {
        fork_approval: FORK_APPROVAL_ALL_EXTERNAL.into(),
        allow_squash_merge: true,
        allow_rebase_merge: true,
        allow_auto_merge: true,
        delete_branch_on_merge: true,
        allow_update_branch: true,
        ruleset: RulesetPolicy {
            enabled: true,
            name: "main".into(),
            bypass_integration: 2006392,
            convert_classic: true,
            exclude: Vec::new(),
        },
        ..Policy::default()
    }
}

fn compliant(name: &str) -> Repo {
    Repo {
        name: name.into(),
        full_name: format!("alice/{name}"),
        default_branch: "main".into(),
        allow_squash_merge: true,
        allow_rebase_merge: true,
        allow_auto_merge: true,
        delete_branch_on_merge: true,
        allow_update_branch: true,
        ..Repo::default()
    }
}

fn covering(include: &str) -> Ruleset {
    Ruleset {
        target: "branch".into(),
        conditions: Some(Conditions {
            ref_name: RefName {
                include: vec![include.into()],
                exclude: Vec::new(),
            },
        }),
        ..Ruleset::default()
    }
}

#[tokio::test]
async fn fixes_everything_on_a_new_repo() {
    let mut r = compliant("new");
    r.allow_merge_commit = true;
    r.allow_auto_merge = false;
    r.delete_branch_on_merge = false;
    let f = Fake::with(vec![r]);
    let out = Guard::new(f.clone(), policy(), false)
        .reconcile("alice/new")
        .await;
    assert!(out.error.is_none());
    f.state(|s| {
        assert_eq!(
            s.updates["alice/new"],
            json!({"allow_merge_commit": false, "allow_auto_merge": true, "delete_branch_on_merge": true})
        );
        assert_eq!(s.policy_set["alice/new"], FORK_APPROVAL_ALL_EXTERNAL);
        let rs = &s.created["alice/new"];
        assert_eq!(rs.conditions.as_ref().unwrap().ref_name.include, ["~DEFAULT_BRANCH"]);
        assert_eq!(rs.bypass.len(), 2);
        assert_eq!(rs.rules.len(), 3);
        assert_eq!(
            rs.rules[2].parameters.as_ref().unwrap()["allowed_merge_methods"],
            json!(["squash", "rebase"])
        );
    });
    assert_eq!(out.changes.len(), 5);
}

#[tokio::test]
async fn compliant_repo_is_left_alone() {
    let f = Fake::with(vec![compliant("ok")]);
    f.state(|s| {
        s.fork_policy
            .insert("alice/ok".into(), FORK_APPROVAL_ALL_EXTERNAL.into());
        s.rulesets
            .insert("alice/ok".into(), vec![covering("~DEFAULT_BRANCH")]);
    });
    let out = Guard::new(f.clone(), policy(), false)
        .reconcile("alice/ok")
        .await;
    assert!(out.error.is_none() && out.changes.is_empty());
    assert_eq!(f.writes(), 0);
}

#[tokio::test]
async fn private_and_archived_repos_are_skipped() {
    let mut p = compliant("priv");
    p.private = true;
    let mut a = compliant("arch");
    a.archived = true;
    let f = Fake::with(vec![p, a]);
    let g = Guard::new(f.clone(), policy(), false);
    assert_eq!(g.reconcile("alice/priv").await.skipped, Some("private"));
    assert_eq!(g.reconcile("alice/arch").await.skipped, Some("archived"));
    assert_eq!(f.writes(), 0);
}

#[tokio::test]
async fn forks_only_get_fork_approval() {
    let mut r = compliant("forked");
    r.fork = true;
    r.allow_merge_commit = true;
    let f = Fake::with(vec![r]);
    Guard::new(f.clone(), policy(), false)
        .reconcile("alice/forked")
        .await;
    f.state(|s| {
        assert!(s.updates.is_empty() && s.created.is_empty());
        assert_eq!(s.policy_set["alice/forked"], FORK_APPROVAL_ALL_EXTERNAL);
    });
}

fn on() -> Option<Enabled> {
    Some(Enabled { enabled: true })
}

fn classic() -> Protection {
    Protection {
        required_status_checks: Some(StatusChecks {
            strict: true,
            checks: vec![Check {
                context: "docker / docker".into(),
                app_id: Some(15368),
            }],
        }),
        required_pull_request_reviews: Some(Reviews {
            dismiss_stale_reviews: true,
            ..Reviews::default()
        }),
        required_linear_history: on(),
        allow_force_pushes: on(),
        required_conversation_resolution: on(),
        ..Protection::default()
    }
}

#[tokio::test]
async fn existing_ruleset_for_the_default_branch_is_kept() {
    let f = Fake::with(vec![compliant("covered"), compliant("other")]);
    f.state(|s| {
        s.rulesets
            .insert("alice/covered".into(), vec![covering("refs/heads/main")]);
        s.rulesets
            .insert("alice/other".into(), vec![covering("refs/heads/fdroid")]);
    });
    let g = Guard::new(f.clone(), policy(), false);
    for n in ["covered", "other"] {
        assert!(g.reconcile(&format!("alice/{n}")).await.error.is_none());
    }
    f.state(|s| {
        assert!(!s.created.contains_key("alice/covered"));
        assert!(s.created.contains_key("alice/other"));
    });
}

#[tokio::test]
async fn classic_protection_is_converted_with_the_same_rules() {
    let f = Fake::with(vec![compliant("classic")]);
    f.state(|s| {
        s.protected.insert("alice/classic".into(), classic());
    });
    let out = Guard::new(f.clone(), policy(), false)
        .reconcile("alice/classic")
        .await;
    assert!(out.error.is_none() && out.warnings.is_empty(), "{out:?}");
    assert!(
        out.changes
            .contains(&"convert classic protection to ruleset main".to_string())
    );
    f.state(|s| {
        assert_eq!(s.unprotected, ["alice/classic"]);
        let rs = &s.created["alice/classic"];
        let kinds: Vec<&str> = rs.rules.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "deletion",
                "required_linear_history",
                "required_status_checks",
                "pull_request"
            ]
        );
        assert_eq!(
            rs.rules[2].parameters.as_ref().unwrap(),
            &json!({
                "strict_required_status_checks_policy": true,
                "do_not_enforce_on_create": false,
                "required_status_checks": [{"context": "docker / docker", "integration_id": 15368}],
            })
        );
        let pr = rs.rules[3].parameters.as_ref().unwrap();
        assert_eq!(pr["required_review_thread_resolution"], json!(true));
        assert_eq!(pr["dismiss_stale_reviews_on_push"], json!(true));
        assert_eq!(pr["allowed_merge_methods"], json!(["squash", "rebase"]));
        assert_eq!(rs.bypass.len(), 2);
    });
}

#[tokio::test]
async fn classic_protection_that_blocks_force_pushes_keeps_blocking_them() {
    let f = Fake::with(vec![compliant("strict")]);
    let mut p = classic();
    p.allow_force_pushes = None;
    p.required_pull_request_reviews = None;
    f.state(|s| {
        s.protected.insert("alice/strict".into(), p);
    });
    let out = Guard::new(f.clone(), policy(), false)
        .reconcile("alice/strict")
        .await;
    assert_eq!(out.warnings.len(), 1, "{out:?}");
    f.state(|s| {
        let kinds: Vec<&str> = s.created["alice/strict"]
            .rules
            .iter()
            .map(|r| r.kind.as_str())
            .collect();
        assert_eq!(
            kinds,
            [
                "deletion",
                "non_fast_forward",
                "required_linear_history",
                "required_status_checks"
            ]
        );
    });
}

#[tokio::test]
async fn classic_protection_a_ruleset_cannot_match_is_left_alone() {
    let f = Fake::with(vec![compliant("admins")]);
    let mut p = classic();
    p.enforce_admins = on();
    f.state(|s| {
        s.protected.insert("alice/admins".into(), p);
    });
    let out = Guard::new(f.clone(), policy(), false)
        .reconcile("alice/admins")
        .await;
    assert!(out.error.is_none());
    assert_eq!(out.warnings.len(), 1);
    f.state(|s| {
        assert!(s.created.is_empty());
        assert!(s.unprotected.is_empty());
    });
}

#[tokio::test]
async fn classic_protection_is_kept_when_conversion_is_off() {
    let f = Fake::with(vec![compliant("classic")]);
    f.state(|s| {
        s.protected.insert("alice/classic".into(), classic());
    });
    let mut p = policy();
    p.ruleset.convert_classic = false;
    Guard::new(f.clone(), p, false)
        .reconcile("alice/classic")
        .await;
    f.state(|s| assert!(s.created.is_empty() && s.unprotected.is_empty()));
}

#[tokio::test]
async fn dry_run_writes_nothing() {
    let mut r = compliant("dry");
    r.allow_merge_commit = true;
    let f = Fake::with(vec![r, compliant("dry-classic")]);
    f.state(|s| {
        s.protected.insert("alice/dry-classic".into(), classic());
    });
    let out = Guard::new(f.clone(), policy(), true)
        .reconcile("alice/dry-classic")
        .await;
    assert!(
        out.changes
            .contains(&"convert classic protection to ruleset main".to_string())
    );
    let out = Guard::new(f.clone(), policy(), true)
        .reconcile("alice/dry")
        .await;
    assert_eq!(out.changes.len(), 3);
    assert_eq!(f.writes(), 0);
}

#[tokio::test]
async fn excluded_repos_get_no_ruleset_but_still_fork_approval() {
    let f = Fake::with(vec![compliant("pushed-to"), compliant("normal")]);
    let mut p = policy();
    p.ruleset.exclude = vec!["Pushed-To".into()];
    let g = Guard::new(f.clone(), p, false);
    g.reconcile("alice/pushed-to").await;
    g.reconcile("alice/normal").await;
    f.state(|s| {
        assert!(!s.created.contains_key("alice/pushed-to"));
        assert!(s.created.contains_key("alice/normal"));
        assert!(s.policy_set.contains_key("alice/pushed-to"));
    });
}

#[tokio::test]
async fn sweep_counts_outcomes() {
    let mut c = compliant("c");
    c.archived = true;
    let f = Fake::with(vec![compliant("a"), compliant("b"), c, compliant("d")]);
    f.state(|s| {
        s.fail = Some("alice/d".into());
        s.fork_policy
            .insert("alice/b".into(), FORK_APPROVAL_ALL_EXTERNAL.into());
        s.rulesets.insert("alice/b".into(), vec![covering("~ALL")]);
    });
    let g = Arc::new(Guard::new(f, policy(), false));
    let sum = g.sweep(2).await.unwrap();
    assert_eq!(
        sum,
        Summary {
            checked: 4,
            changed: 1,
            skipped: 1,
            failed: 1
        }
    );
}
