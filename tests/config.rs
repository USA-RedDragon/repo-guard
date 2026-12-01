use std::collections::HashMap;

use configulator::ConfigulatorError;
use repo_guard::config::{AppConfig, FORK_APPROVAL_ALL_EXTERNAL};

fn load(env: &[(&str, &str)]) -> Result<AppConfig, ConfigulatorError> {
    let env: HashMap<String, String> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    repo_guard::config::builder()
        .with_env_vars(env)
        .with_cli_args(Vec::new())
        .load()
}

const REQUIRED: [(&str, &str); 3] = [
    ("REPO_GUARD_GITHUB_APP_ID", "1"),
    ("REPO_GUARD_GITHUB_PRIVATE_KEY", "k"),
    ("REPO_GUARD_GITHUB_WEBHOOK_SECRET", "s"),
];

#[test]
fn defaults_match_the_policy() {
    let c = load(&REQUIRED).unwrap();
    let p = &c.policy;
    assert_eq!(p.fork_approval, FORK_APPROVAL_ALL_EXTERNAL);
    assert!(!p.allow_merge_commit && p.allow_squash_merge && p.allow_rebase_merge);
    assert!(p.allow_auto_merge && p.delete_branch_on_merge && p.allow_update_branch);
    assert!(p.ruleset.enabled && p.ruleset.bypass_integration == 2_006_392);
    assert_eq!(c.github.owner, "USA-RedDragon");
    assert!(!c.dry_run);
}

#[test]
fn required_values_are_enforced() {
    let err = load(&[]).unwrap_err();
    assert!(matches!(err, ConfigulatorError::Required { .. }), "{err}");
}

#[test]
fn env_overrides_and_lists() {
    let mut env = REQUIRED.to_vec();
    env.push(("REPO_GUARD_POLICY_RULESET_EXCLUDE", "a,b"));
    env.push(("REPO_GUARD_DRY_RUN", "true"));
    let c = load(&env).unwrap();
    assert_eq!(c.policy.ruleset.exclude, ["a", "b"]);
    assert!(c.dry_run);
}

#[test]
fn invalid_values_are_rejected() {
    for (k, v) in [
        ("REPO_GUARD_LOG_LEVEL", "loud"),
        ("REPO_GUARD_POLICY_FORK_APPROVAL", "nobody"),
        ("REPO_GUARD_SWEEP_CONCURRENCY", "0"),
    ] {
        let mut env = REQUIRED.to_vec();
        env.push((k, v));
        assert!(load(&env).is_err(), "{k}={v} should fail");
    }
    let mut env = REQUIRED.to_vec();
    env.extend([
        ("REPO_GUARD_POLICY_ALLOW_SQUASH_MERGE", "false"),
        ("REPO_GUARD_POLICY_ALLOW_REBASE_MERGE", "false"),
    ]);
    assert!(load(&env).is_err());
}
