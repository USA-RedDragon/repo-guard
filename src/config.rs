//! The configuration, loaded from defaults, a file, `REPO_GUARD_` variables and flags.

use configulator::{
    CLIFlagOptions, Config, Configulator, ConfigulatorError, Duration, EnvironmentVariableOptions,
    FileOptions, Validate, serde_loader,
};

pub const FORK_APPROVAL_FIRST_TIME_NEW_TO_GITHUB: &str = "first_time_contributors_new_to_github";
pub const FORK_APPROVAL_FIRST_TIME: &str = "first_time_contributors";
pub const FORK_APPROVAL_ALL_EXTERNAL: &str = "all_external_contributors";

/// repo-guard's configuration.
#[derive(Config, Debug, Default, Clone)]
pub struct AppConfig {
    #[configulator(
        name = "log-level",
        default = "info",
        description = "log level: trace, debug, info, warn or error"
    )]
    pub log_level: String,

    #[configulator(
        name = "dry-run",
        default = "false",
        description = "log the changes that would be made without making them"
    )]
    pub dry_run: bool,

    #[configulator(name = "http", nested)]
    pub http: Http,

    #[configulator(name = "github", nested)]
    pub github: GitHub,

    #[configulator(name = "sweep", nested)]
    pub sweep: Sweep,

    #[configulator(name = "policy", nested)]
    pub policy: Policy,
}

/// The webhook listener.
#[derive(Config, Debug, Default, Clone)]
pub struct Http {
    #[configulator(name = "host", default = "[::]", description = "listen address")]
    pub host: String,

    #[configulator(
        name = "port",
        short = 'p',
        default = "8080",
        description = "listen port"
    )]
    pub port: u16,
}

/// The GitHub App and the account it guards.
#[derive(Config, Debug, Default, Clone)]
pub struct GitHub {
    #[configulator(
        name = "api-url",
        default = "https://api.github.com",
        description = "GitHub API base URL"
    )]
    pub api_url: String,

    #[configulator(
        name = "owner",
        default = "USA-RedDragon",
        description = "account whose repositories are guarded"
    )]
    pub owner: String,

    #[configulator(name = "app-id", required, description = "GitHub App ID")]
    pub app_id: u64,

    #[configulator(
        name = "private-key",
        required,
        secret,
        description = "GitHub App private key, PEM"
    )]
    pub private_key: String,

    #[configulator(
        name = "webhook-secret",
        required,
        secret,
        description = "secret GitHub signs webhook deliveries with"
    )]
    pub webhook_secret: String,
}

/// The periodic full check.
#[derive(Config, Debug, Default, Clone)]
pub struct Sweep {
    #[configulator(
        name = "interval",
        default = "24h",
        description = "time between full checks of every repository; 0s turns the periodic check off"
    )]
    pub interval: Duration,

    #[configulator(
        name = "concurrency",
        default = "4",
        description = "repositories checked at the same time"
    )]
    pub concurrency: usize,
}

/// The state every public, non-archived repository is held to.
#[derive(Config, Debug, Default, Clone)]
pub struct Policy {
    #[configulator(
        name = "fork-approval",
        default = "all_external_contributors",
        description = "who needs approval before fork pull request workflows run: first_time_contributors_new_to_github, first_time_contributors or all_external_contributors"
    )]
    pub fork_approval: String,

    #[configulator(
        name = "allow-merge-commit",
        default = "false",
        description = "allow merge commits on pull requests"
    )]
    pub allow_merge_commit: bool,

    #[configulator(
        name = "allow-squash-merge",
        default = "true",
        description = "allow squash merging pull requests"
    )]
    pub allow_squash_merge: bool,

    #[configulator(
        name = "allow-rebase-merge",
        default = "true",
        description = "allow rebase merging pull requests"
    )]
    pub allow_rebase_merge: bool,

    #[configulator(
        name = "allow-auto-merge",
        default = "true",
        description = "allow auto-merge on pull requests"
    )]
    pub allow_auto_merge: bool,

    #[configulator(
        name = "delete-branch-on-merge",
        default = "true",
        description = "delete head branches after pull requests merge"
    )]
    pub delete_branch_on_merge: bool,

    #[configulator(
        name = "allow-update-branch",
        default = "true",
        description = "always suggest updating pull request branches"
    )]
    pub allow_update_branch: bool,

    #[configulator(name = "ruleset", nested)]
    pub ruleset: RulesetPolicy,
}

/// The default-branch ruleset created on repositories that have no protection.
#[derive(Config, Debug, Default, Clone)]
pub struct RulesetPolicy {
    #[configulator(
        name = "enabled",
        default = "true",
        description = "create a default-branch ruleset on repositories that have no ruleset for it"
    )]
    pub enabled: bool,

    #[configulator(
        name = "name",
        default = "main",
        description = "name of the ruleset to create"
    )]
    pub name: String,

    #[configulator(
        name = "bypass-integration",
        default = "2006392",
        description = "GitHub App ID allowed to bypass the ruleset; 0 for none"
    )]
    pub bypass_integration: u64,

    #[configulator(
        name = "convert-classic",
        default = "true",
        description = "replace classic branch protection on the default branch with a ruleset that enforces the same rules"
    )]
    pub convert_classic: bool,

    #[configulator(
        name = "exclude",
        description = "repository names that never get a ruleset, such as ones a workflow pushes to the default branch of"
    )]
    pub exclude: Vec<String>,
}

impl Validate for AppConfig {
    fn validate(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if !["trace", "debug", "info", "warn", "error"].contains(&self.log_level.as_str()) {
            return Err(format!("invalid log-level {:?}", self.log_level).into());
        }
        if ![
            FORK_APPROVAL_FIRST_TIME_NEW_TO_GITHUB,
            FORK_APPROVAL_FIRST_TIME,
            FORK_APPROVAL_ALL_EXTERNAL,
        ]
        .contains(&self.policy.fork_approval.as_str())
        {
            return Err(format!(
                "invalid policy.fork-approval {:?}",
                self.policy.fork_approval
            )
            .into());
        }
        if self.sweep.concurrency < 1 {
            return Err("sweep.concurrency must be at least 1".into());
        }
        let p = &self.policy;
        if !p.allow_squash_merge && !p.allow_rebase_merge && !p.allow_merge_commit {
            return Err("policy must allow at least one merge method".into());
        }
        Ok(())
    }
}

/// Loads the configuration and reports whether the `sweep` subcommand was given; `--help` and `--version` exit the process.
pub fn load() -> Result<(AppConfig, bool), Box<dyn std::error::Error>> {
    let version = format!(
        "{} ({})",
        option_env!("PKG_VERSION").unwrap_or("dev"),
        option_env!("GIT_COMMIT").unwrap_or("unknown"),
    );
    let loaded = builder()
        .with_cli_command(
            clap::Command::new("repo-guard")
                .version(version)
                .about("Keeps repository settings, fork approval and rulesets at a fixed policy")
                .subcommand(
                    clap::Command::new("sweep").about("Check every repository once and exit"),
                ),
        )
        .load_with_matches();
    match loaded {
        Ok((config, matches)) => Ok((config, matches.subcommand_name() == Some("sweep"))),
        Err(ConfigulatorError::CLIError(e)) => e.exit(),
        Err(e) => Err(e.into()),
    }
}

pub fn builder() -> Configulator<AppConfig> {
    Configulator::<AppConfig>::new()
        .with_file(FileOptions {
            paths: vec!["config.yaml".into(), "config.yml".into()],
            ..FileOptions::new(serde_loader(|s| serde_yaml_ng::from_str(s)))
        })
        .with_environment_variables(EnvironmentVariableOptions {
            prefix: "REPO_GUARD_".into(),
            separator: "_".into(),
        })
        .with_cli_flags(CLIFlagOptions {
            separator: ".".into(),
        })
}
