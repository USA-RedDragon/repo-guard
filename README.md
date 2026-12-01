# repo-guard

Keeps every public repository of one GitHub account at a fixed policy: pull request merge settings, who needs approval before fork pull request workflows run, and a ruleset on the default branch.

It runs as a GitHub App. GitHub sends a `repository` webhook when a repository is created, made public, transferred or edited, and `installation_repositories` when the app gains access to more repositories. repo-guard checks that repository and changes only what differs. It also checks every repository on a timer, which repairs changes made while it was down.

What it does to each public, non-archived repository:

- Sets the merge settings in `policy.*` (defaults: no merge commits, squash and rebase on, auto-merge on, delete branch on merge on, update branch on).
- Sets the fork pull request approval policy (default: <!-- docgen:const crate=repo-guard name=config::FORK_APPROVAL_ALL_EXTERNAL print=raw -->`"all_external_contributors"`<!-- /docgen:const -->). This also applies to forks.
- Creates a ruleset on the default branch when no ruleset covers it. The ruleset blocks deletion and force pushes and requires pull requests with resolved review threads, with repository admins and `policy.ruleset.bypass-integration` allowed to bypass it. Existing rulesets are never changed.
- Replaces classic branch protection on the default branch with a ruleset that enforces the same rules (`policy.ruleset.convert-classic`): required status checks with their app, required pull requests and reviews, linear history, signed commits, and blocked deletion and force pushes. The ruleset exempts the same bypass actors. Protection a ruleset cannot match the same way (enforced for admins, push restrictions, a locked branch) is left alone and logged.

Private and archived repositories are skipped. GitHub does not allow the fork approval setting on private repositories.

## Running

`repo-guard` serves `POST /webhook` and `GET /healthz`. `repo-guard sweep` checks every repository once and exits. Add `--dry-run` to either to log the changes without making them.

The GitHub App needs repository permissions Administration (read and write) and Metadata (read), subscribes to the Repository event, and must be installed on all repositories of the account. Deliveries are verified with the webhook secret.

## Usage

<!-- docgen:usage crate=repo-guard args="--help" -->
```text
Keeps repository settings, fork approval and rulesets at a fixed policy

Usage: repo-guard [OPTIONS] [COMMAND]

Commands:
  sweep  Check every repository once and exit
  help   Print this message or the help of the given subcommand(s)

Options:
  -c, --config <config>
          config file [default: config.yaml]
      --log-level <log-level>
          log level: trace, debug, info, warn or error [default: info]
      --dry-run[=<dry-run>]
          log the changes that would be made without making them [default: false]
      --http.host <http.host>
          listen address [default: [::]]
  -p, --http.port <http.port>
          listen port [default: 8080]
      --github.api-url <github.api-url>
          GitHub API base URL [default: https://api.github.com]
      --github.owner <github.owner>
          account whose repositories are guarded [default: USA-RedDragon]
      --github.app-id <github.app-id>
          GitHub App ID
      --github.private-key <github.private-key>
          GitHub App private key, PEM
      --github.webhook-secret <github.webhook-secret>
          secret GitHub signs webhook deliveries with
      --sweep.interval <sweep.interval>
          time between full checks of every repository; 0s turns the periodic check off [default: 24h]
      --sweep.concurrency <sweep.concurrency>
          repositories checked at the same time [default: 4]
      --policy.fork-approval <policy.fork-approval>
          who needs approval before fork pull request workflows run: first_time_contributors_new_to_github, first_time_contributors or all_external_contributors [default: all_external_contributors]
      --policy.allow-merge-commit[=<policy.allow-merge-commit>]
          allow merge commits on pull requests [default: false]
      --policy.allow-squash-merge[=<policy.allow-squash-merge>]
          allow squash merging pull requests [default: true]
      --policy.allow-rebase-merge[=<policy.allow-rebase-merge>]
          allow rebase merging pull requests [default: true]
      --policy.allow-auto-merge[=<policy.allow-auto-merge>]
          allow auto-merge on pull requests [default: true]
      --policy.delete-branch-on-merge[=<policy.delete-branch-on-merge>]
          delete head branches after pull requests merge [default: true]
      --policy.allow-update-branch[=<policy.allow-update-branch>]
          always suggest updating pull request branches [default: true]
      --policy.ruleset.enabled[=<policy.ruleset.enabled>]
          create a default-branch ruleset on repositories that have no ruleset for it [default: true]
      --policy.ruleset.name <policy.ruleset.name>
          name of the ruleset to create [default: main]
      --policy.ruleset.bypass-integration <policy.ruleset.bypass-integration>
          GitHub App ID allowed to bypass the ruleset; 0 for none [default: 2006392]
      --policy.ruleset.convert-classic[=<policy.ruleset.convert-classic>]
          replace classic branch protection on the default branch with a ruleset that enforces the same rules [default: true]
      --policy.ruleset.exclude <policy.ruleset.exclude>
          repository names that never get a ruleset, such as ones a workflow pushes to the default branch of
  -h, --help
          Print help
  -V, --version
          Print version
```
<!-- /docgen:usage -->

## Configuration

<!-- configulator:begin -->

| Key                                 | Type           | Default                     | Environment                                    | Flag                                  | Description                                                                                                                                            |
|-------------------------------------|----------------|-----------------------------|------------------------------------------------|---------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------|
| `log-level`                         | string         | `info`                      | `REPO_GUARD_LOG_LEVEL`                         | `--log-level`                         | log level: trace, debug, info, warn or error                                                                                                           |
| `dry-run`                           | boolean        | `false`                     | `REPO_GUARD_DRY_RUN`                           | `--dry-run`                           | log the changes that would be made without making them                                                                                                 |
| `http.host`                         | string         | `[::]`                      | `REPO_GUARD_HTTP_HOST`                         | `--http.host`                         | listen address                                                                                                                                         |
| `http.port`                         | integer        | `8080`                      | `REPO_GUARD_HTTP_PORT`                         | `-p`, `--http.port`                   | listen port                                                                                                                                            |
| `github.api-url`                    | string         | `https://api.github.com`    | `REPO_GUARD_GITHUB_API_URL`                    | `--github.api-url`                    | GitHub API base URL                                                                                                                                    |
| `github.owner`                      | string         | `USA-RedDragon`             | `REPO_GUARD_GITHUB_OWNER`                      | `--github.owner`                      | account whose repositories are guarded                                                                                                                 |
| `github.app-id`                     | integer        |                             | `REPO_GUARD_GITHUB_APP_ID`                     | `--github.app-id`                     | GitHub App ID (required)                                                                                                                               |
| `github.private-key`                | string         |                             | `REPO_GUARD_GITHUB_PRIVATE_KEY`                | `--github.private-key`                | GitHub App private key, PEM (required) (secret)                                                                                                        |
| `github.webhook-secret`             | string         |                             | `REPO_GUARD_GITHUB_WEBHOOK_SECRET`             | `--github.webhook-secret`             | secret GitHub signs webhook deliveries with (required) (secret)                                                                                        |
| `sweep.interval`                    | string         | `24h`                       | `REPO_GUARD_SWEEP_INTERVAL`                    | `--sweep.interval`                    | time between full checks of every repository; 0s turns the periodic check off                                                                          |
| `sweep.concurrency`                 | integer        | `4`                         | `REPO_GUARD_SWEEP_CONCURRENCY`                 | `--sweep.concurrency`                 | repositories checked at the same time                                                                                                                  |
| `policy.fork-approval`              | string         | `all_external_contributors` | `REPO_GUARD_POLICY_FORK_APPROVAL`              | `--policy.fork-approval`              | who needs approval before fork pull request workflows run: first_time_contributors_new_to_github, first_time_contributors or all_external_contributors |
| `policy.allow-merge-commit`         | boolean        | `false`                     | `REPO_GUARD_POLICY_ALLOW_MERGE_COMMIT`         | `--policy.allow-merge-commit`         | allow merge commits on pull requests                                                                                                                   |
| `policy.allow-squash-merge`         | boolean        | `true`                      | `REPO_GUARD_POLICY_ALLOW_SQUASH_MERGE`         | `--policy.allow-squash-merge`         | allow squash merging pull requests                                                                                                                     |
| `policy.allow-rebase-merge`         | boolean        | `true`                      | `REPO_GUARD_POLICY_ALLOW_REBASE_MERGE`         | `--policy.allow-rebase-merge`         | allow rebase merging pull requests                                                                                                                     |
| `policy.allow-auto-merge`           | boolean        | `true`                      | `REPO_GUARD_POLICY_ALLOW_AUTO_MERGE`           | `--policy.allow-auto-merge`           | allow auto-merge on pull requests                                                                                                                      |
| `policy.delete-branch-on-merge`     | boolean        | `true`                      | `REPO_GUARD_POLICY_DELETE_BRANCH_ON_MERGE`     | `--policy.delete-branch-on-merge`     | delete head branches after pull requests merge                                                                                                         |
| `policy.allow-update-branch`        | boolean        | `true`                      | `REPO_GUARD_POLICY_ALLOW_UPDATE_BRANCH`        | `--policy.allow-update-branch`        | always suggest updating pull request branches                                                                                                          |
| `policy.ruleset.enabled`            | boolean        | `true`                      | `REPO_GUARD_POLICY_RULESET_ENABLED`            | `--policy.ruleset.enabled`            | create a default-branch ruleset on repositories that have no ruleset for it                                                                            |
| `policy.ruleset.name`               | string         | `main`                      | `REPO_GUARD_POLICY_RULESET_NAME`               | `--policy.ruleset.name`               | name of the ruleset to create                                                                                                                          |
| `policy.ruleset.bypass-integration` | integer        | `2006392`                   | `REPO_GUARD_POLICY_RULESET_BYPASS_INTEGRATION` | `--policy.ruleset.bypass-integration` | GitHub App ID allowed to bypass the ruleset; 0 for none                                                                                                |
| `policy.ruleset.convert-classic`    | boolean        | `true`                      | `REPO_GUARD_POLICY_RULESET_CONVERT_CLASSIC`    | `--policy.ruleset.convert-classic`    | replace classic branch protection on the default branch with a ruleset that enforces the same rules                                                    |
| `policy.ruleset.exclude`            | list of string |                             | `REPO_GUARD_POLICY_RULESET_EXCLUDE`            | `--policy.ruleset.exclude`            | repository names that never get a ruleset, such as ones a workflow pushes to the default branch of                                                     |

<!-- configulator:end -->
