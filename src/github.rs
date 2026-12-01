//! A small GitHub REST client that authenticates as one installation of a GitHub App.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::Mutex;
use tokio::time::Instant;

const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(300);
const MIN_WRITE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_RETRY_WAIT: Duration = Duration::from_secs(60);
const PAGE_SIZE: usize = 100;

/// A failure talking to GitHub.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid private key: {0}")]
    Key(jsonwebtoken::errors::Error),
    #[error("sign app token: {0}")]
    Sign(jsonwebtoken::errors::Error),
    #[error("{method} {path}: {source}")]
    Transport {
        method: Method,
        path: String,
        source: reqwest::Error,
    },
    #[error("{method} {path}: {status} {message}")]
    Api {
        method: Method,
        path: String,
        status: StatusCode,
        message: String,
    },
}

impl Error {
    /// Whether this is an API error with the given status.
    pub fn is_status(&self, want: StatusCode) -> bool {
        matches!(self, Error::Api { status, .. } if *status == want)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// The parts of a repository this tool reads.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Repo {
    pub name: String,
    pub full_name: String,
    #[serde(default)]
    pub default_branch: String,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub fork: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub allow_merge_commit: bool,
    #[serde(default)]
    pub allow_squash_merge: bool,
    #[serde(default)]
    pub allow_rebase_merge: bool,
    #[serde(default)]
    pub allow_auto_merge: bool,
    #[serde(default)]
    pub delete_branch_on_merge: bool,
    #[serde(default)]
    pub allow_update_branch: bool,
}

/// A repository ruleset.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ruleset {
    #[serde(default, skip_serializing)]
    pub id: u64,
    pub name: String,
    pub target: String,
    pub enforcement: String,
    #[serde(default)]
    pub conditions: Option<Conditions>,
    #[serde(default, rename = "bypass_actors")]
    pub bypass: Vec<BypassActor>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Conditions {
    pub ref_name: RefName,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RefName {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BypassActor {
    pub actor_id: Option<u64>,
    pub actor_type: String,
    pub bypass_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<serde_json::Value>,
}

/// Classic branch protection, as GitHub returns it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Protection {
    #[serde(default)]
    pub required_status_checks: Option<StatusChecks>,
    #[serde(default)]
    pub required_pull_request_reviews: Option<Reviews>,
    #[serde(default)]
    pub enforce_admins: Option<Enabled>,
    #[serde(default)]
    pub required_linear_history: Option<Enabled>,
    #[serde(default)]
    pub allow_force_pushes: Option<Enabled>,
    #[serde(default)]
    pub allow_deletions: Option<Enabled>,
    #[serde(default)]
    pub required_conversation_resolution: Option<Enabled>,
    #[serde(default)]
    pub required_signatures: Option<Enabled>,
    #[serde(default)]
    pub lock_branch: Option<Enabled>,
    #[serde(default)]
    pub block_creations: Option<Enabled>,
    #[serde(default)]
    pub restrictions: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Enabled {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct StatusChecks {
    #[serde(default)]
    pub strict: bool,
    #[serde(default)]
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Check {
    pub context: String,
    #[serde(default)]
    pub app_id: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Reviews {
    #[serde(default)]
    pub dismiss_stale_reviews: bool,
    #[serde(default)]
    pub require_code_owner_reviews: bool,
    #[serde(default)]
    pub required_approving_review_count: u32,
    #[serde(default)]
    pub require_last_push_approval: bool,
}

impl Protection {
    /// Whether the flag is set; a missing flag is off.
    pub fn on(flag: &Option<Enabled>) -> bool {
        flag.as_ref().is_some_and(|f| f.enabled)
    }
}

struct Token {
    value: String,
    expires: SystemTime,
}

/// Calls the GitHub API as one installation of a GitHub App.
pub struct Client {
    http: reqwest::Client,
    base: String,
    app_id: u64,
    key: EncodingKey,
    owner: String,
    token: Mutex<Option<Token>>,
    installation: Mutex<Option<u64>>,
    last_write: Mutex<Option<Instant>>,
}

impl Client {
    /// Parses the PEM key and returns a client for the app's installation on `owner`.
    pub fn new(base: &str, app_id: u64, pem_key: &str, owner: &str) -> Result<Self> {
        let key = EncodingKey::from_rsa_pem(pem_key.as_bytes()).map_err(Error::Key)?;
        let http = reqwest::Client::builder()
            .user_agent("repo-guard")
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|source| Error::Transport {
                method: Method::GET,
                path: String::new(),
                source,
            })?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_string(),
            app_id,
            key,
            owner: owner.to_string(),
            token: Mutex::new(None),
            installation: Mutex::new(None),
            last_write: Mutex::new(None),
        })
    }

    fn app_jwt(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Claims {
            iat: u64,
            exp: u64,
            iss: String,
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let claims = Claims {
            iat: now.saturating_sub(60),
            exp: now + 540,
            iss: self.app_id.to_string(),
        };
        jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &self.key)
            .map_err(Error::Sign)
    }

    async fn installation_token(&self) -> Result<String> {
        let mut cached = self.token.lock().await;
        if let Some(t) = cached.as_ref()
            && SystemTime::now() + TOKEN_REFRESH_MARGIN < t.expires
        {
            return Ok(t.value.clone());
        }
        let jwt = self.app_jwt()?;
        let id = {
            let mut id = self.installation.lock().await;
            match *id {
                Some(v) => v,
                None => {
                    #[derive(Deserialize)]
                    struct Installation {
                        id: u64,
                    }
                    let found: Installation = self
                        .send(
                            &jwt,
                            Method::GET,
                            &format!("/users/{}/installation", self.owner),
                            None::<&()>,
                        )
                        .await?;
                    *id = Some(found.id);
                    found.id
                }
            }
        };
        #[derive(Deserialize)]
        struct Issued {
            token: String,
            expires_at: String,
        }
        let issued: Issued = self
            .send(
                &jwt,
                Method::POST,
                &format!("/app/installations/{id}/access_tokens"),
                None::<&()>,
            )
            .await?;
        let expires = parse_expiry(&issued.expires_at)
            .unwrap_or_else(|| SystemTime::now() + Duration::from_secs(3000));
        *cached = Some(Token {
            value: issued.token.clone(),
            expires,
        });
        Ok(issued.token)
    }

    async fn request<T: DeserializeOwned, B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T> {
        let token = self.installation_token().await?;
        if method != Method::GET && method != Method::HEAD {
            let mut last = self.last_write.lock().await;
            if let Some(at) = *last {
                tokio::time::sleep_until(at + MIN_WRITE_INTERVAL).await;
            }
            *last = Some(Instant::now());
        }
        self.send(&token, method, path, body).await
    }

    async fn send<T: DeserializeOwned, B: Serialize>(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T> {
        let mut attempt = 0;
        loop {
            let mut req = self
                .http
                .request(method.clone(), format!("{}{path}", self.base))
                .bearer_auth(token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let Some(b) = body {
                req = req.json(b);
            }
            let transport = |source| Error::Transport {
                method: method.clone(),
                path: path.to_string(),
                source,
            };
            let resp = req.send().await.map_err(transport)?;
            let status = resp.status();
            if attempt == 0
                && (status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::FORBIDDEN)
                && let Some(wait) = retry_after(resp.headers())
            {
                attempt += 1;
                tokio::time::sleep(wait).await;
                continue;
            }
            let bytes = resp.bytes().await.map_err(transport)?;
            if !status.is_success() {
                #[derive(Deserialize)]
                struct Msg {
                    message: String,
                }
                let message = serde_json::from_slice::<Msg>(&bytes)
                    .map(|m| m.message)
                    .unwrap_or_default();
                return Err(Error::Api {
                    method,
                    path: path.to_string(),
                    status,
                    message,
                });
            }
            let bytes = if bytes.is_empty() {
                &b"null"[..]
            } else {
                &bytes[..]
            };
            return serde_json::from_slice(bytes).map_err(|e| Error::Api {
                method,
                path: path.to_string(),
                status,
                message: format!("decode response: {e}"),
            });
        }
    }

    /// Lists every repository the app can see.
    pub async fn installation_repos(&self) -> Result<Vec<Repo>> {
        #[derive(Deserialize)]
        struct Page {
            repositories: Vec<Repo>,
        }
        let mut all = Vec::new();
        for page in 1.. {
            let got: Page = self
                .request(
                    Method::GET,
                    &format!("/installation/repositories?per_page={PAGE_SIZE}&page={page}"),
                    None::<&()>,
                )
                .await?;
            let n = got.repositories.len();
            all.extend(got.repositories);
            if n < PAGE_SIZE {
                break;
            }
        }
        Ok(all)
    }

    pub async fn repo(&self, full_name: &str) -> Result<Repo> {
        self.request(Method::GET, &format!("/repos/{full_name}"), None::<&()>)
            .await
    }

    pub async fn update_repo(&self, full_name: &str, changes: &serde_json::Value) -> Result<()> {
        let _: serde_json::Value = self
            .request(Method::PATCH, &format!("/repos/{full_name}"), Some(changes))
            .await?;
        Ok(())
    }

    pub async fn fork_approval(&self, full_name: &str) -> Result<String> {
        #[derive(Deserialize)]
        struct Policy {
            approval_policy: String,
        }
        let p: Policy = self
            .request(
                Method::GET,
                &format!("/repos/{full_name}/actions/permissions/fork-pr-contributor-approval"),
                None::<&()>,
            )
            .await?;
        Ok(p.approval_policy)
    }

    pub async fn set_fork_approval(&self, full_name: &str, policy: &str) -> Result<()> {
        let _: serde_json::Value = self
            .request(
                Method::PUT,
                &format!("/repos/{full_name}/actions/permissions/fork-pr-contributor-approval"),
                Some(&serde_json::json!({ "approval_policy": policy })),
            )
            .await?;
        Ok(())
    }

    /// Returns every ruleset of the repository with its conditions.
    pub async fn rulesets(&self, full_name: &str) -> Result<Vec<Ruleset>> {
        let list: Vec<Ruleset> = self
            .request(
                Method::GET,
                &format!("/repos/{full_name}/rulesets?includes_parents=false&per_page=100"),
                None::<&()>,
            )
            .await?;
        let mut out = Vec::with_capacity(list.len());
        for item in list {
            out.push(
                self.request(
                    Method::GET,
                    &format!("/repos/{full_name}/rulesets/{}", item.id),
                    None::<&()>,
                )
                .await?,
            );
        }
        Ok(out)
    }

    pub async fn create_ruleset(&self, full_name: &str, ruleset: &Ruleset) -> Result<()> {
        let _: serde_json::Value = self
            .request(
                Method::POST,
                &format!("/repos/{full_name}/rulesets"),
                Some(ruleset),
            )
            .await?;
        Ok(())
    }

    /// The classic branch protection of the branch, if any.
    pub async fn branch_protection(
        &self,
        full_name: &str,
        branch: &str,
    ) -> Result<Option<Protection>> {
        let got: Result<Protection> = self
            .request(
                Method::GET,
                &format!("/repos/{full_name}/branches/{branch}/protection"),
                None::<&()>,
            )
            .await;
        match got {
            Ok(p) => Ok(Some(p)),
            Err(e) if e.is_status(StatusCode::NOT_FOUND) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn delete_branch_protection(&self, full_name: &str, branch: &str) -> Result<()> {
        let _: serde_json::Value = self
            .request(
                Method::DELETE,
                &format!("/repos/{full_name}/branches/{branch}/protection"),
                None::<&()>,
            )
            .await?;
        Ok(())
    }
}

fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let secs: u64 = headers.get("retry-after")?.to_str().ok()?.parse().ok()?;
    Some(Duration::from_secs(secs).min(MAX_RETRY_WAIT))
}

fn parse_expiry(s: &str) -> Option<SystemTime> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (h, mi, sec) = (n(11..13)?, n(14..16)?, n(17..19)?);
    let (y2, m2) = if mo <= 2 {
        (y - 1, mo + 9)
    } else {
        (y, mo - 3)
    };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + h * 3600 + mi * 60 + sec;
    u64::try_from(secs)
        .ok()
        .map(|s| UNIX_EPOCH + Duration::from_secs(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_with_a_null_bypass_actor_id_parses() {
        let rs: Ruleset = serde_json::from_str(
            r#"{"id":1,"name":"x","target":"branch","enforcement":"active",
                "bypass_actors":[{"actor_id":null,"actor_type":"DeployKey","bypass_mode":"always"}],
                "rules":[{"type":"deletion"}]}"#,
        )
        .unwrap();
        assert_eq!(rs.bypass[0].actor_id, None);
    }

    #[test]
    fn expiry_parses_utc_timestamps() {
        let t = parse_expiry("2099-01-01T00:00:00Z").unwrap();
        assert_eq!(
            t.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            4_070_908_800
        );
        assert!(parse_expiry("nope").is_none());
    }
}
