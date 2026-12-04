//! Console data access for the auth pages area: SSO user provisioning, MCP OAuth
//! clients, authorization codes, refresh tokens, and the console-user principal
//! that MCP tokens name.
//!
//! The row shapes and validity rules follow Console's `User`, `UserIdentity`,
//! `McpOauthClient`, `McpOauthAuthorizationCode`, `McpOauthRefreshToken` models
//! and the console-user principal provisioner. Tokens are stored only as
//! SHA-256 digests and returned to the caller once, in plaintext.
//!
//! Projections derive [`sqlx::FromRow`] and are read with `query_as`; the MCP
//! client and the console-user principal are addressed through their
//! [`model`] descriptors, and timestamped inserts go through [`write`]. A
//! statement that assigns a server clock to another column (`approved_at`,
//! `consumed_at`, `expires_at`, `last_used_at`, `revoked_at`), merges JSONB, or
//! needs `ON CONFLICT`/a conditional `WHERE` stays plain SQL.
//!
//! Session OAuth adds confidential clients and grants. A grant
//! (`mcp_oauth_grants`) is the refresh-token family one consent creates: every
//! refresh token names its grant, rotating a token keeps the grant, and
//! presenting an already-rotated token revokes the whole family. A grant's
//! `expires_at` caps how long rotation may extend it. Only an admin-registered
//! `client_secret_basic` client may hold [`SESSION_SCOPES`]; the schema checks
//! that too.

use std::net::IpAddr;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, PgPool};
use subtle::ConstantTimeEq;
use time::PrimitiveDateTime;
use url::Url;

use crate::areas::automation::principal_labels;
use crate::invalidate::{self, Scope};
use crate::model::{self, ConsoleModel, McpOauthClient, Principal, PrincipalRole, Role};
use crate::write;
use crate::{ConsoleUser, Result, find_console_user};

/// The default MCP client grant types.
pub const DEFAULT_GRANT_TYPES: [&str; 2] = ["authorization_code", "refresh_token"];
/// The default MCP client response types.
pub const DEFAULT_RESPONSE_TYPES: [&str; 1] = ["code"];
/// The default MCP client scopes, and the only scopes dynamic client
/// registration may grant.
pub const DEFAULT_SCOPES: [&str; 1] = ["mcp:tools"];
/// The high-privilege session API scopes. Only an admin-registered confidential
/// client may hold or request them.
pub const SESSION_SCOPES: [&str; 2] = ["sessions:read", "sessions:write"];
/// Every scope this authorization server issues.
pub const SUPPORTED_SCOPES: [&str; 3] = ["mcp:tools", "sessions:read", "sessions:write"];

/// A session grant's refresh token dies after this long without a refresh: 14
/// days. `CENTAUR_SESSION_OAUTH_REFRESH_IDLE_SECONDS` overrides it.
pub const SESSION_REFRESH_IDLE_SECONDS: i64 = 14 * 24 * 60 * 60;
/// A session grant's absolute lifetime, however often it is refreshed: 30
/// days. `CENTAUR_SESSION_OAUTH_GRANT_MAX_SECONDS` overrides it.
pub const SESSION_GRANT_MAX_SECONDS: i64 = 30 * 24 * 60 * 60;
/// A session access token's lifetime: 15 minutes.
/// `CENTAUR_SESSION_OAUTH_ACCESS_TOKEN_TTL_SECONDS` overrides it.
pub const SESSION_ACCESS_TOKEN_TTL_SECONDS: i64 = 15 * 60;

/// `client_secret_basic`, the confidential client authentication method.
pub const AUTH_METHOD_CLIENT_SECRET_BASIC: &str = "client_secret_basic";
/// `none`, the public client authentication method.
pub const AUTH_METHOD_NONE: &str = "none";
/// A client created by dynamic client registration.
pub const REGISTRATION_DYNAMIC: &str = "dynamic";
/// A client an admin registered in the Console.
pub const REGISTRATION_ADMIN: &str = "admin";

/// Whether `scope` is one of [`SESSION_SCOPES`].
pub fn is_session_scope(scope: &str) -> bool {
    SESSION_SCOPES.contains(&scope)
}

/// Whether any of `scopes` is a session scope.
pub fn requests_session_scope(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| is_session_scope(scope))
}

/// The configured session refresh-token idle lifetime.
pub fn session_refresh_idle_seconds() -> i64 {
    positive_env_seconds(
        "CENTAUR_SESSION_OAUTH_REFRESH_IDLE_SECONDS",
        SESSION_REFRESH_IDLE_SECONDS,
    )
}

/// The configured session grant absolute lifetime.
pub fn session_grant_max_seconds() -> i64 {
    positive_env_seconds(
        "CENTAUR_SESSION_OAUTH_GRANT_MAX_SECONDS",
        SESSION_GRANT_MAX_SECONDS,
    )
}

/// The configured session access-token lifetime.
pub fn session_access_token_ttl_seconds() -> i64 {
    positive_env_seconds(
        "CENTAUR_SESSION_OAUTH_ACCESS_TOKEN_TTL_SECONDS",
        SESSION_ACCESS_TOKEN_TTL_SECONDS,
    )
}

/// A positive integer from the environment, or `default` when it is unset or
/// not a positive integer. These only ever shorten or lengthen a lifetime, so
/// a malformed value keeps the safe default instead of failing a request.
fn positive_env_seconds(name: &str, default: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<i64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

/// Authorization code lifetime: 10 minutes.
pub const AUTHORIZATION_CODE_TTL_SECONDS: i64 = 10 * 60;
/// Refresh token lifetime: 90 days.
pub const REFRESH_TOKEN_TTL_SECONDS: i64 = 90 * 24 * 60 * 60;

const AUTHORIZATION_CODE_PREFIX: &str = "mcpauth_";
const REFRESH_TOKEN_PREFIX: &str = "mcprt_";
const CLIENT_SECRET_PREFIX: &str = "mcpcs_";
const TOKEN_BYTES: usize = 48;

/// `HashedTokenLookup.hash_token`: the SHA-256 hex digest of a token's
/// plaintext.
pub fn hash_token(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// A fresh `mcpauth_` code, matching `SecureRandom.urlsafe_base64(48)`.
pub fn issue_authorization_code() -> String {
    random_token(AUTHORIZATION_CODE_PREFIX)
}

/// A fresh `mcprt_` refresh token, matching `SecureRandom.urlsafe_base64(48)`.
pub fn issue_refresh_token() -> String {
    random_token(REFRESH_TOKEN_PREFIX)
}

/// A fresh `mcpcs_` confidential client secret: 48 random bytes, base64url.
pub fn issue_client_secret() -> String {
    random_token(CLIENT_SECRET_PREFIX)
}

fn random_token(prefix: &str) -> String {
    let mut bytes = [0; TOKEN_BYTES];
    getrandom::fill(&mut bytes).expect("operating system randomness");
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// The `foreign_id` projection a principal is addressed by.
#[derive(Clone, Debug, FromRow)]
struct PrincipalRow {
    foreign_id: String,
}

/// The identity row a returning sign-in resolves by `(provider, subject)`.
#[derive(Clone, Debug, FromRow)]
struct IdentityRow {
    id: i64,
    user_id: i64,
    team_id: Option<String>,
}

/// The stable identity an SSO provider verified for one login.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SsoIdentity {
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    /// Slack's `https://slack.com/team_id` id_token claim.
    pub team_id: Option<String>,
}

/// `User.link_or_provision`: resolve the identity to a console user, linking a
/// verified email to an existing account or creating an active user. A pending
/// user is activated on login; a disabled user is never re-enabled.
pub async fn link_or_provision_user(
    pool: &PgPool,
    provider: &str,
    identity: &SsoIdentity,
    bootstrap_admin: bool,
) -> Result<ConsoleUser> {
    let email = identity
        .email
        .as_deref()
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(str::to_lowercase);
    let name = identity
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let team_id = (provider == "slack")
        .then(|| {
            identity
                .team_id
                .as_deref()
                .map(str::trim)
                .filter(|team| !team.is_empty())
        })
        .flatten();

    let mut tx = pool.begin().await?;
    let existing: Option<IdentityRow> = sqlx::query_as(
        "SELECT id, user_id, team_id FROM user_identities WHERE provider = $1 AND subject = $2",
    )
    .bind(provider)
    .bind(&identity.subject)
    .fetch_optional(&mut *tx)
    .await?;
    let slack_identity_changed;
    let user_id: i64 = if let Some(existing) = existing {
        let previous_team_id = existing.team_id;
        let effective_team_id = team_id
            .map(str::to_owned)
            .or_else(|| previous_team_id.clone());
        slack_identity_changed = provider == "slack" && effective_team_id != previous_team_id;
        // Only a provider-supplied `team_id` is assigned; keeping the stored
        // value otherwise is the same write.
        let sql = write::update_sql(
            model::UserIdentity::TABLE,
            &["email", "email_verified", "team_id"],
        );
        sqlx::query(&sql)
            .bind(email.as_deref())
            .bind(identity.email_verified)
            .bind(effective_team_id.as_deref())
            .bind(existing.id)
            .execute(&mut *tx)
            .await?;
        if let Some(name) = name {
            // An empty `users.name` is a `WHERE`, not a column list; the helpers
            // only shape the timestamped assignments of a plain `id` update.
            sqlx::query(
                "UPDATE users SET name = $2, updated_at = now() \
                 WHERE id = $1 AND (name IS NULL OR btrim(name) = '')",
            )
            .bind(existing.user_id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        }
        existing.user_id
    } else {
        // `User`'s create-side validations; a malformed IdP email surfaces as
        // the provisioning failure.
        let Some(email_value) = email.as_deref() else {
            return Err(crate::Error::InvalidData("Email can't be blank".to_owned()));
        };
        if !valid_console_email(email_value) {
            return Err(crate::Error::InvalidData("Email is invalid".to_owned()));
        }
        // The system user api-rs writes as never signs in.
        if email_value.eq_ignore_ascii_case(crate::SYSTEM_USER_EMAIL) {
            return Err(crate::Error::InvalidData("Email is reserved".to_owned()));
        }
        let linkable = if identity.email_verified {
            match email.as_deref() {
                Some(email) => {
                    sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
                        .bind(email)
                        .fetch_optional(&mut *tx)
                        .await?
                }
                None => None,
            }
        } else {
            None
        };
        let user_id = match linkable {
            Some(user_id) => user_id,
            None => {
                let sql = write::insert_returning_sql(
                    model::User::TABLE,
                    &["email", "name", "status", "admin"],
                    "id",
                );
                sqlx::query_scalar(&sql)
                    .bind(email.as_deref())
                    .bind(name)
                    .bind("active")
                    .bind(bootstrap_admin)
                    .fetch_one(&mut *tx)
                    .await?
            }
        };
        slack_identity_changed = provider == "slack";
        let sql = write::insert_sql(
            model::UserIdentity::TABLE,
            &[
                "user_id",
                "provider",
                "subject",
                "email",
                "email_verified",
                "team_id",
            ],
        );
        sqlx::query(&sql)
            .bind(user_id)
            .bind(provider)
            .bind(&identity.subject)
            .bind(email.as_deref())
            .bind(identity.email_verified)
            .bind(team_id)
            .execute(&mut *tx)
            .await?;
        user_id
    };
    // `User.activate_on_login`: legacy pending accounts become active on their
    // next SSO login, without an approver and without gaining admin. The
    // `status = 'pending'` guard and `approved_at` are not a plain `id` update.
    sqlx::query(
        "UPDATE users SET status = 'active', approved_at = now(), updated_at = now() \
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    if slack_identity_changed {
        // `UserIdentity` after-commit hooks re-run credential reconciliation for
        // every OAuth credential the user owns. The principals area implements
        // the matching; until then the hook is a no-op.
        let credential_ids: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM broker_credentials \
             WHERE created_by_id = $1 AND oauth_app_id IS NOT NULL ORDER BY id",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;
        for credential_id in credential_ids {
            crate::areas::reconciliation::apply_for_credential(&mut tx, credential_id).await?;
        }
    }
    tx.commit().await?;
    Ok(find_console_user(pool, user_id)
        .await?
        .expect("the provisioned user exists"))
}

const MCP_CLIENT_COLUMNS: &str = "c.id, COALESCE(c.name, '') AS name, c.redirect_uris, \
     c.grant_types, c.response_types, c.scopes, c.token_endpoint_auth_method, \
     c.client_secret_digest, c.registration_source, c.disabled_at";

/// `McpOauthClient` as the OAuth endpoints need it.
///
/// `client_secret_digest` is the SHA-256 digest of a confidential client's
/// secret. It never leaves this crate's callers: no payload serializes it and
/// `Debug` redacts it.
#[derive(Clone, Default, FromRow)]
pub struct McpClient {
    pub id: i64,
    pub name: String,
    #[sqlx(json)]
    pub redirect_uris: Vec<String>,
    #[sqlx(json)]
    pub grant_types: Vec<String>,
    #[sqlx(json)]
    pub response_types: Vec<String>,
    #[sqlx(json)]
    pub scopes: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub client_secret_digest: Option<String>,
    pub registration_source: String,
    pub disabled_at: Option<PrimitiveDateTime>,
}

impl std::fmt::Debug for McpClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpClient")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("redirect_uris", &self.redirect_uris)
            .field("scopes", &self.scopes)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field(
                "client_secret_digest",
                &self.client_secret_digest.as_ref().map(|_| "[redacted]"),
            )
            .field("registration_source", &self.registration_source)
            .field("disabled_at", &self.disabled_at)
            .finish_non_exhaustive()
    }
}

impl McpClient {
    pub fn public_client_id(&self) -> String {
        McpOauthClient::oid(self.id)
    }

    /// Whether the client authenticates at the token endpoint with a secret.
    pub fn is_confidential(&self) -> bool {
        self.token_endpoint_auth_method == AUTH_METHOD_CLIENT_SECRET_BASIC
            && self.client_secret_digest.is_some()
    }

    /// Whether an admin registered the client in the Console.
    pub fn is_admin_registered(&self) -> bool {
        self.registration_source == REGISTRATION_ADMIN
    }

    /// Whether the client may hold session scopes: an active, admin-registered
    /// confidential client.
    pub fn may_hold_session_scopes(&self) -> bool {
        self.is_confidential() && self.is_admin_registered() && !self.is_disabled()
    }

    pub fn is_disabled(&self) -> bool {
        self.disabled_at.is_some()
    }

    /// The scopes this client may be granted: its registered scopes. A
    /// dynamically registered public client stored with no scopes (Console
    /// rows predating scope registration) keeps the [`DEFAULT_SCOPES`] it was
    /// always granted; an admin-registered or confidential client gets exactly
    /// what it was registered for, so a `sessions:*` client never gets
    /// `mcp:tools`.
    pub fn allowed_scopes(&self) -> Vec<String> {
        if self.scopes.is_empty() && !self.is_admin_registered() && !self.is_confidential() {
            return DEFAULT_SCOPES.map(str::to_owned).to_vec();
        }
        self.scopes.clone()
    }

    /// Whether every one of `scopes` is in [`Self::allowed_scopes`].
    pub fn allows_scopes(&self, scopes: &[String]) -> bool {
        let allowed = self.allowed_scopes();
        scopes.iter().all(|scope| allowed.contains(scope))
    }

    /// Compares `presented` with the stored secret digest in constant time. A
    /// public client has no secret, so nothing verifies for it.
    pub fn verify_secret(&self, presented: &str) -> bool {
        let Some(stored) = self.client_secret_digest.as_deref() else {
            return false;
        };
        if !self.is_confidential() || presented.is_empty() {
            return false;
        }
        let digest = hash_token(presented);
        bool::from(digest.as_bytes().ct_eq(stored.as_bytes()))
    }

    /// Whether `uri` is a registered redirect URI.
    ///
    /// An admin-registered or confidential client matches only an exact,
    /// registered `https://` URI without fragment or userinfo. A dynamically
    /// registered public client also gets RFC 8252 loopback matching that
    /// ignores the registered port.
    pub fn redirect_uri_allowed(&self, uri: &str) -> bool {
        if self.is_admin_registered() || self.is_confidential() {
            return strict_https_redirect_uri(uri)
                && self
                    .redirect_uris
                    .iter()
                    .any(|registered| registered == uri);
        }
        if !allowed_redirect_uri(uri) {
            return false;
        }
        let Ok(requested) = Url::parse(uri) else {
            return false;
        };
        self.redirect_uris.iter().any(|registered| {
            if !allowed_redirect_uri(registered) {
                return false;
            }
            if registered == uri {
                return true;
            }
            Url::parse(registered)
                .ok()
                .is_some_and(|registered| loopback_redirect_uri_match(&registered, &requested))
        })
    }
}

/// The redirect URI rule for confidential clients: an absolute `https://` URL
/// with a host, no fragment (not even an empty one), no userinfo, no wildcard,
/// and no surrounding whitespace. Matching against the registration is exact.
pub fn strict_https_redirect_uri(value: &str) -> bool {
    if value.is_empty() || value.trim() != value || value.contains(['*', '#']) {
        return false;
    }
    let Ok(uri) = Url::parse(value) else {
        return false;
    };
    uri.scheme() == "https"
        && uri.host_str().is_some_and(|host| !host.is_empty())
        && uri.username().is_empty()
        && uri.password().is_none()
        && uri.fragment().is_none()
}

/// `McpOauthClient` attributes supplied by dynamic client registration.
#[derive(Clone, Debug)]
pub struct NewMcpClient {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub scopes: Vec<String>,
    pub metadata: Value,
}

/// Dynamic client registration: always a public (`none`) client.
pub async fn create_mcp_client(pool: &PgPool, client: &NewMcpClient) -> Result<McpClient> {
    let sql = write::insert_returning_sql(
        McpOauthClient::TABLE,
        &[
            "name",
            "redirect_uris",
            "grant_types",
            "response_types",
            "scopes",
            "metadata",
            "token_endpoint_auth_method",
            "registration_source",
        ],
        "id",
    );
    let id: i64 = sqlx::query_scalar(&sql)
        .bind(&client.name)
        .bind(Value::from(client.redirect_uris.clone()))
        .bind(Value::from(client.grant_types.clone()))
        .bind(Value::from(client.response_types.clone()))
        .bind(Value::from(client.scopes.clone()))
        .bind(&client.metadata)
        .bind(AUTH_METHOD_NONE)
        .bind(REGISTRATION_DYNAMIC)
        .fetch_one(pool)
        .await?;
    Ok(McpClient {
        id,
        name: client.name.clone(),
        redirect_uris: client.redirect_uris.clone(),
        grant_types: client.grant_types.clone(),
        response_types: client.response_types.clone(),
        scopes: client.scopes.clone(),
        token_endpoint_auth_method: AUTH_METHOD_NONE.to_owned(),
        client_secret_digest: None,
        registration_source: REGISTRATION_DYNAMIC.to_owned(),
        disabled_at: None,
    })
}

/// The client whose public id is `public_client_id`, disabled or not.
pub async fn find_mcp_client(pool: &PgPool, public_client_id: &str) -> Result<Option<McpClient>> {
    let Some(id) = McpOauthClient::decode_oid(public_client_id) else {
        return Ok(None);
    };
    find_mcp_client_by_id(pool, id).await
}

pub async fn find_mcp_client_by_id(pool: &PgPool, id: i64) -> Result<Option<McpClient>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {MCP_CLIENT_COLUMNS} FROM mcp_oauth_clients c WHERE c.id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

/// An admin-registered confidential client's attributes.
#[derive(Clone, Debug)]
pub struct NewConfidentialClient {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
}

/// Registers a confidential client and returns it with its plaintext secret,
/// which is shown once and stored only as a digest.
pub async fn create_confidential_client(
    pool: &PgPool,
    client: &NewConfidentialClient,
    created_by_id: i64,
) -> Result<(McpClient, String)> {
    let secret = issue_client_secret();
    let sql = write::insert_returning_sql(
        McpOauthClient::TABLE,
        &[
            "name",
            "redirect_uris",
            "grant_types",
            "response_types",
            "scopes",
            "metadata",
            "token_endpoint_auth_method",
            "client_secret_digest",
            "registration_source",
            "created_by_id",
        ],
        "id",
    );
    let id: i64 = sqlx::query_scalar(&sql)
        .bind(&client.name)
        .bind(Value::from(client.redirect_uris.clone()))
        .bind(Value::from(DEFAULT_GRANT_TYPES.map(str::to_owned).to_vec()))
        .bind(Value::from(
            DEFAULT_RESPONSE_TYPES.map(str::to_owned).to_vec(),
        ))
        .bind(Value::from(client.scopes.clone()))
        .bind(json!({}))
        .bind(AUTH_METHOD_CLIENT_SECRET_BASIC)
        .bind(hash_token(&secret))
        .bind(REGISTRATION_ADMIN)
        .bind(created_by_id)
        .fetch_one(pool)
        .await?;
    let client = find_mcp_client_by_id(pool, id)
        .await?
        .expect("the created client exists");
    Ok((client, secret))
}

/// Replaces a confidential client's secret and returns the new plaintext.
/// Grants survive: a refresh still needs the new secret, and a leaked old
/// secret stops working at once.
pub async fn rotate_client_secret(pool: &PgPool, id: i64) -> Result<String> {
    let secret = issue_client_secret();
    let rotated = sqlx::query(
        "UPDATE mcp_oauth_clients SET client_secret_digest = $2, secret_rotated_at = now(), \
         updated_at = now() WHERE id = $1 AND token_endpoint_auth_method = $3",
    )
    .bind(id)
    .bind(hash_token(&secret))
    .bind(AUTH_METHOD_CLIENT_SECRET_BASIC)
    .execute(pool)
    .await?;
    if rotated.rows_affected() != 1 {
        return Err(crate::Error::InvalidData(
            "only a confidential client has a secret to rotate".to_owned(),
        ));
    }
    Ok(secret)
}

/// A PATCH to an admin-registered client: `None` keeps the stored value. Each
/// present value is already validated.
#[derive(Clone, Debug, Default)]
pub struct ConfidentialClientPatch {
    pub name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub scopes: Option<Vec<String>>,
}

/// What [`update_confidential_client`] did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientUpdate {
    /// The client was updated; these grants were revoked because its redirect
    /// URIs or scopes changed.
    Updated { revoked_grant_ids: Vec<i64> },
    /// The client is not admin-registered, so it cannot be edited.
    NotAdminRegistered,
}

/// Updates an admin-registered client. Only the fields the patch carries are
/// written, merged onto the row while it is locked, so two concurrent edits of
/// different fields both land. Changing its redirect URIs or scopes spends its
/// pending authorization codes and revokes every grant it holds, so no consent
/// outlives the terms it was given under.
pub async fn update_confidential_client(
    pool: &PgPool,
    id: i64,
    patch: &ConfidentialClientPatch,
    updated_by_id: i64,
) -> Result<ClientUpdate> {
    let mut tx = pool.begin().await?;
    let current: Option<McpClient> = sqlx::query_as(&format!(
        "SELECT {MCP_CLIENT_COLUMNS} FROM mcp_oauth_clients c WHERE c.id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(current) = current else {
        return Err(McpOauthClient::not_found());
    };
    if !current.is_admin_registered() {
        tx.rollback().await?;
        return Ok(ClientUpdate::NotAdminRegistered);
    }
    let name = patch.name.clone().unwrap_or_else(|| current.name.clone());
    let redirect_uris = patch
        .redirect_uris
        .clone()
        .unwrap_or_else(|| current.redirect_uris.clone());
    let scopes = patch
        .scopes
        .clone()
        .unwrap_or_else(|| current.scopes.clone());
    sqlx::query(&write::update_sql(
        McpOauthClient::TABLE,
        &["name", "redirect_uris", "scopes"],
    ))
    .bind(&name)
    .bind(Value::from(redirect_uris.clone()))
    .bind(Value::from(scopes.clone()))
    .bind(id)
    .execute(&mut *tx)
    .await?;
    let reason = if current.redirect_uris != redirect_uris {
        Some(RevokeReason::RedirectUrisChanged)
    } else if current.scopes != scopes {
        Some(RevokeReason::ScopesChanged)
    } else {
        None
    };
    let mut revoked_grant_ids = Vec::new();
    if let Some(reason) = reason {
        spend_authorization_codes(&mut tx, id).await?;
        revoked_grant_ids =
            revoke_grants_for_client(&mut tx, id, reason, Some(updated_by_id)).await?;
    }
    tx.commit().await?;
    Ok(ClientUpdate::Updated { revoked_grant_ids })
}

/// Disables a client: it can no longer authorize, exchange, or refresh, its
/// outstanding authorization codes are spent, and every grant it holds is
/// revoked with `client_disabled`. Returns the revoked grants.
pub async fn disable_client(
    pool: &PgPool,
    id: i64,
    disabled_by_id: Option<i64>,
) -> Result<Vec<i64>> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET disabled_at = COALESCE(disabled_at, now()), \
         updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    spend_authorization_codes(&mut tx, id).await?;
    let revoked =
        revoke_grants_for_client(&mut tx, id, RevokeReason::ClientDisabled, disabled_by_id).await?;
    tx.commit().await?;
    Ok(revoked)
}

/// Re-enables a client. Grants revoked while it was disabled stay revoked.
pub async fn enable_client(pool: &PgPool, id: i64) -> Result<()> {
    sqlx::query(
        "UPDATE mcp_oauth_clients SET disabled_at = NULL, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Deletes a client with its codes, grants, and refresh tokens. Its grants are
/// revoked first, in the same transaction, so nothing can refresh while the
/// delete runs. Returns the number of clients deleted and the grants revoked.
pub async fn delete_client(
    pool: &PgPool,
    id: i64,
    deleted_by_id: Option<i64>,
) -> Result<(u64, Vec<i64>)> {
    let mut tx = pool.begin().await?;
    let revoked =
        revoke_grants_for_client(&mut tx, id, RevokeReason::ClientDeleted, deleted_by_id).await?;
    sqlx::query("DELETE FROM mcp_oauth_authorization_codes WHERE mcp_oauth_client_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM mcp_oauth_refresh_tokens WHERE mcp_oauth_client_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM mcp_oauth_grants WHERE mcp_oauth_client_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let deleted = model::delete::<McpOauthClient, _>(&mut *tx, id).await?;
    tx.commit().await?;
    Ok((deleted, revoked))
}

async fn spend_authorization_codes(conn: &mut PgConnection, client_id: i64) -> Result<()> {
    sqlx::query(
        "UPDATE mcp_oauth_authorization_codes SET consumed_at = now(), updated_at = now() \
         WHERE mcp_oauth_client_id = $1 AND consumed_at IS NULL",
    )
    .bind(client_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A client as the Console's admin screens render it.
#[derive(Clone, Debug, FromRow)]
pub struct McpClientDetail {
    #[sqlx(flatten)]
    pub client: McpClient,
    pub created_by_id: Option<i64>,
    pub created_by_email: Option<String>,
    pub secret_rotated_at: Option<PrimitiveDateTime>,
    pub last_used_at: Option<PrimitiveDateTime>,
    pub created_at: PrimitiveDateTime,
    pub updated_at: PrimitiveDateTime,
    pub live_grants_count: i64,
}

fn mcp_client_detail_select() -> String {
    format!(
        "SELECT {MCP_CLIENT_COLUMNS}, c.created_by_id, u.email AS created_by_email, \
         c.secret_rotated_at, c.last_used_at, c.created_at, c.updated_at, \
         (SELECT COUNT(*) FROM mcp_oauth_grants g WHERE g.mcp_oauth_client_id = c.id \
          AND {GRANT_LIVE}) AS live_grants_count \
         FROM mcp_oauth_clients c LEFT JOIN users u ON u.id = c.created_by_id"
    )
}

/// Every client, admin-registered first, then newest first.
pub async fn admin_mcp_clients(pool: &PgPool) -> Result<Vec<McpClientDetail>> {
    Ok(sqlx::query_as(&format!(
        "{} ORDER BY (c.registration_source = 'admin') DESC, c.id DESC",
        mcp_client_detail_select()
    ))
    .fetch_all(pool)
    .await?)
}

pub async fn admin_mcp_client(pool: &PgPool, id: i64) -> Result<Option<McpClientDetail>> {
    Ok(
        sqlx::query_as(&format!("{} WHERE c.id = $1", mcp_client_detail_select()))
            .bind(id)
            .fetch_optional(pool)
            .await?,
    )
}

/// A stored authorization-code row, minus the digest.
#[derive(Clone, Debug, FromRow)]
pub struct StoredAuthorizationCode {
    pub id: i64,
    pub client_id: i64,
    pub user_id: i64,
    pub principal_id: i64,
    pub redirect_uri: String,
    pub resource: String,
    #[sqlx(json)]
    pub scopes: Vec<String>,
    pub code_challenge: String,
}

#[allow(clippy::too_many_arguments)]
pub async fn create_authorization_code(
    pool: &PgPool,
    client_id: i64,
    user_id: i64,
    principal_id: i64,
    redirect_uri: &str,
    code_challenge: &str,
    resource: &str,
    scopes: &[String],
) -> Result<String> {
    let plaintext = issue_authorization_code();
    sqlx::query(
        "INSERT INTO mcp_oauth_authorization_codes \
         (mcp_oauth_client_id, user_id, principal_id, redirect_uri, code_challenge, code_hash, \
          resource, scopes, expires_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, \
          (now() + ($9 * interval '1 second')), now(), now())",
    )
    .bind(client_id)
    .bind(user_id)
    .bind(principal_id)
    .bind(redirect_uri)
    .bind(code_challenge)
    .bind(hash_token(&plaintext))
    .bind(resource)
    .bind(Value::from(scopes.to_vec()))
    .bind(AUTHORIZATION_CODE_TTL_SECONDS)
    .execute(pool)
    .await?;
    Ok(plaintext)
}

pub async fn find_usable_authorization_code(
    pool: &PgPool,
    plaintext: &str,
) -> Result<Option<StoredAuthorizationCode>> {
    Ok(sqlx::query_as(
        "SELECT id, mcp_oauth_client_id AS client_id, user_id, principal_id, redirect_uri, \
         resource, scopes, code_challenge \
         FROM mcp_oauth_authorization_codes \
         WHERE code_hash = $1 AND consumed_at IS NULL AND expires_at > now()",
    )
    .bind(hash_token(plaintext))
    .fetch_optional(pool)
    .await?)
}

/// Consume a code if it is still usable. Returns whether this call won the race
/// against a concurrent exchange.
///
/// `consumed_at` is a server clock value, so the statement stays plain SQL.
pub async fn consume_authorization_code(pool: &PgPool, id: i64) -> Result<bool> {
    let result = sqlx::query(
        "UPDATE mcp_oauth_authorization_codes SET consumed_at = now(), updated_at = now() \
         WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// The grant an authorization-code exchange should create.
#[derive(Clone, Copy, Debug)]
pub struct CodeExchange {
    /// The authorization code row.
    pub code_id: i64,
    /// The authenticated client the code must belong to.
    pub client_id: i64,
    /// The grant's absolute lifetime. `None` keeps an uncapped `mcp:tools`
    /// grant.
    pub max_lifetime_seconds: Option<i64>,
    /// The first refresh token's lifetime.
    pub refresh_ttl_seconds: i64,
}

/// What [`exchange_authorization_code`] did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CodeExchangeOutcome {
    /// The code was consumed into a new grant with its first refresh token.
    Issued {
        grant_id: i64,
        refresh_token: String,
        /// The grant's absolute cap as Unix seconds, when it has one.
        grant_expires_at: Option<i64>,
    },
    /// The code was already consumed or expired, or is not this client's.
    CodeUnusable,
    /// The client was disabled, or its redirect URIs or scopes no longer
    /// cover the code. The code is spent.
    ClientChanged,
    /// The user is no longer active. The code is spent and every grant of the
    /// user is revoked.
    UserInactive,
}

/// Exchanges an authorization code for a grant in one transaction.
///
/// The client row is locked (shared) and re-read, so a concurrent edit,
/// disable, or delete either lands first, and the code is refused against the
/// client's current redirect URIs, scopes, and `disabled_at`, or waits for this
/// exchange and then revokes the grant it created. The user row is locked
/// (`FOR UPDATE`) and re-checked for `active`, so a concurrent `disable_user`
/// either commits first and this exchange refuses, or commits after and
/// revokes the new grant; no live grant is left behind for a disabled user.
pub async fn exchange_authorization_code(
    pool: &PgPool,
    exchange: &CodeExchange,
) -> Result<CodeExchangeOutcome> {
    let mut tx = pool.begin().await?;
    let client: Option<McpClient> = sqlx::query_as(&format!(
        "SELECT {MCP_CLIENT_COLUMNS} FROM mcp_oauth_clients c WHERE c.id = $1 FOR SHARE"
    ))
    .bind(exchange.client_id)
    .fetch_optional(&mut *tx)
    .await?;
    let code: Option<StoredAuthorizationCode> = sqlx::query_as(
        "SELECT id, mcp_oauth_client_id AS client_id, user_id, principal_id, redirect_uri, \
         resource, scopes, code_challenge \
         FROM mcp_oauth_authorization_codes \
         WHERE id = $1 AND consumed_at IS NULL AND expires_at > now() FOR UPDATE",
    )
    .bind(exchange.code_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(code) = code.filter(|code| code.client_id == exchange.client_id) else {
        tx.rollback().await?;
        return Ok(CodeExchangeOutcome::CodeUnusable);
    };
    sqlx::query(
        "UPDATE mcp_oauth_authorization_codes SET consumed_at = now(), updated_at = now() \
         WHERE id = $1",
    )
    .bind(code.id)
    .execute(&mut *tx)
    .await?;
    let client_still_covers_code = client.is_some_and(|client| {
        !client.is_disabled()
            && client.redirect_uri_allowed(&code.redirect_uri)
            && client.allows_scopes(&code.scopes)
    });
    if !client_still_covers_code {
        tx.commit().await?;
        return Ok(CodeExchangeOutcome::ClientChanged);
    }
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM users WHERE id = $1 FOR UPDATE")
            .bind(code.user_id)
            .fetch_optional(&mut *tx)
            .await?;
    if status.as_deref() != Some("active") {
        revoke_grants_for_user(&mut tx, code.user_id).await?;
        tx.commit().await?;
        return Ok(CodeExchangeOutcome::UserInactive);
    }
    let grant_id = create_grant(
        &mut tx,
        &NewGrant {
            client_id: exchange.client_id,
            user_id: code.user_id,
            principal_id: code.principal_id,
            resource: &code.resource,
            scopes: &code.scopes,
            max_lifetime_seconds: exchange.max_lifetime_seconds,
        },
    )
    .await?;
    let (_, refresh_token) =
        create_refresh_token(&mut tx, grant_id, exchange.refresh_ttl_seconds).await?;
    let grant_expires_at: Option<i64> = sqlx::query_scalar(
        "SELECT CAST(FLOOR(EXTRACT(EPOCH FROM expires_at)) AS bigint) \
         FROM mcp_oauth_grants WHERE id = $1",
    )
    .bind(grant_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(CodeExchangeOutcome::Issued {
        grant_id,
        refresh_token,
        grant_expires_at,
    })
}

/// Why a grant or refresh token stopped working. The values are the schema's
/// `revoked_reason` check list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevokeReason {
    /// The user revoked it from Connected apps.
    User,
    /// An admin revoked it.
    Admin,
    /// The client revoked it at the RFC 7009 revocation endpoint.
    Client,
    /// An already-rotated refresh token was presented again.
    Replay,
    ClientDisabled,
    ClientDeleted,
    AccountDisabled,
    RedirectUrisChanged,
    ScopesChanged,
}

impl RevokeReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Admin => "admin",
            Self::Client => "client",
            Self::Replay => "replay",
            Self::ClientDisabled => "client_disabled",
            Self::ClientDeleted => "client_deleted",
            Self::AccountDisabled => "account_disabled",
            Self::RedirectUrisChanged => "redirect_uris_changed",
            Self::ScopesChanged => "scopes_changed",
        }
    }
}

/// The SQL condition (over `g`, a `mcp_oauth_grants` row) for a grant that can
/// still refresh: not revoked, inside its absolute cap, and holding a usable
/// refresh token.
const GRANT_LIVE: &str = "g.revoked_at IS NULL \
     AND (g.expires_at IS NULL OR g.expires_at > now()) \
     AND EXISTS (SELECT 1 FROM mcp_oauth_refresh_tokens t WHERE t.mcp_oauth_grant_id = g.id \
                 AND t.revoked_at IS NULL AND t.expires_at > now())";

/// One grant, as Connected apps and the admin grants list render it.
#[derive(Clone, Debug, FromRow)]
pub struct GrantRow {
    pub id: i64,
    pub client_id: i64,
    pub client_name: String,
    pub client_registration_source: String,
    pub client_disabled_at: Option<PrimitiveDateTime>,
    pub user_id: i64,
    pub user_email: String,
    pub principal_id: i64,
    pub resource: String,
    #[sqlx(json)]
    pub scopes: Vec<String>,
    pub expires_at: Option<PrimitiveDateTime>,
    pub last_used_at: Option<PrimitiveDateTime>,
    pub revoked_at: Option<PrimitiveDateTime>,
    pub revoked_reason: Option<String>,
    pub revoked_by_id: Option<i64>,
    pub created_at: PrimitiveDateTime,
    pub live: bool,
}

impl GrantRow {
    /// Whether the grant can run the user's sessions, not only read them.
    pub fn high_privilege(&self) -> bool {
        self.scopes.iter().any(|scope| scope == "sessions:write")
    }
}

fn grant_select() -> String {
    format!(
        "SELECT g.id, g.mcp_oauth_client_id AS client_id, COALESCE(c.name, '') AS client_name, \
         c.registration_source AS client_registration_source, c.disabled_at AS client_disabled_at, \
         g.user_id, u.email AS user_email, g.principal_id, g.resource, g.scopes, g.expires_at, \
         g.last_used_at, g.revoked_at, g.revoked_reason, g.revoked_by_id, g.created_at, \
         ({GRANT_LIVE} AND c.disabled_at IS NULL) AS live \
         FROM mcp_oauth_grants g \
         JOIN mcp_oauth_clients c ON c.id = g.mcp_oauth_client_id \
         JOIN users u ON u.id = g.user_id"
    )
}

/// The grant to create when an authorization code is exchanged.
#[derive(Clone, Debug)]
pub struct NewGrant<'a> {
    pub client_id: i64,
    pub user_id: i64,
    pub principal_id: i64,
    pub resource: &'a str,
    pub scopes: &'a [String],
    /// The absolute lifetime. `None` keeps an uncapped `mcp:tools` grant.
    pub max_lifetime_seconds: Option<i64>,
}

/// Creates a grant and returns its id.
pub async fn create_grant(conn: &mut PgConnection, grant: &NewGrant<'_>) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "INSERT INTO mcp_oauth_grants \
         (mcp_oauth_client_id, user_id, principal_id, resource, scopes, expires_at, \
          created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, \
          CASE WHEN $6::bigint IS NULL THEN NULL ELSE now() + ($6 * interval '1 second') END, \
          now(), now()) \
         RETURNING id",
    )
    .bind(grant.client_id)
    .bind(grant.user_id)
    .bind(grant.principal_id)
    .bind(grant.resource)
    .bind(Value::from(grant.scopes.to_vec()))
    .bind(grant.max_lifetime_seconds)
    .fetch_one(&mut *conn)
    .await?)
}

/// Issues a refresh token in grant `grant_id`, valid for `ttl_seconds` but
/// never past the grant's own cap. Returns the token's id and plaintext. A
/// revoked grant issues nothing.
pub async fn create_refresh_token(
    conn: &mut PgConnection,
    grant_id: i64,
    ttl_seconds: i64,
) -> Result<(i64, String)> {
    let plaintext = issue_refresh_token();
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO mcp_oauth_refresh_tokens \
         (mcp_oauth_grant_id, mcp_oauth_client_id, user_id, principal_id, resource, scopes, \
          token_hash, expires_at, created_at, updated_at) \
         SELECT g.id, g.mcp_oauth_client_id, g.user_id, g.principal_id, g.resource, g.scopes, \
          $2, LEAST(now() + ($3 * interval '1 second'), g.expires_at), now(), now() \
         FROM mcp_oauth_grants g WHERE g.id = $1 AND g.revoked_at IS NULL \
         RETURNING id",
    )
    .bind(grant_id)
    .bind(hash_token(&plaintext))
    .bind(ttl_seconds)
    .fetch_optional(&mut *conn)
    .await?;
    let id = id.ok_or_else(|| crate::Error::InvalidData("the grant is revoked".to_owned()))?;
    Ok((id, plaintext))
}

/// A stored refresh token with its grant's state, minus the digest. Revoked and
/// expired tokens are returned too, so the caller can tell a replay apart.
#[derive(Clone, Debug, FromRow)]
pub struct StoredRefreshToken {
    pub id: i64,
    pub grant_id: i64,
    pub client_id: i64,
    pub user_id: i64,
    pub principal_id: i64,
    pub resource: String,
    #[sqlx(json)]
    pub scopes: Vec<String>,
    pub revoked: bool,
    pub revoked_reason: Option<String>,
    pub expired: bool,
    pub grant_revoked: bool,
    pub grant_expired: bool,
    /// Seconds until the grant's absolute cap, when it has one.
    pub grant_remaining_seconds: Option<i64>,
    /// The grant's absolute cap as Unix seconds, when it has one.
    pub grant_expires_at: Option<i64>,
}

impl StoredRefreshToken {
    /// Whether this token can be exchanged right now.
    pub fn usable(&self) -> bool {
        !self.revoked && !self.expired && !self.grant_revoked && !self.grant_expired
    }
}

const REFRESH_TOKEN_SELECT: &str = "SELECT t.id, t.mcp_oauth_grant_id AS grant_id, \
     t.mcp_oauth_client_id AS client_id, t.user_id, t.principal_id, t.resource, t.scopes, \
     (t.revoked_at IS NOT NULL) AS revoked, t.revoked_reason, (t.expires_at <= now()) AS expired, \
     (g.revoked_at IS NOT NULL) AS grant_revoked, \
     (g.expires_at IS NOT NULL AND g.expires_at <= now()) AS grant_expired, \
     CAST(EXTRACT(EPOCH FROM (g.expires_at - now())) AS bigint) AS grant_remaining_seconds, \
     CAST(FLOOR(EXTRACT(EPOCH FROM g.expires_at)) AS bigint) AS grant_expires_at \
     FROM mcp_oauth_refresh_tokens t JOIN mcp_oauth_grants g ON g.id = t.mcp_oauth_grant_id";

/// The refresh token whose plaintext is `plaintext`, in any state.
///
/// A token with no grant was issued by an api-rs release that predates grants
/// while a rolling upgrade was in flight; it is adopted into a grant of its
/// own first, exactly as migration 9003 backfilled the tokens that existed
/// then, so it keeps working.
pub async fn find_refresh_token_by_hash(
    pool: &PgPool,
    plaintext: &str,
) -> Result<Option<StoredRefreshToken>> {
    let digest = hash_token(plaintext);
    adopt_legacy_refresh_token(pool, &digest).await?;
    Ok(
        sqlx::query_as(&format!("{REFRESH_TOKEN_SELECT} WHERE t.token_hash = $1"))
            .bind(&digest)
            .fetch_optional(pool)
            .await?,
    )
}

/// Gives the grantless refresh token with digest `digest`, if there is one, a
/// grant of its own: uncapped, with the token's client, user, principal,
/// resource, and scopes, and revoked (`legacy`) when the token already is. The
/// token row is locked, so concurrent adoptions create one grant.
async fn adopt_legacy_refresh_token(pool: &PgPool, digest: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    let legacy: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM mcp_oauth_refresh_tokens \
         WHERE token_hash = $1 AND mcp_oauth_grant_id IS NULL FOR UPDATE",
    )
    .bind(digest)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(token_id) = legacy else {
        tx.rollback().await?;
        return Ok(());
    };
    let grant_id: i64 = sqlx::query_scalar(
        "INSERT INTO mcp_oauth_grants \
         (mcp_oauth_client_id, user_id, principal_id, resource, scopes, expires_at, \
          last_used_at, revoked_at, revoked_reason, created_at, updated_at) \
         SELECT t.mcp_oauth_client_id, t.user_id, t.principal_id, t.resource, t.scopes, NULL, \
          t.last_used_at, t.revoked_at, \
          CASE WHEN t.revoked_at IS NULL THEN NULL ELSE 'legacy' END, now(), now() \
         FROM mcp_oauth_refresh_tokens t WHERE t.id = $1 \
         RETURNING id",
    )
    .bind(token_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE mcp_oauth_refresh_tokens \
         SET mcp_oauth_grant_id = $2, \
             revoked_reason = CASE WHEN revoked_at IS NULL THEN revoked_reason \
                                   ELSE COALESCE(revoked_reason, 'legacy') END \
         WHERE id = $1",
    )
    .bind(token_id)
    .bind(grant_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The result of presenting a refresh token for rotation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RotateOutcome {
    /// The token was rotated; this is its replacement's plaintext.
    Rotated { refresh_token: String },
    /// The token had already been rotated. Its whole grant was revoked with
    /// `replay` in the same transaction.
    Replayed { grant_id: i64 },
    /// The token is expired, or revoked for another reason, or its grant is.
    Invalid,
}

/// Rotates refresh token `token_id` atomically.
///
/// The token row and its grant are locked, so of two concurrent refreshes with
/// one token exactly one rotates it; the other then finds it already rotated,
/// which is a replay, and revokes the family. That is deliberate: the
/// legitimate client and a thief cannot be told apart, so neither keeps it.
pub async fn rotate_refresh_token(
    pool: &PgPool,
    token_id: i64,
    ttl_seconds: i64,
) -> Result<RotateOutcome> {
    let mut tx = pool.begin().await?;
    let token: Option<StoredRefreshToken> = sqlx::query_as(&format!(
        "{REFRESH_TOKEN_SELECT} WHERE t.id = $1 FOR UPDATE OF t, g"
    ))
    .bind(token_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(token) = token else {
        tx.rollback().await?;
        return Ok(RotateOutcome::Invalid);
    };
    if token.revoked && token.revoked_reason.as_deref() == Some("rotated") {
        revoke_grant_in_tx(&mut tx, token.grant_id, RevokeReason::Replay, None).await?;
        tx.commit().await?;
        return Ok(RotateOutcome::Replayed {
            grant_id: token.grant_id,
        });
    }
    if !token.usable() {
        tx.rollback().await?;
        return Ok(RotateOutcome::Invalid);
    }
    sqlx::query(
        "UPDATE mcp_oauth_refresh_tokens \
         SET revoked_at = now(), revoked_reason = 'rotated', last_used_at = now(), \
             updated_at = now() \
         WHERE id = $1",
    )
    .bind(token.id)
    .execute(&mut *tx)
    .await?;
    let (replacement_id, plaintext) =
        create_refresh_token(&mut tx, token.grant_id, ttl_seconds).await?;
    sqlx::query("UPDATE mcp_oauth_refresh_tokens SET replaced_by_id = $2 WHERE id = $1")
        .bind(token.id)
        .bind(replacement_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE mcp_oauth_grants SET last_used_at = now(), updated_at = now() WHERE id = $1",
    )
    .bind(token.grant_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(RotateOutcome::Rotated {
        refresh_token: plaintext,
    })
}

/// Revokes grant `grant_id` and every refresh token in it. Returns whether
/// this call revoked it (`false` when it already was).
pub async fn revoke_grant(
    pool: &PgPool,
    grant_id: i64,
    reason: RevokeReason,
    revoked_by_id: Option<i64>,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    let revoked = revoke_grant_in_tx(&mut tx, grant_id, reason, revoked_by_id).await?;
    tx.commit().await?;
    Ok(revoked)
}

async fn revoke_grant_in_tx(
    conn: &mut PgConnection,
    grant_id: i64,
    reason: RevokeReason,
    revoked_by_id: Option<i64>,
) -> Result<bool> {
    let revoked = sqlx::query(
        "UPDATE mcp_oauth_grants \
         SET revoked_at = now(), revoked_reason = $2, revoked_by_id = $3, updated_at = now() \
         WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(grant_id)
    .bind(reason.as_str())
    .bind(revoked_by_id)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        > 0;
    revoke_family_tokens(conn, "mcp_oauth_grant_id = $1", grant_id).await?;
    Ok(revoked)
}

/// Revokes every grant (and refresh token) of client `client_id`. Returns the
/// grants this call revoked.
async fn revoke_grants_for_client(
    conn: &mut PgConnection,
    client_id: i64,
    reason: RevokeReason,
    revoked_by_id: Option<i64>,
) -> Result<Vec<i64>> {
    let revoked: Vec<i64> = sqlx::query_scalar(
        "UPDATE mcp_oauth_grants \
         SET revoked_at = now(), revoked_reason = $2, revoked_by_id = $3, updated_at = now() \
         WHERE mcp_oauth_client_id = $1 AND revoked_at IS NULL RETURNING id",
    )
    .bind(client_id)
    .bind(reason.as_str())
    .bind(revoked_by_id)
    .fetch_all(&mut *conn)
    .await?;
    revoke_family_tokens(conn, "mcp_oauth_client_id = $1", client_id).await?;
    Ok(revoked)
}

/// Revokes every grant (and refresh token) of user `user_id` with
/// `account_disabled`. `disable_user` and the inactive-user token paths share
/// it. Returns the grants this call revoked.
pub(crate) async fn revoke_grants_for_user(
    conn: &mut PgConnection,
    user_id: i64,
) -> Result<Vec<i64>> {
    let revoked: Vec<i64> = sqlx::query_scalar(
        "UPDATE mcp_oauth_grants \
         SET revoked_at = now(), revoked_reason = 'account_disabled', updated_at = now() \
         WHERE user_id = $1 AND revoked_at IS NULL RETURNING id",
    )
    .bind(user_id)
    .fetch_all(&mut *conn)
    .await?;
    revoke_family_tokens(conn, "user_id = $1", user_id).await?;
    Ok(revoked)
}

/// `revoked_at` is a server clock value, so this stays plain SQL. `filter` is
/// one of the fixed conditions above, never caller input.
async fn revoke_family_tokens(conn: &mut PgConnection, filter: &str, id: i64) -> Result<()> {
    sqlx::query(&format!(
        "UPDATE mcp_oauth_refresh_tokens \
         SET revoked_at = now(), revoked_reason = 'grant_revoked', updated_at = now() \
         WHERE {filter} AND revoked_at IS NULL"
    ))
    .bind(id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Revokes every grant and refresh token of the user. Called when an inactive
/// user's grant is presented. Returns the grants this call revoked.
pub async fn revoke_refresh_tokens_for_user(pool: &PgPool, user_id: i64) -> Result<Vec<i64>> {
    let mut tx = pool.begin().await?;
    let revoked = revoke_grants_for_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(revoked)
}

/// The grant `id`, in any state.
pub async fn find_grant(pool: &PgPool, id: i64) -> Result<Option<GrantRow>> {
    Ok(
        sqlx::query_as(&format!("{} WHERE g.id = $1", grant_select()))
            .bind(id)
            .fetch_optional(pool)
            .await?,
    )
}

/// The user's live grants, newest first: what Connected apps lists.
pub async fn list_grants_for_user(pool: &PgPool, user_id: i64) -> Result<Vec<GrantRow>> {
    Ok(sqlx::query_as(&format!(
        "{} WHERE g.user_id = $1 AND {GRANT_LIVE} AND c.disabled_at IS NULL \
         ORDER BY g.created_at DESC, g.id DESC",
        grant_select()
    ))
    .bind(user_id)
    .fetch_all(pool)
    .await?)
}

/// Which grants the admin list shows.
#[derive(Clone, Debug, Default)]
pub struct GrantFilter {
    pub user_id: Option<i64>,
    pub client_id: Option<i64>,
    /// Also list revoked and expired grants.
    pub include_inactive: bool,
}

/// Grants matching `filter`, newest first, at most 500.
pub async fn list_grants(pool: &PgPool, filter: &GrantFilter) -> Result<Vec<GrantRow>> {
    Ok(sqlx::query_as(&format!(
        "{} WHERE ($1::bigint IS NULL OR g.user_id = $1) \
         AND ($2::bigint IS NULL OR g.mcp_oauth_client_id = $2) \
         AND ($3 OR ({GRANT_LIVE} AND c.disabled_at IS NULL)) \
         ORDER BY g.created_at DESC, g.id DESC LIMIT 500",
        grant_select()
    ))
    .bind(filter.user_id)
    .bind(filter.client_id)
    .bind(filter.include_inactive)
    .fetch_all(pool)
    .await?)
}

/// Whether a session access token's grant still authorizes it: the grant is
/// not revoked or past its cap and names this user, client, and principal; the
/// user is active; the principal is the user's console-user principal; and the
/// client is an enabled, admin-registered confidential client. api-rs checks
/// this on every request and while an event stream is open.
pub async fn grant_is_live(
    pool: &PgPool,
    grant_id: i64,
    user_id: i64,
    client_id: i64,
    principal_id: i64,
) -> Result<bool> {
    grant_admits(pool, grant_id, user_id, client_id, principal_id, true).await
}

/// Whether an `/mcp` access token's grant still authorizes it: the same live
/// grant, user, principal, and enabled-client checks as [`grant_is_live`], for
/// any client kind (dynamic public `mcp:tools` clients included). api-rs checks
/// this for every `/mcp` token that names a grant (`gid`); tokens issued before
/// grants existed carry none and keep their signature-and-expiry check.
pub async fn mcp_grant_is_live(
    pool: &PgPool,
    grant_id: i64,
    user_id: i64,
    client_id: i64,
    principal_id: i64,
) -> Result<bool> {
    grant_admits(pool, grant_id, user_id, client_id, principal_id, false).await
}

async fn grant_admits(
    pool: &PgPool,
    grant_id: i64,
    user_id: i64,
    client_id: i64,
    principal_id: i64,
    session_client: bool,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM mcp_oauth_grants g \
         JOIN mcp_oauth_clients c ON c.id = g.mcp_oauth_client_id \
         JOIN users u ON u.id = g.user_id \
         JOIN principals p ON p.id = g.principal_id \
         WHERE g.id = $1 AND g.user_id = $2 AND g.mcp_oauth_client_id = $3 \
           AND g.principal_id = $4 \
           AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > now()) \
           AND c.disabled_at IS NULL \
           AND (NOT $5 OR (c.registration_source = 'admin' \
                           AND c.token_endpoint_auth_method = 'client_secret_basic')) \
           AND u.status = 'active' \
           AND p.kind = 'console_user' AND p.console_user_id = u.id)",
    )
    .bind(grant_id)
    .bind(user_id)
    .bind(client_id)
    .bind(principal_id)
    .bind(session_client)
    .fetch_one(pool)
    .await?)
}

/// Touches `last_used_at`. The touched column is a server clock value, so the
/// statement stays plain SQL.
pub async fn touch_mcp_client_last_used(pool: &PgPool, id: i64) -> Result<()> {
    sqlx::query(
        "UPDATE mcp_oauth_clients SET last_used_at = now(), updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// The principal an MCP token names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserPrincipal {
    pub id: i64,
    pub foreign_id: String,
}

/// The provisioning retry budget.
const PROVISION_MAX_ATTEMPTS: u32 = 3;

/// Find or create the console-user principal for `user`, and seed the
/// `user-mcp` role on first creation.
///
/// Concurrent callers for one user race to insert the same `foreign_id`, so
/// this retries Postgres' `unique_violation` and finds the winner's row on the
/// next attempt.
pub async fn provision_user_principal(pool: &PgPool, user: &ConsoleUser) -> Result<UserPrincipal> {
    let mut attempts = 0;
    loop {
        attempts += 1;
        match provision_user_principal_once(pool, user).await {
            Err(crate::Error::Database(error))
                if is_unique_violation(&error) && attempts < PROVISION_MAX_ATTEMPTS =>
            {
                continue;
            }
            result => return result,
        }
    }
}

/// The provisioner addressed by user id: the `ScheduledTask` author path.
/// Returns `None` when the user no longer exists.
///
/// This is the same provisioner the MCP consent path calls, so both paths write
/// an identical principal row and the same role assignments.
pub(crate) async fn provision_console_user_principal(
    pool: &PgPool,
    user_id: i64,
) -> Result<Option<UserPrincipal>> {
    let Some(user) = find_console_user(pool, user_id).await? else {
        return Ok(None);
    };
    provision_user_principal(pool, &user).await.map(Some)
}

/// Postgres' `unique_violation`.
fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(
        error,
        sqlx::Error::Database(database) if database.code().as_deref() == Some("23505")
    )
}

async fn provision_user_principal_once(pool: &PgPool, user: &ConsoleUser) -> Result<UserPrincipal> {
    let mut tx = pool.begin().await?;
    let principal = provision_principal_in_tx(&mut tx, user).await?;
    tx.commit().await?;
    Ok(principal)
}

/// The provisioner's transaction body. Shared by every path that provisions a
/// console-user principal so they cannot drift.
async fn provision_principal_in_tx(
    tx: &mut PgConnection,
    user: &ConsoleUser,
) -> Result<UserPrincipal> {
    let foreign_id = console_user_foreign_id(&user.email);
    let name = user
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(&user.email);

    let existing =
        model::find_by_foreign_id::<Principal, ProvisionedPrincipalRow, _>(&mut *tx, &foreign_id)
            .await?;
    let (principal_id, foreign_id, newly_created) = match existing {
        Some(row) => {
            let id = row.id;
            let saved_foreign_id = row.foreign_id;
            let (slack_user_id, slack_team_id) =
                unambiguous_slack_identity(&mut *tx, user.id).await?;
            // Only the identity fields that were found are merged, so an absent
            // identity leaves a stored link alone, and the repo-cache label is
            // re-derived from the row's own capability value.
            let next_slack_user_id = slack_user_id.as_deref().or(row.slack_user_id.as_deref());
            let next_slack_team_id = slack_team_id.as_deref().or(row.slack_team_id.as_deref());
            let labels = principal_labels(&row.labels, &row.sandbox_repo_cache);
            let changed = row.name.as_deref() != Some(name)
                || row.kind != "console_user"
                || row.console_user_id != Some(user.id)
                || row.created_by_id.is_none()
                || row.slack_user_id.as_deref() != next_slack_user_id
                || row.slack_team_id.as_deref() != next_slack_team_id
                || row.labels != labels;
            if changed {
                // `created_by_id` is only filled in when it is still empty;
                // every other assignment is a plain literal now that the label
                // set is computed in Rust.
                sqlx::query(
                    "UPDATE principals SET \
                     created_by_id = COALESCE(created_by_id, $2), name = $3, kind = 'console_user', \
                     console_user_id = $2, slack_user_id = $4, slack_team_id = $5, labels = $6, \
                     updated_at = now() WHERE id = $1",
                )
                .bind(id)
                .bind(user.id)
                .bind(name)
                .bind(next_slack_user_id)
                .bind(next_slack_team_id)
                .bind(&labels)
                .execute(&mut *tx)
                .await?;
                // A sync-config field change bumps the principal's own cache
                // version.
                invalidate::invalidate(&mut *tx, Scope::Principal(id)).await?;
            }
            (id, saved_foreign_id, false)
        }
        None => {
            let (slack_user_id, slack_team_id) =
                unambiguous_slack_identity(&mut *tx, user.id).await?;
            let sql = write::insert_returning_sql(
                Principal::TABLE,
                &[
                    "foreign_id",
                    "name",
                    "kind",
                    "console_user_id",
                    "created_by_id",
                    "labels",
                    "slack_user_id",
                    "slack_team_id",
                ],
                "id",
            );
            let id: i64 = sqlx::query_scalar(&sql)
                .bind(&foreign_id)
                .bind(name)
                .bind("console_user")
                .bind(user.id)
                .bind(user.id)
                // A new `principals` row takes the schema's `sandbox_repo_cache`
                // default ("all"), which `apply_sandbox_repo_cache_label` copies
                // into the labels before the insert.
                .bind(principal_labels(&json!({}), "all"))
                .bind(slack_user_id)
                .bind(slack_team_id)
                .fetch_one(&mut *tx)
                .await?;
            (id, foreign_id, true)
        }
    };

    if newly_created {
        // Assigning the default roles is a set-style insert, so it produces no
        // per-record sync-config invalidation.
        sqlx::query(
            "INSERT INTO principal_roles (principal_id, role_id, created_at, updated_at) \
             SELECT $1, id, now(), now() FROM roles WHERE assign_by_default = true \
             ON CONFLICT DO NOTHING",
        )
        .bind(principal_id)
        .execute(&mut *tx)
        .await?;
        seed_user_mcp_role(&mut *tx, user.id, principal_id).await?;
    }
    // `Principal`'s after-commit hook reconciles matching OAuth credentials.
    crate::areas::reconciliation::apply_for_principal(&mut *tx, principal_id).await?;
    Ok(UserPrincipal {
        id: principal_id,
        foreign_id,
    })
}

/// The `principals` columns the provisioner compares a stored row against.
#[derive(Debug, FromRow)]
struct ProvisionedPrincipalRow {
    id: i64,
    foreign_id: String,
    name: Option<String>,
    kind: String,
    console_user_id: Option<i64>,
    created_by_id: Option<i64>,
    slack_user_id: Option<String>,
    slack_team_id: Option<String>,
    labels: Value,
    sandbox_repo_cache: String,
}

/// The label every provisioned principal and the `user-mcp` role carry.
fn managed_by_labels() -> Value {
    json!({ "managed-by": "centaur" })
}

async fn seed_user_mcp_role(tx: &mut PgConnection, user_id: i64, principal_id: i64) -> Result<()> {
    // An existing role keeps its name and labels.
    let role_sql = format!(
        "{} ON CONFLICT (foreign_id) DO NOTHING",
        write::insert_sql(
            Role::TABLE,
            &["foreign_id", "name", "labels", "created_by_id"]
        )
    );
    sqlx::query(&role_sql)
        .bind("user-mcp")
        .bind("User MCP")
        .bind(managed_by_labels())
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    let role_id: i64 = sqlx::query_scalar("SELECT id FROM roles WHERE foreign_id = 'user-mcp'")
        .fetch_one(&mut *tx)
        .await?;
    let assignment_sql = format!(
        "{} ON CONFLICT (principal_id, role_id) DO NOTHING",
        write::insert_sql(PrincipalRole::TABLE, &["principal_id", "role_id"])
    );
    let assigned = sqlx::query(&assignment_sql)
        .bind(principal_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        > 0;
    if assigned {
        // `PrincipalRole` includes `SyncConfigCacheInvalidation`, so creating
        // the assignment bumps the principal once.
        invalidate::invalidate(&mut *tx, Scope::Principal(principal_id)).await?;
    }
    Ok(())
}

/// The `(subject, team_id)` pair of one Slack identity.
#[derive(Clone, Debug, FromRow)]
struct SlackIdentityRow {
    subject: Option<String>,
    team_id: Option<String>,
}

async fn unambiguous_slack_identity(
    tx: &mut PgConnection,
    user_id: i64,
) -> Result<(Option<String>, Option<String>)> {
    let rows: Vec<SlackIdentityRow> = sqlx::query_as(
        "SELECT subject, team_id FROM user_identities \
         WHERE user_id = $1 AND provider = 'slack' ORDER BY id",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut pairs: Vec<(String, String)> = rows
        .into_iter()
        .filter_map(|row| {
            let subject = row
                .subject
                .map(|value| value.trim().to_owned())
                .filter(|v| !v.is_empty())?;
            let team_id = row
                .team_id
                .map(|value| value.trim().to_owned())
                .filter(|v| !v.is_empty())?;
            Some((subject, team_id))
        })
        .collect();
    pairs.sort();
    pairs.dedup();
    let [(subject, team_id)] = pairs.as_slice() else {
        return Ok((None, None));
    };
    if !slack_user_id(subject) || !slack_team_id(team_id) {
        return Ok((None, None));
    }
    Ok((Some(subject.clone()), Some(team_id.clone())))
}

fn slack_user_id(value: &str) -> bool {
    if value == "USLACK" {
        return true;
    }
    let bytes = value.as_bytes();
    matches!(bytes.first(), Some(b'U' | b'W'))
        && bytes.len() >= 9
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
}

fn slack_team_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    matches!(bytes.first(), Some(b'T' | b'E'))
        && bytes.len() >= 9
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
}

/// The email shape an SSO user's address is checked against.
fn valid_console_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() {
        return false;
    }
    const LOCAL: &str =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.!#$%&'*+/=?^_`{|}~-";
    if !local.chars().all(|character| LOCAL.contains(character)) {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_alphanumeric())
            && label
                .chars()
                .last()
                .is_some_and(|character| character.is_ascii_alphanumeric())
            && label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
    })
}

/// The console-user principal's `foreign_id` for an email.
pub fn console_user_foreign_id(email: &str) -> String {
    let normalized = email.trim().to_lowercase();
    let mut safe = String::new();
    for character in normalized.chars() {
        let character = if character.is_ascii_alphanumeric() || "-._~".contains(character) {
            character
        } else {
            '-'
        };
        if character == '-' && safe.ends_with('-') {
            continue;
        }
        safe.push(character);
    }
    let safe: String = safe.chars().take(48).collect();
    let digest = hex::encode(Sha256::digest(normalized.as_bytes()));
    format!("console-user-{safe}-{}", &digest[..12])
}

/// Whether a client may use `value` as a redirect URI.
pub fn allowed_redirect_uri(value: &str) -> bool {
    if value.contains('*') {
        return false;
    }
    let Ok(uri) = Url::parse(value) else {
        return false;
    };
    if uri.fragment().is_some_and(|fragment| !fragment.is_empty()) || uri.scheme().is_empty() {
        return false;
    }
    match uri.scheme() {
        "https" => uri.host().is_some(),
        "http" => uri.host_str().is_some_and(loopback_host),
        // RFC 8252 private-use scheme; exact matching happens separately.
        _ => true,
    }
}

fn loopback_redirect_uri_match(registered: &Url, requested: &Url) -> bool {
    if registered.scheme() != "http" || requested.scheme() != "http" {
        return false;
    }
    if !loopback_host(registered.host_str().unwrap_or_default())
        || !loopback_host(requested.host_str().unwrap_or_default())
    {
        return false;
    }
    let registered_port = registered.port();
    if registered_port.is_some_and(|port| port != 80) {
        return false;
    }
    registered.path() == requested.path() && registered.query() == requested.query()
}

fn loopback_host(host: &str) -> bool {
    let normalized = host.trim_matches(['[', ']']).to_ascii_lowercase();
    normalized == "localhost"
        || normalized
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// The stable `foreign_id` of a principal, for MCP token observability claims.
pub async fn principal_foreign_id(pool: &PgPool, principal_id: i64) -> Result<Option<String>> {
    Ok(
        model::find_by_id::<Principal, PrincipalRow, _>(pool, principal_id)
            .await?
            .map(|row| row.foreign_id),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sso_user_creation_requires_a_valid_email() {
        assert!(valid_console_email("operator@example.test"));
        for malformed in ["not-an-email", "operator@", "@example.test", "a@b@c"] {
            assert!(!valid_console_email(malformed), "{malformed}");
        }
    }

    #[test]
    fn client_redirect_uris_follow_the_public_client_rules() {
        for allowed in [
            "http://localhost/callback",
            "http://127.0.0.1/callback",
            "http://[::1]:8080/callback",
            "https://example.test/callback",
            "cursor://anysphere.cursor-mcp/oauth/callback",
            "https://example.test/callback#",
        ] {
            assert!(allowed_redirect_uri(allowed), "{allowed}");
        }
        for refused in [
            "",
            "callback",
            "http://example.test/callback",
            "https://example.test/callback#fragment",
            "https://example.test/*",
        ] {
            assert!(!allowed_redirect_uri(refused), "{refused}");
        }
    }

    #[test]
    fn loopback_matching_ignores_only_the_registered_port() {
        let client = McpClient {
            id: 1,
            name: "Example".to_owned(),
            redirect_uris: vec!["http://localhost/callback".to_owned()],
            ..McpClient::default()
        };
        assert!(client.redirect_uri_allowed("http://localhost/callback"));
        assert!(client.redirect_uri_allowed("http://localhost:49153/callback"));
        assert!(client.redirect_uri_allowed("http://127.0.0.1:49153/callback"));
        assert!(!client.redirect_uri_allowed("http://localhost:49153/other"));
        assert!(!client.redirect_uri_allowed("http://localhost:49153/callback?x=1"));
        assert!(!client.redirect_uri_allowed("http://localhost:49153/callback#x"));

        let registered_port = McpClient {
            redirect_uris: vec!["http://localhost:3000/callback".to_owned()],
            ..client
        };
        assert!(!registered_port.redirect_uri_allowed("http://localhost:49153/callback"));
        assert!(registered_port.redirect_uri_allowed("http://localhost:3000/callback"));
    }

    #[test]
    fn tokens_use_console_prefixes_and_url_safe_bodies() {
        let code = issue_authorization_code();
        assert!(code.starts_with("mcpauth_"));
        assert_eq!(code.len(), "mcpauth_".len() + 64);
        assert!(
            code["mcpauth_".len()..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
        let refresh = issue_refresh_token();
        assert!(refresh.starts_with("mcprt_"));
        assert_eq!(hash_token("value").len(), 64);
    }
}
