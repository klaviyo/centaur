//! Console area: session OAuth grants and the confidential clients behind them.
//!
//! Every Console user sees and revokes their own grants ("Connected apps").
//! Admins list and revoke anyone's grants and register, edit, rotate, disable,
//! enable, and delete MCP OAuth clients. A confidential client's plaintext
//! secret is in the create and `rotate_secret` responses only, marked
//! `no-store`; its digest is never rendered. Editing a client's redirect URIs
//! or scopes, disabling it, or deleting it revokes every grant it holds.

use axum::{
    extract::{Path, State},
    response::Response,
    routing::{delete, get, post},
};
use centaur_console_db::ConsoleUser;
use centaur_console_db::FieldErrors;
use centaur_console_db::areas::auth_pages::{
    ClientUpdate, ConfidentialClientPatch, GrantFilter, GrantRow, McpClientDetail,
    NewConfidentialClient, RevokeReason, SESSION_SCOPES, admin_mcp_client, admin_mcp_clients,
    create_confidential_client, delete_client, disable_client, enable_client, find_grant,
    list_grants, list_grants_for_user, revoke_grant, rotate_client_secret,
    strict_https_redirect_uri, update_confidential_client,
};
use centaur_console_db::model::{ConsoleModel, McpOauthClient, McpOauthGrant, User as UserModel};
use serde::{Deserialize, Serialize};
use time::PrimitiveDateTime;

use super::admin::common::{self, json_ok, no_store};
use crate::{
    AppState,
    console::guard::GuardedRoutes,
    console::{
        http::{ConsoleError, created_data, json_data, no_content},
        request::{ConsoleData, ConsoleQuery},
    },
    grant_revocation::end_grant_executions,
};

pub(crate) fn console(routes: GuardedRoutes) -> GuardedRoutes {
    routes
        .console_user("/oauth_grants", get(my_grants))
        .console_user("/oauth_grants/{id}", delete(revoke_my_grant))
        .console_admin("/admin/oauth_grants", get(all_grants))
        .console_admin("/admin/oauth_grants/{id}", delete(revoke_any_grant))
        .console_admin("/mcp_oauth_clients", get(clients).post(create_client))
        .console_admin(
            "/mcp_oauth_clients/{id}",
            get(show_client).patch(update_client).delete(destroy_client),
        )
        .console_admin("/mcp_oauth_clients/{id}/rotate_secret", post(rotate_secret))
        .console_admin("/mcp_oauth_clients/{id}/disable", post(disable))
        .console_admin("/mcp_oauth_clients/{id}/enable", post(enable))
}

/// A grant as Connected apps and the admin list render it.
#[derive(Serialize)]
struct GrantPayload {
    id: String,
    client: GrantClientPayload,
    user: UserRefPayload,
    scopes: Vec<String>,
    resource: String,
    high_privilege: bool,
    live: bool,
    #[serde(with = "centaur_console_db::timestamp::primitive")]
    created_at: PrimitiveDateTime,
    #[serde(with = "centaur_console_db::timestamp::primitive_option")]
    last_used_at: Option<PrimitiveDateTime>,
    #[serde(with = "centaur_console_db::timestamp::primitive_option")]
    expires_at: Option<PrimitiveDateTime>,
    #[serde(with = "centaur_console_db::timestamp::primitive_option")]
    revoked_at: Option<PrimitiveDateTime>,
    revoked_reason: Option<String>,
}

#[derive(Serialize)]
struct GrantClientPayload {
    id: String,
    name: String,
    registration_source: String,
    disabled: bool,
}

#[derive(Serialize)]
struct UserRefPayload {
    id: String,
    email: String,
}

impl From<&GrantRow> for GrantPayload {
    fn from(grant: &GrantRow) -> Self {
        Self {
            id: McpOauthGrant::oid(grant.id),
            client: GrantClientPayload {
                id: McpOauthClient::oid(grant.client_id),
                name: grant.client_name.clone(),
                registration_source: grant.client_registration_source.clone(),
                disabled: grant.client_disabled_at.is_some(),
            },
            user: UserRefPayload {
                id: UserModel::oid(grant.user_id),
                email: grant.user_email.clone(),
            },
            scopes: grant.scopes.clone(),
            resource: grant.resource.clone(),
            high_privilege: grant.high_privilege(),
            live: grant.live,
            created_at: grant.created_at,
            last_used_at: grant.last_used_at,
            expires_at: grant.expires_at,
            revoked_at: grant.revoked_at,
            revoked_reason: grant.revoked_reason.clone(),
        }
    }
}

/// The unpaginated list envelope: `{data, meta: {total}}`.
#[derive(Serialize)]
struct ListPayload<T> {
    data: Vec<T>,
    meta: ListMeta,
}

#[derive(Serialize)]
struct ListMeta {
    total: usize,
}

fn list<T>(data: Vec<T>) -> Response
where
    T: Serialize,
{
    json_ok(ListPayload {
        meta: ListMeta { total: data.len() },
        data,
    })
}

async fn my_grants(
    State(state): State<AppState>,
    user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let grants = list_grants_for_user(&pool, user.id).await?;
    Ok(list(grants.iter().map(GrantPayload::from).collect()))
}

/// A user revokes only their own grant; anyone else's is a plain 404.
async fn revoke_my_grant(
    State(state): State<AppState>,
    Path(id): Path<String>,
    user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let grant_id = common::oid::<McpOauthGrant>(&id)?;
    let grant = find_grant(&pool, grant_id)
        .await?
        .filter(|grant| grant.user_id == user.id)
        .ok_or_else(McpOauthGrant::not_found)?;
    if revoke_grant(&pool, grant.id, RevokeReason::User, Some(user.id)).await? {
        tracing::info!(
            grant_id = %McpOauthGrant::oid(grant.id),
            client_id = %McpOauthClient::oid(grant.client_id),
            user_id = %UserModel::oid(user.id),
            "user revoked an OAuth grant"
        );
        end_grant_executions(&state, &[grant.id]).await;
    }
    Ok(no_content())
}

#[derive(Deserialize)]
struct GrantsQuery {
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    include_inactive: Option<String>,
}

async fn all_grants(
    State(state): State<AppState>,
    _user: ConsoleUser,
    ConsoleQuery(query): ConsoleQuery<GrantsQuery>,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let filter_id = |value: Option<&str>, decode: fn(&str) -> Option<i64>, name: &str| match value
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => Ok(None),
        Some(value) => decode(value)
            .map(Some)
            .ok_or_else(|| ConsoleError::bad_request(format!("{name} is not a valid id"))),
    };
    let filter = GrantFilter {
        user_id: filter_id(query.user.as_deref(), UserModel::decode_oid, "user")?,
        client_id: filter_id(
            query.client.as_deref(),
            McpOauthClient::decode_oid,
            "client",
        )?,
        include_inactive: matches!(query.include_inactive.as_deref(), Some("true" | "1")),
    };
    let grants = list_grants(&pool, &filter).await?;
    Ok(list(grants.iter().map(GrantPayload::from).collect()))
}

async fn revoke_any_grant(
    State(state): State<AppState>,
    Path(id): Path<String>,
    user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let grant_id = common::oid::<McpOauthGrant>(&id)?;
    let grant = find_grant(&pool, grant_id)
        .await?
        .ok_or_else(McpOauthGrant::not_found)?;
    if revoke_grant(&pool, grant.id, RevokeReason::Admin, Some(user.id)).await? {
        tracing::info!(
            grant_id = %McpOauthGrant::oid(grant.id),
            user_id = %UserModel::oid(grant.user_id),
            admin_id = %UserModel::oid(user.id),
            "admin revoked an OAuth grant"
        );
        end_grant_executions(&state, &[grant.id]).await;
    }
    Ok(no_content())
}

/// A client as the admin screens render it. `client_secret` is present only
/// in the create and rotate responses; the stored digest never is.
#[derive(Serialize)]
struct ClientPayload {
    id: String,
    name: String,
    redirect_uris: Vec<String>,
    scopes: Vec<String>,
    grant_types: Vec<String>,
    token_endpoint_auth_method: String,
    registration_source: String,
    disabled: bool,
    #[serde(with = "centaur_console_db::timestamp::primitive_option")]
    disabled_at: Option<PrimitiveDateTime>,
    #[serde(with = "centaur_console_db::timestamp::primitive_option")]
    secret_rotated_at: Option<PrimitiveDateTime>,
    created_by: Option<UserRefPayload>,
    #[serde(with = "centaur_console_db::timestamp::primitive_option")]
    last_used_at: Option<PrimitiveDateTime>,
    #[serde(with = "centaur_console_db::timestamp::primitive")]
    created_at: PrimitiveDateTime,
    #[serde(with = "centaur_console_db::timestamp::primitive")]
    updated_at: PrimitiveDateTime,
    live_grants_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}

fn client_payload(detail: &McpClientDetail, secret: Option<&str>) -> ClientPayload {
    let client = &detail.client;
    ClientPayload {
        id: client.public_client_id(),
        name: client.name.clone(),
        redirect_uris: client.redirect_uris.clone(),
        scopes: client.scopes.clone(),
        grant_types: client.grant_types.clone(),
        token_endpoint_auth_method: client.token_endpoint_auth_method.clone(),
        registration_source: client.registration_source.clone(),
        disabled: client.is_disabled(),
        disabled_at: client.disabled_at,
        secret_rotated_at: detail.secret_rotated_at,
        created_by: match (detail.created_by_id, detail.created_by_email.as_ref()) {
            (Some(id), Some(email)) => Some(UserRefPayload {
                id: UserModel::oid(id),
                email: email.clone(),
            }),
            _ => None,
        },
        last_used_at: detail.last_used_at,
        created_at: detail.created_at,
        updated_at: detail.updated_at,
        live_grants_count: detail.live_grants_count,
        client_secret: secret.map(str::to_owned),
    }
}

/// A new confidential client.
#[derive(Deserialize)]
struct CreateClient {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
}

/// A PATCH: an absent attribute keeps the stored value.
#[derive(Deserialize)]
struct UpdateClient {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
}

/// The confidential client rules: a name; at least one redirect URI, each an
/// exact `https://` URL without fragment or userinfo; and at least one scope,
/// all of them session scopes. Duplicates are dropped, order kept.
fn validated_client(
    name: &str,
    redirect_uris: &[String],
    scopes: &[String],
) -> Result<NewConfidentialClient, ConsoleError> {
    let patch = validated_patch(Some(name), Some(redirect_uris), Some(scopes))?;
    Ok(NewConfidentialClient {
        name: patch.name.unwrap_or_default(),
        redirect_uris: patch.redirect_uris.unwrap_or_default(),
        scopes: patch.scopes.unwrap_or_default(),
    })
}

/// [`validated_client`]'s rules for the fields a PATCH carries; an absent
/// field stays absent so the stored value is kept.
fn validated_patch(
    name: Option<&str>,
    redirect_uris: Option<&[String]>,
    scopes: Option<&[String]>,
) -> Result<ConfidentialClientPatch, ConsoleError> {
    let mut errors = FieldErrors::new();
    let name = name.map(|name| validate_name(&mut errors, name));
    let redirect_uris = redirect_uris.map(|uris| validate_redirect_uris(&mut errors, uris));
    let scopes = scopes.map(|scopes| validate_scopes(&mut errors, scopes));
    if !errors.is_empty() {
        return Err(errors.into());
    }
    Ok(ConfidentialClientPatch {
        name,
        redirect_uris,
        scopes,
    })
}

fn validate_name(errors: &mut FieldErrors, name: &str) -> String {
    let name = name.trim();
    if name.is_empty() {
        errors.add("name", "can't be blank");
    } else if name.chars().count() > 200 {
        errors.add("name", "is too long (maximum is 200 characters)");
    }
    name.to_owned()
}

fn validate_redirect_uris(errors: &mut FieldErrors, redirect_uris: &[String]) -> Vec<String> {
    let mut uris: Vec<String> = Vec::new();
    for uri in redirect_uris {
        if !strict_https_redirect_uri(uri) {
            errors.add(
                "redirect_uris",
                format!("must be absolute https:// URLs without a fragment or userinfo: {uri}"),
            );
        } else if !uris.contains(uri) {
            uris.push(uri.clone());
        }
    }
    if redirect_uris.is_empty() {
        errors.add("redirect_uris", "must include at least one redirect URI");
    } else if redirect_uris.len() > 20 {
        errors.add("redirect_uris", "may include at most 20 redirect URIs");
    }
    uris
}

fn validate_scopes(errors: &mut FieldErrors, scopes: &[String]) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for scope in scopes {
        let scope = scope.trim();
        if scope.is_empty() {
            continue;
        }
        if !SESSION_SCOPES.contains(&scope) {
            errors.add("scopes", format!("contains unsupported values: {scope}"));
        } else if !kept.iter().any(|kept| kept == scope) {
            kept.push(scope.to_owned());
        }
    }
    if kept.is_empty() && !scopes.iter().any(|scope| !scope.trim().is_empty()) {
        errors.add("scopes", "must include at least one scope");
    }
    kept
}

async fn load_client(pool: &sqlx::PgPool, id: &str) -> Result<McpClientDetail, ConsoleError> {
    let id = common::oid::<McpOauthClient>(id)?;
    Ok(admin_mcp_client(pool, id)
        .await?
        .ok_or_else(McpOauthClient::not_found)?)
}

async fn clients(
    State(state): State<AppState>,
    _user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let clients = admin_mcp_clients(&pool).await?;
    Ok(list(
        clients
            .iter()
            .map(|client| client_payload(client, None))
            .collect(),
    ))
}

async fn show_client(
    State(state): State<AppState>,
    Path(id): Path<String>,
    _user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let client = load_client(&pool, &id).await?;
    Ok(json_data(client_payload(&client, None)))
}

async fn create_client(
    State(state): State<AppState>,
    user: ConsoleUser,
    ConsoleData(data): ConsoleData<CreateClient>,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let client = validated_client(
        data.name.as_deref().unwrap_or_default(),
        data.redirect_uris.as_deref().unwrap_or_default(),
        data.scopes.as_deref().unwrap_or_default(),
    )?;
    let (created, secret) = create_confidential_client(&pool, &client, user.id).await?;
    tracing::info!(
        client_id = %created.public_client_id(),
        admin_id = %UserModel::oid(user.id),
        scope = %created.scopes.join(" "),
        "admin registered a confidential OAuth client"
    );
    let detail = load_client(&pool, &created.public_client_id()).await?;
    Ok(no_store(created_data(client_payload(
        &detail,
        Some(&secret),
    ))))
}

async fn update_client(
    State(state): State<AppState>,
    Path(id): Path<String>,
    user: ConsoleUser,
    ConsoleData(data): ConsoleData<UpdateClient>,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let current = load_client(&pool, &id).await?;
    if !current.client.is_admin_registered() {
        return Err(not_editable());
    }
    // Only the fields the PATCH carries are validated and written; the merge
    // onto the stored row happens under its lock, so a concurrent edit of
    // another field is never overwritten with a stale value.
    let patch = validated_patch(
        data.name.as_deref(),
        data.redirect_uris.as_deref(),
        data.scopes.as_deref(),
    )?;
    match update_confidential_client(&pool, current.client.id, &patch, user.id).await? {
        ClientUpdate::Updated { revoked_grant_ids } => {
            end_grant_executions(&state, &revoked_grant_ids).await;
        }
        ClientUpdate::NotAdminRegistered => return Err(not_editable()),
    }
    let detail = load_client(&pool, &id).await?;
    Ok(json_data(client_payload(&detail, None)))
}

fn not_editable() -> ConsoleError {
    ConsoleError::unprocessable("only an admin-registered client can be edited")
}

async fn destroy_client(
    State(state): State<AppState>,
    Path(id): Path<String>,
    user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let client = load_client(&pool, &id).await?;
    let (_, revoked) = delete_client(&pool, client.client.id, Some(user.id)).await?;
    tracing::info!(
        client_id = %client.client.public_client_id(),
        admin_id = %UserModel::oid(user.id),
        "admin deleted an OAuth client"
    );
    end_grant_executions(&state, &revoked).await;
    Ok(no_content())
}

async fn rotate_secret(
    State(state): State<AppState>,
    Path(id): Path<String>,
    user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let client = load_client(&pool, &id).await?;
    if !client.client.is_confidential() {
        return Err(ConsoleError::unprocessable(
            "only a confidential client has a secret to rotate",
        ));
    }
    let secret = rotate_client_secret(&pool, client.client.id).await?;
    tracing::info!(
        client_id = %client.client.public_client_id(),
        admin_id = %UserModel::oid(user.id),
        "admin rotated an OAuth client secret"
    );
    let detail = load_client(&pool, &id).await?;
    Ok(no_store(json_data(client_payload(&detail, Some(&secret)))))
}

async fn disable(
    State(state): State<AppState>,
    Path(id): Path<String>,
    user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let client = load_client(&pool, &id).await?;
    let revoked = disable_client(&pool, client.client.id, Some(user.id)).await?;
    tracing::info!(
        client_id = %client.client.public_client_id(),
        admin_id = %UserModel::oid(user.id),
        "admin disabled an OAuth client"
    );
    end_grant_executions(&state, &revoked).await;
    let detail = load_client(&pool, &id).await?;
    Ok(json_data(client_payload(&detail, None)))
}

async fn enable(
    State(state): State<AppState>,
    Path(id): Path<String>,
    _user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let pool = common::pool(&state)?;
    let client = load_client(&pool, &id).await?;
    enable_client(&pool, client.client.id).await?;
    let detail = load_client(&pool, &id).await?;
    Ok(json_data(client_payload(&detail, None)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn confidential_clients_take_only_https_redirects_and_session_scopes() {
        let client = validated_client(
            " Desktop bridge ",
            &strings(&["https://bridge.example.test/callback"]),
            &strings(&["sessions:read", "sessions:write", "sessions:read"]),
        )
        .unwrap();
        assert_eq!(client.name, "Desktop bridge");
        assert_eq!(client.scopes, ["sessions:read", "sessions:write"]);

        for uris in [
            vec![],
            strings(&["http://bridge.example.test/callback"]),
            strings(&["https://bridge.example.test/callback#"]),
            strings(&["https://user:pass@bridge.example.test/callback"]),
            strings(&["https://*.example.test/callback"]),
            strings(&[" https://bridge.example.test/callback"]),
            strings(&["cursor://callback"]),
        ] {
            assert!(
                validated_client("Bridge", &uris, &strings(&["sessions:read"])).is_err(),
                "{uris:?}"
            );
        }
        for scopes in [
            vec![],
            strings(&["mcp:tools"]),
            strings(&["sessions:admin"]),
        ] {
            assert!(
                validated_client(
                    "Bridge",
                    &strings(&["https://bridge.example.test/cb"]),
                    &scopes
                )
                .is_err(),
                "{scopes:?}"
            );
        }
        assert!(
            validated_client(
                " ",
                &strings(&["https://bridge.example.test/cb"]),
                &strings(&["sessions:read"])
            )
            .is_err()
        );
    }
}
