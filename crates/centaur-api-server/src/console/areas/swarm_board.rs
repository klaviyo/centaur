use crate::{
    ApiError, AppState,
    auth::Capability,
    console::{guard::GuardedRoutes, sandbox::SandboxContext},
};
use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post as post_route},
};
use centaur_console_db::model::{self, ConsoleModel};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};

pub(super) fn sandbox(routes: GuardedRoutes) -> GuardedRoutes {
    routes
        .sandbox("/swarm/board", get(read).post(post), Capability::SwarmBoard)
        .sandbox("/swarm/park", post_route(park), Capability::SwarmBoard)
        .sandbox("/swarm/peers", get(peers), Capability::SwarmBoard)
}

struct Board {
    root: String,
    author: String,
    name: String,
    execution: String,
    principal: String,
    requester: Option<String>,
    tx: Transaction<'static, Postgres>,
    // Keep the live proxy assignment and principal policy stable until commit.
    _policy: Transaction<'static, Postgres>,
}

async fn open(state: &AppState, context: &SandboxContext) -> Result<Board, ApiError> {
    let deny = || ApiError::Forbidden("an active member of a Slack swarm is required".into());
    let id = context.principal_id().ok_or_else(deny)?;
    let console = state.console_session_db()?;
    let mut policy = console.begin().await?;
    let locked =
        centaur_console_db::lock_peer_spawn_policy(&mut policy, &context.claims.proxy_id, id)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(deny)?;
    let requester = locked.requester_principal_id.map(model::Principal::oid);
    if !locked.sandbox_peer_spawns_enabled || requester != context.claims.requester {
        return Err(deny());
    }
    let (channel, foreign): (Option<String>, Option<String>) = sqlx::query_as(
        "select slack_channel_id, foreign_id from principals where id=$1 and kind='slack_channel'",
    )
    .bind(id)
    .fetch_optional(&mut *policy)
    .await?
    .ok_or_else(deny)?;
    let principal = model::Principal::oid(id);
    let mut tx = state.pool()?.begin().await?;
    let members: Vec<(String, String, String, String)> = sqlx::query_as(
        "select s.thread_key, coalesce(p.parent_thread_key,s.thread_key),
                case when p.id is null then 'coordinator' else coalesce(s.metadata->'peer'->>'name','peer') end, e.execution_id
         from sessions s join session_executions e on e.thread_key=s.thread_key and e.status='running'
         left join session_peer_spawns p on p.child_thread_key=s.thread_key and p.principal=$2
           and coalesce(p.resumed_execution_id,p.execution_id)=e.execution_id
           and p.requester_principal is not distinct from $4 and p.state='started' and not p.stop_requested
         where s.status<>'archived' and s.sandbox_id=$1 and s.iron_control_principal in ($2,$3)
         and not exists(select 1 from sessions other where other.sandbox_id=s.sandbox_id and other.thread_key<>s.thread_key)
         for share of s,e")
        .bind(&context.claims.sandbox_id).bind(&principal).bind(foreign).bind(&context.claims.requester).fetch_all(&mut *tx).await?;
    let [(author, root, name, execution)] = members.as_slice() else {
        return Err(deny());
    };
    let parts: Vec<_> = root.split(':').collect();
    let ["slack", dest, ts] = parts.as_slice() else {
        return Err(deny());
    };
    if channel.as_deref() != Some(*dest)
        || !ts.split_once('.').is_some_and(|(s, u)| {
            !s.is_empty() && u.len() == 6 && s.bytes().chain(u.bytes()).all(|c| c.is_ascii_digit())
        })
    {
        return Err(deny());
    }
    Ok(Board {
        root: root.clone(),
        author: author.clone(),
        name: name.clone(),
        execution: execution.clone(),
        principal,
        requester,
        tx,
        _policy: policy,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Post {
    kind: String,
    item: String,
    message: String,
    request_key: String,
}

#[derive(Deserialize, Default)]
struct Cursor {
    #[serde(default)]
    after: i64,
}

async fn read(
    State(state): State<AppState>,
    ctx: SandboxContext,
    Query(cursor): Query<Cursor>,
) -> Result<Json<Value>, ApiError> {
    let mut b = open(&state, &ctx).await?;
    let events: Vec<Value> = sqlx::query_scalar("select jsonb_build_object('id',id,'kind',kind,'item',item,'author',author,'name',author_name,'message',message) from swarm_board_events where board=$1 and id>$2 order by id limit 100")
        .bind(&b.root).bind(cursor.after).fetch_all(&mut *b.tx).await?;
    Ok(Json(json!({"data":{"events":events}})))
}

async fn post(
    State(state): State<AppState>,
    ctx: SandboxContext,
    Json(p): Json<Post>,
) -> Result<Response, ApiError> {
    if !valid_kind(&p.kind)
        || !valid_item(&p.item)
        || p.message.len() > 2800
        || p.request_key.trim().is_empty()
        || p.request_key.len() > 200
    {
        return Err(ApiError::BadRequest(
            "invalid board kind, item, message, or request key".into(),
        ));
    }
    let mut b = open(&state, &ctx).await?;
    // Serialize writers before allocating ids so a reader's cursor never skips
    // an earlier sequence number committed by a concurrent writer.
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1, 321))")
        .bind(&b.root)
        .execute(&mut *b.tx)
        .await?;
    let existing: Option<(i64, String, String, String)> = sqlx::query_as("select id,kind,item,message from swarm_board_events where board=$1 and author=$2 and request_key=$3")
        .bind(&b.root).bind(&b.author).bind(&p.request_key).fetch_optional(&mut *b.tx).await?;
    let conflict =
        |msg: &str| (StatusCode::CONFLICT, Json(json!({"error":{"message":msg}}))).into_response();
    if let Some((id, k, i, m)) = existing {
        return Ok(if (k, i, m) == (p.kind, p.item, p.message) {
            Json(json!({"data":{"id":id,"replayed":true}})).into_response()
        } else {
            conflict("request key already used for a different event")
        });
    }
    if matches!(p.kind.as_str(), "CLAIM" | "RELEASE") {
        let last: Option<(String, String)> = sqlx::query_as("select kind,author from swarm_board_events where board=$1 and item=$2 and kind in ('CLAIM','RELEASE') order by id desc limit 1")
            .bind(&b.root).bind(&p.item).fetch_optional(&mut *b.tx).await?;
        let owner = last.as_ref().filter(|(k, _)| k == "CLAIM").map(|(_, a)| a);
        if p.kind == "CLAIM"
            && let Some(owner) = owner
        {
            return Ok(conflict(&format!("already claimed by {owner}")));
        }
        if p.kind == "RELEASE"
            && (owner.is_none() || (owner != Some(&b.author) && b.author != b.root))
        {
            return Ok(conflict(
                "an active claim can be released by its owner or coordinator",
            ));
        }
    }
    let id: i64 = sqlx::query_scalar("insert into swarm_board_events(board,author,author_name,request_key,kind,item,message) values($1,$2,$3,$4,$5,$6,$7) returning id")
        .bind(b.root).bind(b.author).bind(b.name).bind(p.request_key).bind(p.kind).bind(p.item).bind(p.message).fetch_one(&mut *b.tx).await?;
    b.tx.commit().await?;
    Ok(Json(json!({"data":{"id":id,"replayed":false}})).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Park {
    after: i64,
    kind: String,
    item: String,
}

async fn park(
    State(state): State<AppState>,
    ctx: SandboxContext,
    Json(p): Json<Park>,
) -> Result<Response, ApiError> {
    let mut b = open(&state, &ctx).await?;
    if p.after < 0
        || (p.kind != "*" && !valid_kind(&p.kind))
        || (p.item != "*" && !valid_item(&p.item))
    {
        return Err(ApiError::BadRequest(
            "invalid board cursor or event filter".into(),
        ));
    }
    let saved: Option<String> = sqlx::query_scalar(
        "insert into swarm_board_waits(execution_id,peer,board,after_id,kind,item,principal,requester_principal)
        values($1,$2,$3,$4,$5,$6,$7,$8)
        on conflict(execution_id) do update set execution_id=excluded.execution_id
        where (swarm_board_waits.after_id,swarm_board_waits.kind,swarm_board_waits.item)=(excluded.after_id,excluded.kind,excluded.item)
        returning execution_id",
    )
    .bind(&b.execution)
    .bind(&b.author)
    .bind(&b.root)
    .bind(p.after)
    .bind(p.kind)
    .bind(p.item)
    .bind(&b.principal)
    .bind(&b.requester)
    .fetch_optional(&mut *b.tx)
    .await?;
    if saved.is_none() {
        return Ok((
            StatusCode::CONFLICT,
            Json(
                json!({"error":{"message":"a different wait is already registered for this turn"}}),
            ),
        )
            .into_response());
    }
    b.tx.commit().await?;
    Ok(Json(json!({"data":{"state":"registered","execution_id":b.execution}})).into_response())
}

async fn peers(
    State(state): State<AppState>,
    ctx: SandboxContext,
) -> Result<Json<Value>, ApiError> {
    let mut b = open(&state, &ctx).await?;
    let peers: Vec<Value> = sqlx::query_scalar(
        "with active_claims as (
            select author, array_agg(item order by item) as items
            from (
                select distinct on (item) item, kind, author
                from swarm_board_events
                where board = $1 and kind in ('CLAIM', 'RELEASE')
                order by item, id desc
            ) latest
            where kind = 'CLAIM'
            group by author
        )
        select jsonb_build_object(
            'name', coalesce(s.metadata->'peer'->>'name', 'peer'),
            'thread_key', p.child_thread_key,
            'execution_id', p.execution_id,
            'current_execution_id', coalesce(p.resumed_execution_id, p.execution_id),
            'state', p.state,
            'execution_status', e.status,
            'stop_requested', p.stop_requested,
            'parked', case
                when w.execution_id is not null and e.status not in ('failed', 'cancelled') then
                    jsonb_build_object('after_id', w.after_id, 'kind', w.kind, 'item', w.item)
                else null
            end,
            'last_board_event', p.last_board_event,
            'created_at', e.created_at,
            'started_at', e.started_at,
            'completed_at', e.completed_at,
            'updated_at', e.updated_at,
            'claimed_items', coalesce(to_jsonb(c.items), '[]'::jsonb)
        )
        from session_peer_spawns p
        left join sessions s on s.thread_key = p.child_thread_key
        left join session_executions e
          on e.execution_id = coalesce(p.resumed_execution_id, p.execution_id)
         and e.thread_key = p.child_thread_key
        left join swarm_board_waits w
          on w.execution_id = coalesce(p.resumed_execution_id, p.execution_id)
         and w.peer = p.child_thread_key
         and w.board = p.parent_thread_key
        left join active_claims c on c.author = p.child_thread_key
        where p.parent_thread_key = $1
          and p.principal = $2
        order by p.created_at, p.id",
    )
    .bind(&b.root)
    .bind(&b.principal)
    .fetch_all(&mut *b.tx)
    .await?;
    Ok(Json(json!({"data":{"peers":peers}})))
}

fn valid_kind(kind: &str) -> bool {
    matches!(
        kind,
        "CLAIM"
            | "RELEASE"
            | "STATUS"
            | "HELP"
            | "DONE"
            | "FAIL"
            | "VERIFIED"
            | "FIX"
            | "START"
            | "STOP"
            | "ADD"
    )
}
fn valid_item(item: &str) -> bool {
    !item.is_empty()
        && item.len() <= 64
        && item
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
