use crate::{
    ApiError, AppState,
    auth::Capability,
    console::{
        guard::{GuardedRoutes, SandboxDelegated},
        http::{ConsoleError, DEFAULT_PAGE_LIMIT, DataPayload, MAX_PAGE_LIMIT},
        sandbox::SandboxContext,
    },
};
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post as post_route},
};
use centaur_console_db::model::{self, ConsoleModel};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use std::collections::{BTreeMap, HashMap};
use time::OffsetDateTime;

const DEFAULT_EVENTS_LIMIT: i64 = 100;
const MAX_EVENTS_LIMIT: i64 = 500;

pub(super) fn console(routes: GuardedRoutes) -> GuardedRoutes {
    routes
        .console_admin("/swarm_boards", get(list_boards))
        .console_admin("/swarm_boards/{board}", get(show_board))
}

pub(super) fn bearer(routes: GuardedRoutes) -> GuardedRoutes {
    routes
        .operator("/swarm_boards", get(list_boards))
        .operator("/swarm_boards/{board}", get(show_board))
}

pub(super) fn sandbox(routes: GuardedRoutes) -> GuardedRoutes {
    routes
        .sandbox("/swarm/board", get(read).post(post), Capability::SwarmBoard)
        .sandbox("/swarm/park", post_route(park), Capability::SwarmBoard)
}

struct Board {
    root: String,
    author: String,
    name: String,
    execution: String,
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
    if !locked.sandbox_peer_spawns_enabled
        || locked.requester_principal_id.map(model::Principal::oid) != context.claims.requester
    {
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
        .bind(&context.claims.sandbox_id).bind(principal).bind(foreign).bind(&context.claims.requester).fetch_all(&mut *tx).await?;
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
    if b.author == b.root {
        return Err(ApiError::Forbidden("only a peer can park".into()));
    }
    if p.after < 0
        || (p.kind != "*" && !valid_kind(&p.kind))
        || (p.item != "*" && !valid_item(&p.item))
    {
        return Err(ApiError::BadRequest(
            "invalid board cursor or event filter".into(),
        ));
    }
    let saved: Option<String> = sqlx::query_scalar("insert into swarm_board_waits(execution_id,peer,board,after_id,kind,item) values($1,$2,$3,$4,$5,$6)
        on conflict(execution_id) do update set execution_id=excluded.execution_id
        where (swarm_board_waits.after_id,swarm_board_waits.kind,swarm_board_waits.item)=(excluded.after_id,excluded.kind,excluded.item)
        returning execution_id")
        .bind(&b.execution).bind(&b.author).bind(&b.root).bind(p.after).bind(p.kind).bind(p.item).fetch_optional(&mut *b.tx).await?;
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

// ---------------------------------------------------------------------------
// Shared admin read API (/api/v1/console/swarm_boards & /api/v1/swarm_boards)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct SlackThreadRef {
    channel: String,
    thread_ts: String,
    url: String,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ItemStatus {
    Open,
    Claimed,
    Done,
    Failed,
    Help,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
struct ItemStatusCounts {
    total: usize,
    open: usize,
    claimed: usize,
    done: usize,
    failed: usize,
    help: usize,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
struct PeerCounts {
    total: i64,
    active: i64,
    parked: i64,
    stopped: i64,
}

#[derive(Debug, Clone, Serialize)]
struct SwarmBoardEvent {
    id: i64,
    kind: String,
    item: String,
    author: String,
    author_name: String,
    message: String,
    slack_ts: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct SwarmBoardSummary {
    board: String,
    slack: Option<SlackThreadRef>,
    session_status: Option<String>,
    principal: Option<String>,
    #[serde(with = "centaur_console_db::timestamp::option")]
    created_at: Option<OffsetDateTime>,
    #[serde(with = "centaur_console_db::timestamp::option")]
    updated_at: Option<OffsetDateTime>,
    event_count: i64,
    last_event_id: i64,
    last_event: Option<SwarmBoardEvent>,
    item_counts: ItemStatusCounts,
    peer_counts: PeerCounts,
}

#[derive(Debug, Clone, Serialize)]
struct ListMeta {
    page: i64,
    limit: i64,
    offset: i64,
    total: i64,
    total_pages: i64,
    has_more: bool,
    next_before_event_id: Option<i64>,
    next_before_board: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ListBoardsResponse {
    data: Vec<SwarmBoardSummary>,
    meta: ListMeta,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct DerivedItem {
    item: String,
    status: ItemStatus,
    verified: bool,
    owner: Option<String>,
    owner_name: Option<String>,
    event_count: i64,
    first_event_id: i64,
    last_event_id: i64,
    last_kind: String,
    last_author: String,
    last_author_name: String,
    last_message: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct BoardAuthor {
    author: String,
    author_name: String,
}

#[derive(Debug, Clone, Serialize)]
struct SwarmBoardWait {
    execution_id: String,
    peer: String,
    peer_name: Option<String>,
    after_id: i64,
    kind: String,
    item: String,
    #[serde(with = "centaur_console_db::timestamp")]
    next_check: OffsetDateTime,
    #[serde(with = "centaur_console_db::timestamp")]
    registered_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize)]
struct SwarmBoardPeer {
    child_thread_key: String,
    name: Option<String>,
    principal: String,
    requester_principal: Option<String>,
    state: String,
    derived_state: String,
    execution_id: Option<String>,
    resumed_execution_id: Option<String>,
    current_execution_id: Option<String>,
    execution_status: Option<String>,
    session_status: Option<String>,
    harness_type: Option<String>,
    sandbox_id: Option<String>,
    stop_requested: bool,
    last_board_event: i64,
    error: Option<String>,
    #[serde(with = "centaur_console_db::timestamp")]
    created_at: OffsetDateTime,
    #[serde(with = "centaur_console_db::timestamp")]
    updated_at: OffsetDateTime,
    wait: Option<SwarmBoardWait>,
}

#[derive(Debug, Clone, Serialize)]
struct EventsPage {
    after_id: i64,
    limit: i64,
    has_more: bool,
    next_after_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
struct SwarmBoardDetail {
    board: String,
    slack: Option<SlackThreadRef>,
    session_status: Option<String>,
    principal: Option<String>,
    #[serde(with = "centaur_console_db::timestamp::option")]
    created_at: Option<OffsetDateTime>,
    #[serde(with = "centaur_console_db::timestamp::option")]
    updated_at: Option<OffsetDateTime>,
    event_count: i64,
    last_event_id: i64,
    item_counts: ItemStatusCounts,
    peer_counts: PeerCounts,
    items: Vec<DerivedItem>,
    authors: Vec<BoardAuthor>,
    peers: Vec<SwarmBoardPeer>,
    waits: Vec<SwarmBoardWait>,
    events: Vec<SwarmBoardEvent>,
    page: EventsPage,
}

#[derive(Debug, FromRow)]
struct BoardSummaryRow {
    board: String,
    event_count: i64,
    last_event_id: i64,
    session_status: Option<String>,
    principal: Option<String>,
    created_at: Option<OffsetDateTime>,
    updated_at: Option<OffsetDateTime>,
    last_kind: Option<String>,
    last_item: Option<String>,
    last_author: Option<String>,
    last_author_name: Option<String>,
    last_message: Option<String>,
    last_slack_ts: Option<String>,
}

#[derive(Debug, FromRow)]
struct ListItemEventRow {
    board: String,
    id: i64,
    kind: String,
    item: String,
    author: String,
    author_name: String,
}

#[derive(Debug, FromRow)]
struct PeerCountRow {
    board: String,
    total: i64,
    active: i64,
    parked: i64,
    stopped: i64,
}

#[derive(Debug, FromRow)]
struct BoardMetaRow {
    event_count: i64,
    last_event_id: i64,
    has_peers: bool,
    session_status: Option<String>,
    principal: Option<String>,
    created_at: Option<OffsetDateTime>,
    updated_at: Option<OffsetDateTime>,
}

#[derive(Debug, FromRow)]
struct ItemEventRow {
    id: i64,
    kind: String,
    item: String,
    author: String,
    author_name: String,
    message: String,
}

#[derive(Debug, FromRow)]
struct EventRow {
    id: i64,
    kind: String,
    item: String,
    author: String,
    author_name: String,
    message: String,
    slack_ts: Option<String>,
}

#[derive(Debug, FromRow)]
struct PeerRow {
    child_thread_key: String,
    name: Option<String>,
    principal: String,
    requester_principal: Option<String>,
    state: String,
    execution_id: Option<String>,
    resumed_execution_id: Option<String>,
    execution_status: Option<String>,
    session_status: Option<String>,
    harness_type: Option<String>,
    sandbox_id: Option<String>,
    stop_requested: bool,
    last_board_event: i64,
    error: Option<String>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

#[derive(Debug, FromRow)]
struct WaitRow {
    execution_id: String,
    peer: String,
    peer_name: Option<String>,
    after_id: i64,
    kind: String,
    item: String,
    next_check: OffsetDateTime,
    registered_at: OffsetDateTime,
}

#[derive(Debug, PartialEq, Eq)]
struct ListBoardsParams {
    page: i64,
    limit: i64,
    offset: i64,
    search: Option<String>,
    before_event_id: Option<i64>,
    before_board: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct ShowBoardParams {
    after_id: i64,
    limit: i64,
    kind: Option<String>,
    item: Option<String>,
    author: Option<String>,
}

fn parse_plain_i64(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    raw.parse::<i64>().ok()
}

fn non_empty_param<'a>(query: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    query
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn escape_ilike(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len() + 2);
    escaped.push('%');
    for ch in raw.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped.push('%');
    escaped
}

fn parse_list_params(query: &HashMap<String, String>) -> Result<ListBoardsParams, ConsoleError> {
    let limit = match non_empty_param(query, "limit") {
        None => DEFAULT_PAGE_LIMIT,
        Some(raw) => parse_plain_i64(raw)
            .ok_or_else(|| ConsoleError::bad_request("limit must be an integer"))?
            .clamp(1, MAX_PAGE_LIMIT),
    };
    let page_param = non_empty_param(query, "page");
    let offset_param = non_empty_param(query, "offset");
    if page_param.is_some() && offset_param.is_some() {
        return Err(ConsoleError::bad_request(
            "specify either page or offset, not both",
        ));
    }
    let (page, offset) = match (page_param, offset_param) {
        (Some(raw), None) => {
            let page = parse_plain_i64(raw)
                .ok_or_else(|| ConsoleError::bad_request("page must be an integer"))?
                .max(1);
            (page, (page - 1).saturating_mul(limit))
        }
        (None, Some(raw)) => {
            let offset = parse_plain_i64(raw)
                .filter(|value| *value >= 0)
                .ok_or_else(|| {
                    ConsoleError::bad_request("offset must be a non-negative integer")
                })?;
            let page = (offset / limit)
                .checked_add(1)
                .ok_or_else(|| ConsoleError::bad_request("offset is too large"))?;
            (page, offset)
        }
        (None, None) => (1, 0),
        (Some(_), Some(_)) => unreachable!(),
    };
    let before_board = non_empty_param(query, "before_board").map(str::to_owned);
    let before_event_id = match non_empty_param(query, "before_event_id") {
        None => {
            if before_board.is_some() {
                return Err(ConsoleError::bad_request(
                    "before_board requires before_event_id",
                ));
            }
            None
        }
        Some(raw) => {
            let parsed = parse_plain_i64(raw).ok_or_else(|| {
                ConsoleError::bad_request("before_event_id must be a non-negative integer")
            })?;
            let min = if before_board.is_some() { 0 } else { 1 };
            if parsed < min {
                let msg = if before_board.is_some() {
                    "before_event_id must be a non-negative integer"
                } else {
                    "before_event_id must be a positive integer"
                };
                return Err(ConsoleError::bad_request(msg));
            }
            Some(parsed)
        }
    };
    let search = non_empty_param(query, "q").map(escape_ilike);
    Ok(ListBoardsParams {
        page,
        limit,
        offset,
        search,
        before_event_id,
        before_board,
    })
}

fn parse_show_params(query: &HashMap<String, String>) -> Result<ShowBoardParams, ConsoleError> {
    let after_id = match non_empty_param(query, "after_id") {
        None => 0,
        Some(raw) => parse_plain_i64(raw)
            .filter(|value| *value >= 0)
            .ok_or_else(|| ConsoleError::bad_request("after_id must be a non-negative integer"))?,
    };
    let limit = match non_empty_param(query, "limit") {
        None => DEFAULT_EVENTS_LIMIT,
        Some(raw) => parse_plain_i64(raw)
            .ok_or_else(|| ConsoleError::bad_request("limit must be an integer"))?
            .clamp(1, MAX_EVENTS_LIMIT),
    };
    let kind = match non_empty_param(query, "kind") {
        None => None,
        Some(raw) if valid_kind(raw) => Some(raw.to_owned()),
        Some(_) => return Err(ConsoleError::bad_request("invalid event kind")),
    };
    let item = non_empty_param(query, "item").map(str::to_owned);
    let author = non_empty_param(query, "author").map(str::to_owned);
    Ok(ShowBoardParams {
        after_id,
        limit,
        kind,
        item,
        author,
    })
}

fn is_valid_slack_ts(ts: &str) -> bool {
    ts.split_once('.').is_some_and(|(secs, micros)| {
        !secs.is_empty()
            && micros.len() == 6
            && secs
                .bytes()
                .chain(micros.bytes())
                .all(|c| c.is_ascii_digit())
    })
}

fn parse_slack_thread(board: &str) -> Option<SlackThreadRef> {
    let mut parts = board.split(':');
    let platform = parts.next()?;
    let channel = parts.next()?;
    let thread_ts = parts.next()?;
    if platform != "slack"
        || parts.next().is_some()
        || channel.is_empty()
        || !channel.bytes().all(|b| b.is_ascii_alphanumeric())
        || !is_valid_slack_ts(thread_ts)
    {
        return None;
    }
    let ts_digits = thread_ts.replace('.', "");
    Some(SlackThreadRef {
        url: format!("https://slack.com/archives/{channel}/p{ts_digits}"),
        channel: channel.to_owned(),
        thread_ts: thread_ts.to_owned(),
    })
}

fn session_db_unavailable() -> ConsoleError {
    ConsoleError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "session database is unavailable",
    )
    .with_reason("session_database_unavailable")
}

fn session_pool(state: &AppState) -> Result<sqlx::PgPool, ConsoleError> {
    state.pool().map_err(|_| session_db_unavailable())
}

fn reject_sandbox_delegated(
    delegated: Option<Extension<SandboxDelegated>>,
) -> Result<(), ConsoleError> {
    match delegated {
        Some(_) => Err(ConsoleError::new(
            StatusCode::FORBIDDEN,
            "swarm board admin endpoints require a signed-in browser session or admin API key",
        )),
        None => Ok(()),
    }
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

fn derive_items_and_authors<'a>(
    events: impl IntoIterator<Item = (i64, &'a str, &'a str, &'a str, &'a str, &'a str)>,
) -> (Vec<DerivedItem>, ItemStatusCounts, Vec<BoardAuthor>) {
    let mut items: Vec<DerivedItem> = Vec::new();
    let mut item_index: HashMap<String, usize> = HashMap::new();
    let mut authors: Vec<BoardAuthor> = Vec::new();
    let mut author_index: HashMap<String, usize> = HashMap::new();

    for (id, kind, item_name, author, author_name, message) in events {
        match author_index.get(author).copied() {
            Some(idx) => {
                authors[idx].author_name = author_name.to_owned();
            }
            None => {
                author_index.insert(author.to_owned(), authors.len());
                authors.push(BoardAuthor {
                    author: author.to_owned(),
                    author_name: author_name.to_owned(),
                });
            }
        }

        let entry = match item_index.get(item_name).copied() {
            Some(idx) => &mut items[idx],
            None => {
                let idx = items.len();
                item_index.insert(item_name.to_owned(), idx);
                items.push(DerivedItem {
                    item: item_name.to_owned(),
                    status: ItemStatus::Open,
                    verified: false,
                    owner: None,
                    owner_name: None,
                    event_count: 0,
                    first_event_id: id,
                    last_event_id: id,
                    last_kind: kind.to_owned(),
                    last_author: author.to_owned(),
                    last_author_name: author_name.to_owned(),
                    last_message: message.to_owned(),
                });
                &mut items[idx]
            }
        };

        entry.event_count += 1;
        entry.last_event_id = id;
        entry.last_kind = kind.to_owned();
        entry.last_author = author.to_owned();
        entry.last_author_name = author_name.to_owned();
        entry.last_message = message.to_owned();

        match kind {
            "ADD" => {
                if entry.owner.is_none() {
                    entry.status = ItemStatus::Open;
                }
            }
            "CLAIM" => {
                entry.owner = Some(author.to_owned());
                entry.owner_name = Some(author_name.to_owned());
                entry.status = ItemStatus::Claimed;
            }
            "RELEASE" => {
                entry.owner = None;
                entry.owner_name = None;
                if entry.status != ItemStatus::Done {
                    entry.status = ItemStatus::Open;
                }
            }
            "DONE" => {
                entry.status = ItemStatus::Done;
            }
            "VERIFIED" => {
                entry.status = ItemStatus::Done;
                entry.verified = true;
            }
            "FAIL" => {
                entry.status = ItemStatus::Failed;
                entry.verified = false;
            }
            "HELP" => {
                entry.status = ItemStatus::Help;
            }
            "FIX" => {
                if entry.owner.is_some() {
                    entry.status = ItemStatus::Claimed;
                } else if matches!(
                    entry.status,
                    ItemStatus::Failed | ItemStatus::Help | ItemStatus::Done
                ) {
                    entry.status = ItemStatus::Open;
                }
            }
            _ => {}
        }
        if entry.status != ItemStatus::Done {
            entry.verified = false;
        }
    }

    let mut counts = ItemStatusCounts {
        total: items.len(),
        ..ItemStatusCounts::default()
    };
    for item in &items {
        match item.status {
            ItemStatus::Open => counts.open += 1,
            ItemStatus::Claimed => counts.claimed += 1,
            ItemStatus::Done => counts.done += 1,
            ItemStatus::Failed => counts.failed += 1,
            ItemStatus::Help => counts.help += 1,
        }
    }
    (items, counts, authors)
}

fn derive_peer_state(
    state: &str,
    stop_requested: bool,
    execution_status: Option<&str>,
    has_current_wait: bool,
) -> String {
    if stop_requested {
        return "stopped".to_owned();
    }
    if state == "failed" {
        return "failed".to_owned();
    }
    if state == "reserved" {
        return "reserved".to_owned();
    }
    if matches!(execution_status, Some("queued" | "running")) {
        return "running".to_owned();
    }
    if state == "started" && execution_status == Some("completed") && has_current_wait {
        return "parked".to_owned();
    }
    match execution_status {
        Some("completed") => "completed".to_owned(),
        Some("failed") => "failed".to_owned(),
        Some("cancelled") => "cancelled".to_owned(),
        _ => state.to_owned(),
    }
}

fn map_begin_tx_error(error: sqlx::Error) -> ConsoleError {
    match error {
        sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::Io(_)
        | sqlx::Error::Tls(_) => {
            tracing::warn!(%error, "session database unavailable while starting transaction");
            session_db_unavailable()
        }
        other => ConsoleError::from(other),
    }
}

async fn begin_read_only_tx(
    pool: &sqlx::PgPool,
) -> Result<Transaction<'static, Postgres>, ConsoleError> {
    let mut tx = pool.begin().await.map_err(map_begin_tx_error)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(map_begin_tx_error)?;
    Ok(tx)
}

async fn list_boards(
    State(state): State<AppState>,
    delegated: Option<Extension<SandboxDelegated>>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, ConsoleError> {
    reject_sandbox_delegated(delegated)?;
    let params = parse_list_params(&query)?;
    let pool = session_pool(&state)?;
    let mut tx = begin_read_only_tx(&pool).await?;

    let total: i64 = sqlx::query_scalar(
        "WITH board_keys AS (
            SELECT board FROM swarm_board_events
            UNION
            SELECT parent_thread_key AS board
            FROM session_peer_spawns
            WHERE parent_thread_key ~ '^slack:[A-Za-z0-9]+:[0-9]+\\.[0-9]{6}$'
         ),
         board_activity AS (
            SELECT
                k.board,
                count(e.id)::bigint AS event_count,
                coalesce(max(e.id), 0) AS last_event_id
            FROM board_keys k
            LEFT JOIN swarm_board_events e ON e.board = k.board
            GROUP BY k.board
         )
         SELECT count(*)::bigint
         FROM board_activity a
         WHERE (
               $2::bigint IS NULL
               OR a.last_event_id < $2
               OR ($3::text IS NOT NULL AND a.last_event_id = $2 AND a.board > $3)
           )
           AND (
               $1::text IS NULL
               OR a.board ILIKE $1 ESCAPE '\\'
               OR EXISTS (
                   SELECT 1 FROM swarm_board_events e
                   WHERE e.board = a.board
                     AND (
                         e.item ILIKE $1 ESCAPE '\\'
                         OR e.author_name ILIKE $1 ESCAPE '\\'
                         OR e.author ILIKE $1 ESCAPE '\\'
                     )
               )
               OR EXISTS (
                   SELECT 1 FROM session_peer_spawns p
                   LEFT JOIN sessions ps ON ps.thread_key = p.child_thread_key
                   WHERE p.parent_thread_key = a.board
                     AND (
                         p.child_thread_key ILIKE $1 ESCAPE '\\'
                         OR coalesce(ps.metadata->'peer'->>'name', '') ILIKE $1 ESCAPE '\\'
                     )
               )
           )",
    )
    .bind(params.search.as_deref())
    .bind(params.before_event_id)
    .bind(params.before_board.as_deref())
    .fetch_one(&mut *tx)
    .await?;

    let board_rows: Vec<BoardSummaryRow> = sqlx::query_as(
        "WITH board_keys AS (
            SELECT board FROM swarm_board_events
            UNION
            SELECT parent_thread_key AS board
            FROM session_peer_spawns
            WHERE parent_thread_key ~ '^slack:[A-Za-z0-9]+:[0-9]+\\.[0-9]{6}$'
         ),
         board_activity AS (
            SELECT
                k.board,
                count(e.id)::bigint AS event_count,
                coalesce(max(e.id), 0) AS last_event_id
            FROM board_keys k
            LEFT JOIN swarm_board_events e ON e.board = k.board
            GROUP BY k.board
         ),
         ranked AS (
            SELECT a.board, a.event_count, a.last_event_id
            FROM board_activity a
            WHERE (
                  $2::bigint IS NULL
                  OR a.last_event_id < $2
                  OR ($3::text IS NOT NULL AND a.last_event_id = $2 AND a.board > $3)
              )
              AND (
                  $1::text IS NULL
                  OR a.board ILIKE $1 ESCAPE '\\'
                  OR EXISTS (
                      SELECT 1 FROM swarm_board_events e
                      WHERE e.board = a.board
                        AND (
                            e.item ILIKE $1 ESCAPE '\\'
                            OR e.author_name ILIKE $1 ESCAPE '\\'
                            OR e.author ILIKE $1 ESCAPE '\\'
                        )
                  )
                  OR EXISTS (
                      SELECT 1 FROM session_peer_spawns p
                      LEFT JOIN sessions ps ON ps.thread_key = p.child_thread_key
                      WHERE p.parent_thread_key = a.board
                        AND (
                            p.child_thread_key ILIKE $1 ESCAPE '\\'
                            OR coalesce(ps.metadata->'peer'->>'name', '') ILIKE $1 ESCAPE '\\'
                        )
                  )
              )
            ORDER BY a.last_event_id DESC, a.board ASC
            LIMIT $4 OFFSET $5
         )
         SELECT
            r.board,
            r.event_count,
            r.last_event_id,
            s.status AS session_status,
            s.iron_control_principal AS principal,
            s.created_at,
            s.updated_at,
            le.kind AS last_kind,
            le.item AS last_item,
            le.author AS last_author,
            le.author_name AS last_author_name,
            le.message AS last_message,
            le.slack_ts AS last_slack_ts
         FROM ranked r
         LEFT JOIN swarm_board_events le ON le.id = r.last_event_id
         LEFT JOIN sessions s ON s.thread_key = r.board
         ORDER BY r.last_event_id DESC, r.board ASC",
    )
    .bind(params.search.as_deref())
    .bind(params.before_event_id)
    .bind(params.before_board.as_deref())
    .bind(params.limit)
    .bind(params.offset)
    .fetch_all(&mut *tx)
    .await?;

    let board_keys: Vec<String> = board_rows.iter().map(|row| row.board.clone()).collect();
    let mut item_counts_by_board: HashMap<String, ItemStatusCounts> = HashMap::new();
    let mut peer_counts_by_board: HashMap<String, PeerCounts> = HashMap::new();

    if !board_keys.is_empty() {
        let event_rows: Vec<ListItemEventRow> = sqlx::query_as(
            "SELECT board, id, kind, item, author, author_name
             FROM swarm_board_events
             WHERE board = ANY($1)
             ORDER BY board ASC, id ASC",
        )
        .bind(&board_keys)
        .fetch_all(&mut *tx)
        .await?;

        let mut grouped: BTreeMap<&str, Vec<&ListItemEventRow>> = BTreeMap::new();
        for row in &event_rows {
            grouped.entry(row.board.as_str()).or_default().push(row);
        }
        for (board, rows) in grouped {
            let (_, counts, _) = derive_items_and_authors(rows.into_iter().map(|row| {
                (
                    row.id,
                    row.kind.as_str(),
                    row.item.as_str(),
                    row.author.as_str(),
                    row.author_name.as_str(),
                    "",
                )
            }));
            item_counts_by_board.insert(board.to_owned(), counts);
        }

        let peer_rows: Vec<PeerCountRow> = sqlx::query_as(
            "SELECT
                p.parent_thread_key AS board,
                count(*)::bigint AS total,
                count(*) FILTER (
                    WHERE NOT p.stop_requested
                      AND (
                          p.state = 'reserved'
                          OR (p.state = 'started' AND e.status IN ('queued', 'running'))
                      )
                )::bigint AS active,
                count(*) FILTER (
                    WHERE NOT p.stop_requested
                      AND p.state = 'started'
                      AND e.status = 'completed'
                      AND EXISTS (
                          SELECT 1 FROM swarm_board_waits w
                          WHERE w.board = p.parent_thread_key
                            AND w.peer = p.child_thread_key
                            AND w.execution_id = coalesce(p.resumed_execution_id, p.execution_id)
                      )
                )::bigint AS parked,
                count(*) FILTER (WHERE p.stop_requested)::bigint AS stopped
             FROM session_peer_spawns p
             LEFT JOIN session_executions e
               ON e.execution_id = coalesce(p.resumed_execution_id, p.execution_id)
             WHERE p.parent_thread_key = ANY($1)
             GROUP BY p.parent_thread_key",
        )
        .bind(&board_keys)
        .fetch_all(&mut *tx)
        .await?;

        for row in peer_rows {
            peer_counts_by_board.insert(
                row.board,
                PeerCounts {
                    total: row.total,
                    active: row.active,
                    parked: row.parked,
                    stopped: row.stopped,
                },
            );
        }
    }

    tx.commit().await?;

    let data: Vec<SwarmBoardSummary> = board_rows
        .into_iter()
        .map(|row| {
            let item_counts = item_counts_by_board.remove(&row.board).unwrap_or_default();
            let peer_counts = peer_counts_by_board.remove(&row.board).unwrap_or_default();
            let slack = parse_slack_thread(&row.board);
            let last_event = match (
                row.last_kind,
                row.last_item,
                row.last_author,
                row.last_author_name,
                row.last_message,
            ) {
                (Some(kind), Some(item), Some(author), Some(author_name), Some(message)) => {
                    Some(SwarmBoardEvent {
                        id: row.last_event_id,
                        kind,
                        item,
                        author,
                        author_name,
                        message,
                        slack_ts: row.last_slack_ts,
                    })
                }
                _ => None,
            };
            SwarmBoardSummary {
                board: row.board,
                slack,
                session_status: row.session_status,
                principal: row.principal,
                created_at: row.created_at,
                updated_at: row.updated_at,
                event_count: row.event_count,
                last_event_id: row.last_event_id,
                last_event,
                item_counts,
                peer_counts,
            }
        })
        .collect();

    let total_pages = if total == 0 {
        0
    } else {
        total.saturating_add(params.limit - 1) / params.limit
    };
    let has_more = params.offset.saturating_add(data.len() as i64) < total;
    let (next_before_event_id, next_before_board) = if has_more {
        match data.last() {
            Some(last) => (Some(last.last_event_id), Some(last.board.clone())),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    let body = ListBoardsResponse {
        data,
        meta: ListMeta {
            page: params.page,
            limit: params.limit,
            offset: params.offset,
            total,
            total_pages,
            has_more,
            next_before_event_id,
            next_before_board,
        },
    };
    Ok(no_store(Json(body).into_response()))
}

async fn show_board(
    State(state): State<AppState>,
    delegated: Option<Extension<SandboxDelegated>>,
    Path(board): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, ConsoleError> {
    reject_sandbox_delegated(delegated)?;
    let params = parse_show_params(&query)?;
    let pool = session_pool(&state)?;
    let mut tx = begin_read_only_tx(&pool).await?;

    let meta: BoardMetaRow = sqlx::query_as(
        "SELECT
            (SELECT count(*)::bigint FROM swarm_board_events WHERE board = $1) AS event_count,
            (SELECT coalesce(max(id), 0) FROM swarm_board_events WHERE board = $1) AS last_event_id,
            (SELECT exists(SELECT 1 FROM session_peer_spawns WHERE parent_thread_key = $1)) AS has_peers,
            s.status AS session_status,
            s.iron_control_principal AS principal,
            s.created_at,
            s.updated_at
         FROM (SELECT $1::text AS board) b
         LEFT JOIN sessions s ON s.thread_key = b.board",
    )
    .bind(&board)
    .fetch_one(&mut *tx)
    .await?;

    let is_slack_board = parse_slack_thread(&board).is_some();
    if meta.event_count == 0 && !(meta.has_peers && is_slack_board) {
        return Err(ConsoleError::not_found("SwarmBoard not found"));
    }

    let item_events: Vec<ItemEventRow> = sqlx::query_as(
        "SELECT
            id,
            kind,
            item,
            author,
            author_name,
            CASE WHEN id = max(id) OVER (PARTITION BY item) THEN message ELSE '' END AS message
         FROM swarm_board_events
         WHERE board = $1
         ORDER BY id ASC",
    )
    .bind(&board)
    .fetch_all(&mut *tx)
    .await?;

    let (items, item_counts, authors) = derive_items_and_authors(item_events.iter().map(|row| {
        (
            row.id,
            row.kind.as_str(),
            row.item.as_str(),
            row.author.as_str(),
            row.author_name.as_str(),
            row.message.as_str(),
        )
    }));

    let mut event_rows: Vec<EventRow> = sqlx::query_as(
        "SELECT id, kind, item, author, author_name, message, slack_ts
         FROM swarm_board_events
         WHERE board = $1
           AND id > $2
           AND ($3::text IS NULL OR kind = $3)
           AND ($4::text IS NULL OR item = $4)
           AND ($5::text IS NULL OR author = $5)
         ORDER BY id ASC
         LIMIT $6",
    )
    .bind(&board)
    .bind(params.after_id)
    .bind(params.kind.as_deref())
    .bind(params.item.as_deref())
    .bind(params.author.as_deref())
    .bind(params.limit.saturating_add(1))
    .fetch_all(&mut *tx)
    .await?;

    let has_more = (event_rows.len() as i64) > params.limit;
    if has_more {
        event_rows.truncate(params.limit as usize);
    }
    let next_after_id = event_rows.last().map(|row| row.id);
    let events: Vec<SwarmBoardEvent> = event_rows
        .into_iter()
        .map(|row| SwarmBoardEvent {
            id: row.id,
            kind: row.kind,
            item: row.item,
            author: row.author,
            author_name: row.author_name,
            message: row.message,
            slack_ts: row.slack_ts,
        })
        .collect();

    let peer_rows: Vec<PeerRow> = sqlx::query_as(
        "SELECT
            p.child_thread_key,
            s.metadata->'peer'->>'name' AS name,
            p.principal,
            p.requester_principal,
            p.state,
            p.execution_id,
            p.resumed_execution_id,
            e.status AS execution_status,
            s.status AS session_status,
            s.harness_type,
            s.sandbox_id,
            p.stop_requested,
            p.last_board_event,
            p.error,
            p.created_at,
            p.updated_at
         FROM session_peer_spawns p
         LEFT JOIN sessions s ON s.thread_key = p.child_thread_key
         LEFT JOIN session_executions e
           ON e.execution_id = coalesce(p.resumed_execution_id, p.execution_id)
         WHERE p.parent_thread_key = $1
         ORDER BY p.created_at ASC, p.id ASC",
    )
    .bind(&board)
    .fetch_all(&mut *tx)
    .await?;

    let wait_rows: Vec<WaitRow> = sqlx::query_as(
        "SELECT
            w.execution_id,
            w.peer,
            s.metadata->'peer'->>'name' AS peer_name,
            w.after_id,
            w.kind,
            w.item,
            w.next_check,
            w.registered_at
         FROM swarm_board_waits w
         JOIN session_peer_spawns p
           ON p.child_thread_key = w.peer
          AND p.parent_thread_key = w.board
          AND coalesce(p.resumed_execution_id, p.execution_id) = w.execution_id
         JOIN session_executions e
           ON e.execution_id = w.execution_id
         LEFT JOIN sessions s ON s.thread_key = w.peer
         WHERE w.board = $1
           AND NOT p.stop_requested
           AND p.state = 'started'
           AND e.status = 'completed'
         ORDER BY w.registered_at ASC, w.execution_id ASC",
    )
    .bind(&board)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;

    let waits: Vec<SwarmBoardWait> = wait_rows
        .into_iter()
        .map(|row| SwarmBoardWait {
            execution_id: row.execution_id,
            peer: row.peer,
            peer_name: row.peer_name,
            after_id: row.after_id,
            kind: row.kind,
            item: row.item,
            next_check: row.next_check,
            registered_at: row.registered_at,
        })
        .collect();

    let mut peer_counts = PeerCounts {
        total: peer_rows.len() as i64,
        ..PeerCounts::default()
    };
    let peers: Vec<SwarmBoardPeer> = peer_rows
        .into_iter()
        .map(|row| {
            let current_execution_id = row
                .resumed_execution_id
                .clone()
                .or_else(|| row.execution_id.clone());
            let wait = waits
                .iter()
                .find(|wait| {
                    wait.peer == row.child_thread_key
                        && current_execution_id.as_deref() == Some(wait.execution_id.as_str())
                })
                .cloned();
            let has_parked_wait = wait.is_some();
            if row.stop_requested {
                peer_counts.stopped += 1;
            } else if row.state == "reserved"
                || (row.state == "started"
                    && matches!(row.execution_status.as_deref(), Some("queued" | "running")))
            {
                peer_counts.active += 1;
            } else if row.state == "started"
                && row.execution_status.as_deref() == Some("completed")
                && has_parked_wait
            {
                peer_counts.parked += 1;
            }
            let derived_state = derive_peer_state(
                &row.state,
                row.stop_requested,
                row.execution_status.as_deref(),
                has_parked_wait,
            );
            SwarmBoardPeer {
                child_thread_key: row.child_thread_key,
                name: row.name,
                principal: row.principal,
                requester_principal: row.requester_principal,
                state: row.state,
                derived_state,
                execution_id: row.execution_id,
                resumed_execution_id: row.resumed_execution_id,
                current_execution_id,
                execution_status: row.execution_status,
                session_status: row.session_status,
                harness_type: row.harness_type,
                sandbox_id: row.sandbox_id,
                stop_requested: row.stop_requested,
                last_board_event: row.last_board_event,
                error: row.error,
                created_at: row.created_at,
                updated_at: row.updated_at,
                wait,
            }
        })
        .collect();

    let detail = SwarmBoardDetail {
        slack: parse_slack_thread(&board),
        board,
        session_status: meta.session_status,
        principal: meta.principal,
        created_at: meta.created_at,
        updated_at: meta.updated_at,
        event_count: meta.event_count,
        last_event_id: meta.last_event_id,
        item_counts,
        peer_counts,
        items,
        authors,
        peers,
        waits,
        events,
        page: EventsPage {
            after_id: params.after_id,
            limit: params.limit,
            has_more,
            next_after_id,
        },
    };
    Ok(no_store(Json(DataPayload { data: detail }).into_response()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_slack_thread_extracts_valid_slack_keys_only() {
        assert_eq!(
            parse_slack_thread("slack:C012345:1796123456.123456"),
            Some(SlackThreadRef {
                channel: "C012345".to_owned(),
                thread_ts: "1796123456.123456".to_owned(),
                url: "https://slack.com/archives/C012345/p1796123456123456".to_owned(),
            })
        );
        assert_eq!(parse_slack_thread("discord:123:456"), None);
        assert_eq!(parse_slack_thread("slack:C012345"), None);
        assert_eq!(parse_slack_thread("slack::1796.000001"), None);
        assert_eq!(parse_slack_thread("slack:C012345:1:extra"), None);
        assert_eq!(parse_slack_thread("slack:C012345:not-a-ts"), None);
        assert_eq!(parse_slack_thread("slack:C-bad:1796123456.123456"), None);
    }

    #[test]
    fn derive_items_tracks_statuses_claims_and_releases() {
        let events = [
            (1, "ADD", "A1", "slack:C:1.1", "coordinator", "Add A1"),
            (2, "ADD", "A2", "slack:C:1.1", "coordinator", "Add A2"),
            (3, "CLAIM", "A2", "peer:p1", "worker-1", "Taking A2"),
            (4, "STATUS", "A2", "peer:p1", "worker-1", "Halfway"),
            (5, "ADD", "A3", "slack:C:1.1", "coordinator", "Add A3"),
            (6, "CLAIM", "A3", "peer:p1", "worker-1", "Taking A3"),
            (7, "RELEASE", "A3", "peer:p1", "worker-1", "Yielding A3"),
            (8, "ADD", "A4", "slack:C:1.1", "coordinator", "Add A4"),
            (9, "CLAIM", "A4", "peer:p2", "worker-2", "Taking A4"),
            (10, "DONE", "A4", "peer:p2", "worker-2", "Shipped A4"),
            (11, "RELEASE", "A4", "peer:p2", "worker-2", "Freeing slot"),
            (12, "ADD", "A5", "slack:C:1.1", "coordinator", "Add A5"),
            (13, "CLAIM", "A5", "peer:p2", "worker-2", "Taking A5"),
            (14, "FAIL", "A5", "peer:p2", "worker-2", "Blocked on CI"),
            (15, "ADD", "A6", "slack:C:1.1", "coordinator", "Add A6"),
            (16, "CLAIM", "A6", "peer:p1", "worker-1", "Taking A6"),
            (17, "HELP", "A6", "peer:p1", "worker-1", "Need schema input"),
            (18, "VERIFIED", "A4", "slack:C:1.1", "coordinator", "LGTM"),
        ];
        let (items, counts, authors) = derive_items_and_authors(events);
        assert_eq!(counts.total, 6);
        assert_eq!(counts.open, 2); // A1, A3
        assert_eq!(counts.claimed, 1); // A2
        assert_eq!(counts.done, 1); // A4
        assert_eq!(counts.failed, 1); // A5
        assert_eq!(counts.help, 1); // A6

        assert_eq!(items[0].item, "A1");
        assert_eq!(items[0].status, ItemStatus::Open);
        assert_eq!(items[0].owner, None);

        assert_eq!(items[1].item, "A2");
        assert_eq!(items[1].status, ItemStatus::Claimed);
        assert_eq!(items[1].owner.as_deref(), Some("peer:p1"));
        assert_eq!(items[1].last_message, "Halfway");

        assert_eq!(items[2].item, "A3");
        assert_eq!(items[2].status, ItemStatus::Open);
        assert_eq!(items[2].owner, None);

        assert_eq!(items[3].item, "A4");
        assert_eq!(items[3].status, ItemStatus::Done);
        assert!(items[3].verified);
        assert_eq!(items[3].owner, None);

        assert_eq!(items[4].item, "A5");
        assert_eq!(items[4].status, ItemStatus::Failed);
        assert_eq!(items[4].owner.as_deref(), Some("peer:p2"));

        assert_eq!(items[5].item, "A6");
        assert_eq!(items[5].status, ItemStatus::Help);
        assert_eq!(items[5].owner.as_deref(), Some("peer:p1"));

        assert_eq!(authors.len(), 3);

        // Verified clears if an item later leaves Done (owned FIX or unowned RELEASE -> FIX).
        let reopened = [
            (1, "CLAIM", "R1", "peer:p1", "worker-1", "Taking R1"),
            (
                2,
                "VERIFIED",
                "R1",
                "slack:C:1.1",
                "coordinator",
                "Verified R1",
            ),
            (
                3,
                "FIX",
                "R1",
                "peer:p1",
                "worker-1",
                "Reopening R1 for fix",
            ),
            (4, "CLAIM", "R2", "peer:p1", "worker-1", "Taking R2"),
            (
                5,
                "VERIFIED",
                "R2",
                "slack:C:1.1",
                "coordinator",
                "Verified R2",
            ),
            (
                6,
                "RELEASE",
                "R2",
                "peer:p1",
                "worker-1",
                "Done releasing R2",
            ),
            (
                7,
                "FIX",
                "R2",
                "slack:C:1.1",
                "coordinator",
                "Needs follow-up fix",
            ),
        ];
        let (reopened_items, _, _) = derive_items_and_authors(reopened);
        assert_eq!(reopened_items[0].status, ItemStatus::Claimed);
        assert!(!reopened_items[0].verified);
        assert_eq!(reopened_items[1].status, ItemStatus::Open);
        assert!(!reopened_items[1].verified);
    }

    #[test]
    fn parse_list_and_show_params_validate_inputs() {
        let mut q = HashMap::new();
        q.insert("limit".to_owned(), "1".to_owned());
        q.insert("offset".to_owned(), i64::MAX.to_string());
        assert_eq!(
            parse_list_params(&q).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );

        let mut q = HashMap::new();
        q.insert("limit".to_owned(), "2".to_owned());
        q.insert("offset".to_owned(), "10".to_owned());
        let valid_offset = parse_list_params(&q).unwrap();
        assert_eq!(valid_offset.offset, 10);
        assert_eq!(valid_offset.page, 6);

        let unavailable = map_begin_tx_error(sqlx::Error::PoolTimedOut);
        assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            unavailable.details,
            Some(json!({"reason": "session_database_unavailable"}))
        );

        let mut q = HashMap::new();
        q.insert("page".to_owned(), "2".to_owned());
        q.insert("offset".to_owned(), "10".to_owned());
        assert_eq!(
            parse_list_params(&q).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );

        let mut q = HashMap::new();
        q.insert("offset".to_owned(), "-1".to_owned());
        assert_eq!(
            parse_list_params(&q).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );

        let mut q = HashMap::new();
        q.insert("after_id".to_owned(), "-5".to_owned());
        assert_eq!(
            parse_show_params(&q).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );

        let mut q = HashMap::new();
        q.insert("kind".to_owned(), "BOGUS".to_owned());
        assert_eq!(
            parse_show_params(&q).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );

        let mut q = HashMap::new();
        q.insert("after_id".to_owned(), "42".to_owned());
        q.insert("limit".to_owned(), "9999".to_owned());
        q.insert("kind".to_owned(), "HELP".to_owned());
        let parsed = parse_show_params(&q).unwrap();
        assert_eq!(parsed.after_id, 42);
        assert_eq!(parsed.limit, MAX_EVENTS_LIMIT);
        assert_eq!(parsed.kind.as_deref(), Some("HELP"));
    }
}
