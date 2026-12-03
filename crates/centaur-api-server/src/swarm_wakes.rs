//! A park takes effect after the registering execution *successfully* ends.
//! The board is durable, so an event can arrive before or after that boundary.
use crate::ApiError;
use centaur_session_core::ThreadKey;
use centaur_session_runtime::{ExecuteSessionInput, SessionRuntime};
use serde_json::{Value, json};
use sqlx::{FromRow, PgPool};
use std::time::Duration;
use uuid::Uuid;

pub fn spawn_swarm_wakes(pool: PgPool, console: PgPool, runtime: SessionRuntime) {
    tokio::spawn(async move {
        loop {
            match process_batch(&pool, &console, &runtime).await {
                Ok(()) => {}
                Err(error) => tracing::warn!(%error,"swarm wake scan failed"),
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

async fn process_batch(
    pool: &PgPool,
    console: &PgPool,
    runtime: &SessionRuntime,
) -> Result<(), ApiError> {
    let candidates: Vec<(String, String)> = sqlx::query_as(
        "select w.execution_id,p.principal from swarm_board_waits w
         join session_peer_spawns p on p.child_thread_key=w.peer
         join session_executions e on e.execution_id=w.execution_id and e.status='completed'
         where p.state='started' and not p.stop_requested and exists(select 1 from swarm_board_events v where v.board=w.board and v.id>greatest(w.after_id,p.last_board_event) and (w.kind='*' or v.kind=w.kind) and (w.item='*' or v.item=w.item))
           and w.next_check<=now() order by w.next_check limit 32").fetch_all(pool).await?;
    for (prior, principal) in candidates {
        // A disabled or capped principal must not starve other ready waits.
        sqlx::query("update swarm_board_waits set next_check=now()+interval '5 seconds' where execution_id=$1").bind(&prior).execute(pool).await?;
        match admit(pool, console, &prior, &principal).await {
            Ok(Some((peer, id))) => {
                runtime
                    .dispatch_board_wake(&ThreadKey::parse(peer)?, &id)
                    .await?
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(%error,execution_id=%prior,"swarm wake admission failed"),
        }
    }
    Ok(())
}

#[derive(FromRow)]
struct Wake {
    peer: String,
    board: String,
    event: Value,
    event_id: i64,
    metadata: Value,
    request: Value,
    requester_principal: Option<String>,
}

pub(crate) async fn admit(
    pool: &PgPool,
    console: &PgPool,
    prior: &str,
    principal: &str,
) -> Result<Option<(String, String)>, ApiError> {
    let Some(pid) = centaur_console_db::decode_oid("prn", principal) else {
        return Ok(None);
    };
    let mut policy = console.begin().await?;
    let setting: Option<(i32, Option<String>, Option<String>)> = sqlx::query_as(
        "select sandbox_peer_spawns_max_active,slack_channel_id,foreign_id from principals
        where id=$1 and kind='slack_channel' and sandbox_peer_spawns_enabled for share",
    )
    .bind(pid)
    .fetch_optional(&mut *policy)
    .await?;
    let Some((limit, Some(channel), foreign)) = setting else {
        return Ok(None);
    };
    let mut tx = pool.begin().await?;
    sqlx::query(
        "select pg_advisory_xact_lock(hashtextextended('centaur:peer-spawn:' || $1::text, 0))",
    )
    .bind(principal)
    .execute(&mut *tx)
    .await?;
    let wake: Option<Wake> = sqlx::query_as("select w.peer,w.board,e.metadata,e.request,p.requester_principal,v.event,v.id as event_id
      from swarm_board_waits w join session_peer_spawns p on p.child_thread_key=w.peer and p.parent_thread_key=w.board
      join sessions parent on parent.thread_key=w.board and parent.status<>'archived'
        and parent.iron_control_principal in ($2,$3)
      join sessions child on child.thread_key=w.peer and child.status<>'archived' and child.iron_control_principal=p.principal
      join session_executions e on e.execution_id=w.execution_id and e.status='completed'
      cross join lateral (select id,jsonb_build_object('id',id,'author',author,'name',author_name,'kind',kind,'item',item,'message',message) event
        from swarm_board_events where board=w.board and id>greatest(w.after_id,p.last_board_event) and (w.kind='*' or kind=w.kind) and (w.item='*' or item=w.item) order by id limit 1) v
      where w.execution_id=$1 and coalesce(p.resumed_execution_id,p.execution_id)=e.execution_id and p.principal=$2 and p.state='started'
        and not p.stop_requested for update of w,p for share of parent,child").bind(prior).bind(principal).bind(foreign).fetch_optional(&mut *tx).await?;
    let Some(w) = wake else { return Ok(None) };
    if w.board.split(':').nth(1) != Some(channel.as_str()) {
        return Ok(None);
    }
    if let Some(requester) = &w.requester_principal {
        let Some(rid) = centaur_console_db::decode_oid("prn", requester) else {
            return Ok(None);
        };
        if sqlx::query_scalar::<_, i64>("select p.id from principals p where p.id=$1 and (p.console_user_id is null or exists(select 1 from users u where u.id=p.console_user_id and u.status='active' for share)) for share of p")
            .bind(rid)
            .fetch_optional(&mut *policy)
            .await?
            .is_none()
        {
            return Ok(None);
        }
    }
    let active: i64 = sqlx::query_scalar("select count(*) from session_peer_spawns p join session_executions e on e.thread_key=p.child_thread_key
       and e.status in ('queued','running') where p.principal=$1 and p.state='started'").bind(principal).fetch_one(&mut *tx).await?;
    if active >= i64::from(limit) {
        return Ok(None);
    }
    let execution = format!("exe_{}", Uuid::new_v4().simple());
    let message = format!("msg_{}", Uuid::new_v4().simple());
    let key = format!("board-wake:{prior}");
    let content = json!([{"type":"text","text":format!("Your registered Centaur board wait matched this event. Continue your swarm assignment.\n{}",w.event)}]);
    let mut line = json!({"type":"user","thread_key":w.peer,"client_user_message_id":message,
        "trace_metadata":{"source":"swarm.board","message_id":message},"message":{"role":"user","content":content}});
    let mut input: ExecuteSessionInput = serde_json::from_value(w.request)?;
    if let Some(model) = input.metadata.as_ref().and_then(|m| m.get("model")) {
        line["model"] = model.clone()
    }
    input.input_lines = vec![line.to_string()];
    input.idempotency_key = Some(key.clone());
    sqlx::query(
        "insert into session_messages(message_id,thread_key,client_message_id,role,parts,metadata)
        values($1,$2,$3,'user',$4,$5)",
    )
    .bind(message)
    .bind(&w.peer)
    .bind(&key)
    .bind(content)
    .bind(json!({"source":"swarm.board"}))
    .execute(&mut *tx)
    .await?;
    sqlx::query("insert into session_executions(execution_id,thread_key,idempotency_key,status,metadata,request) values($1,$2,$3,'queued',$4,$5)")
        .bind(&execution).bind(&w.peer).bind(key).bind(w.metadata).bind(serde_json::to_value(input)?).execute(&mut *tx).await?;
    sqlx::query("update session_peer_spawns set resumed_execution_id=$1,last_board_event=$3 where child_thread_key=$2")
        .bind(&execution)
        .bind(&w.peer)
        .bind(w.event_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("delete from swarm_board_waits where execution_id=$1")
        .bind(prior)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some((w.peer, execution)))
}
