//! Bounded session content expiry. Unknown event types expire by default.
use crate::{PgSessionStore, SessionStoreError};
use std::time::SystemTime;
use time::OffsetDateTime;

const EXPIRE_EVENTS_SQL: &str = r#"
with expired as (
    select e.event_id, case e.event_type
        when 'session.execution_completed' then 'result_text'
        when 'session.interrupt_delivered' then 'reason'
    end as content_key
    from session_events e
    left join session_executions x on x.execution_id = e.execution_id
    where e.created_at < $1 and (e.execution_id is null or x.completed_at < $1)
      and (
          e.event_type not in (
              'session.execution_started',
              'session.execution_completed',
              'session.execution_cancelled',
              'session.execution_adopted',
              'session.execution_adoption_deferred',
              'session.first_token',
              'session.harness_switched',
              'session.persona_resolved',
              'session.sandbox_ready',
              'session.sandbox_paused',
              'session.sandbox_resumed',
              'session.sandbox_released',
              'session.warm_sandbox_claimed',
              'session.workflow_sandbox_stopped',
              'session.stdout_eof',
              'session.stdout_owner_released',
              'session.stdout_pump_reattached',
              'session.stdout_pump_recovered',
              'session.stdout_stalled',
              'session.steering_delivered',
              'session.interrupt_delivered'
          )
          or (e.event_type = 'session.execution_completed' and e.payload ? 'result_text')
          or (e.event_type = 'session.interrupt_delivered' and e.payload ? 'reason')
      )
    order by e.created_at limit $2 for update of e skip locked
), deleted as (
    delete from session_events where event_id in
        (select event_id from expired where content_key is null) returning 1
), scrubbed as (
    update session_events e set payload = e.payload - expired.content_key
    from expired where e.event_id = expired.event_id
      and expired.content_key is not null returning 1
)
select (select count(*) from deleted), (select count(*) from scrubbed)
"#;

#[derive(Clone, Copy, Debug)]
pub enum ContentTable {
    Events,
    Messages,
    Executions,
}

impl ContentTable {
    pub fn index(self) -> &'static str {
        match self {
            Self::Events => "session_events_content_created_at_idx",
            Self::Messages => "session_messages_created_at_idx",
            Self::Executions => "session_executions_content_completed_at_idx",
        }
    }

    fn relation(self) -> &'static str {
        match self {
            Self::Events => "session_events",
            Self::Messages => "session_messages",
            Self::Executions => "session_executions",
        }
    }
}

#[derive(Default, Debug)]
pub struct ContentCounts {
    pub deleted_events: u64,
    pub scrubbed_events: u64,
    pub deleted_messages: u64,
    pub scrubbed_executions: u64,
}

impl PgSessionStore {
    pub async fn content_retention_index_is_valid(
        &self,
        table: ContentTable,
    ) -> Result<bool, SessionStoreError> {
        Ok(sqlx::query_scalar(
            "select exists (
            select 1 from pg_catalog.pg_index
            where indexrelid = to_regclass($1) and indrelid = to_regclass($2)
              and indisvalid and indisready and indislive)",
        )
        .bind(table.index())
        .bind(table.relation())
        .fetch_one(self.pool())
        .await?)
    }

    /// Accumulate successful changes and return the number of rows in this batch.
    pub async fn expire_content_batch(
        &self,
        table: ContentTable,
        cutoff: SystemTime,
        limit: i64,
        counts: &mut ContentCounts,
    ) -> Result<u64, SessionStoreError> {
        let cutoff = OffsetDateTime::from(cutoff);
        match table {
            ContentTable::Events => {
                // Final answers and caller-supplied interrupt reasons share
                // lifecycle rows. Both writes share a single batch budget.
                let (deleted, scrubbed): (i64, i64) = sqlx::query_as(EXPIRE_EVENTS_SQL)
                    .bind(cutoff)
                    .bind(limit)
                    .fetch_one(self.pool())
                    .await?;
                counts.deleted_events += deleted as u64;
                counts.scrubbed_events += scrubbed as u64;
                Ok((deleted + scrubbed) as u64)
            }
            ContentTable::Messages => {
                let deleted = sqlx::query(
                    r#"
                    delete from session_messages where message_id in (
                        select m.message_id from session_messages m
                        where m.created_at < $1 and not exists (
                            select 1 from session_executions x where x.thread_key = m.thread_key
                              and (x.status in ('queued','running') or x.completed_at >= $1)
                        )
                        order by m.created_at limit $2 for update of m skip locked
                    )
                "#,
                )
                .bind(cutoff)
                .bind(limit)
                .execute(self.pool())
                .await?
                .rows_affected();
                counts.deleted_messages += deleted;
                Ok(deleted)
            }
            ContentTable::Executions => {
                let changed = sqlx::query(
                    r#"
                    update session_executions set request = '{}'::jsonb, error = null
                    where execution_id in (
                        select execution_id from session_executions
                        where completed_at < $1 and (request <> '{}'::jsonb or error is not null)
                        order by completed_at limit $2 for update skip locked
                    )
                "#,
                )
                .bind(cutoff)
                .bind(limit)
                .execute(self.pool())
                .await?
                .rows_affected();
                counts.scrubbed_executions += changed;
                Ok(changed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIFECYCLE_EVENTS: &[&str] = &[
        "session.execution_started",
        "session.execution_completed",
        "session.execution_cancelled",
        "session.execution_adopted",
        "session.execution_adoption_deferred",
        "session.first_token",
        "session.harness_switched",
        "session.persona_resolved",
        "session.sandbox_ready",
        "session.sandbox_paused",
        "session.sandbox_resumed",
        "session.sandbox_released",
        "session.warm_sandbox_claimed",
        "session.workflow_sandbox_stopped",
        "session.stdout_eof",
        "session.stdout_owner_released",
        "session.stdout_pump_reattached",
        "session.stdout_pump_recovered",
        "session.stdout_stalled",
        "session.steering_delivered",
        "session.interrupt_delivered",
    ];

    #[test]
    fn lifecycle_events_exclude_content_and_failures() {
        assert_eq!(LIFECYCLE_EVENTS.len(), 21);
        for kind in [
            "execution_started",
            "execution_completed",
            "execution_cancelled",
            "stdout_eof",
            "first_token",
            "steering_delivered",
        ] {
            assert!(LIFECYCLE_EVENTS.contains(&format!("session.{kind}").as_str()));
        }
        for kind in [
            "output.line",
            "activity_summary",
            "progress_update",
            "execution_failed",
            "stream_error",
            "steering_failed",
            "stdout_pump_failed",
            "sandbox_pause_failed",
            "workflow_sandbox_stop_failed",
            "requester_unresolved",
            "append_messages",
            "unknown",
        ] {
            assert!(!LIFECYCLE_EVENTS.contains(&format!("session.{kind}").as_str()));
        }
    }

    #[test]
    fn manual_index_matches_lifecycle_allowlist_and_forbids_if_not_exists() {
        let sql = include_str!("../manual-migrations/session_content_retention_indexes.sql");
        assert!(
            !sql.to_ascii_lowercase().contains("if not exists"),
            "concurrent index scripts must fail if an invalid index already exists"
        );
        for event_type in LIFECYCLE_EVENTS {
            assert!(
                sql.contains(&format!("'{event_type}'")),
                "partial index predicate missing lifecycle event {event_type}"
            );
            assert!(
                EXPIRE_EVENTS_SQL.contains(&format!("'{event_type}'")),
                "expiry query missing lifecycle event {event_type}"
            );
        }
    }

    #[tokio::test]
    async fn content_batches_protect_active_and_recent_threads()
    -> Result<(), Box<dyn std::error::Error>> {
        let Ok(url) = std::env::var("SESSION_RUNTIME_TEST_DATABASE_URL") else {
            return Ok(());
        };
        // Session-local tables isolate destructive sweeps from concurrent tests.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await?;
        let store = PgSessionStore::new(pool.clone());
        sqlx::raw_sql(r#"
            create temp table session_executions as
              select id as execution_id,id as thread_key,status,completed_at::timestamptz,
                '{"prompt":true}'::jsonb as request, null::text as error
              from (values ('old','completed','1999-01-01 UTC'),('boundary','completed','2000-01-01 UTC'),
                ('queued','queued',null),('running','running',null)) x(id,status,completed_at);
            create temp table session_messages as
              select thread_key as message_id, thread_key, '1999-01-01 UTC'::timestamptz as created_at from session_executions;
            insert into session_messages values ('new','old','2000-01-01 UTC');
            create temp table session_events as
              select execution_id as event_id, execution_id,'session.execution_failed'::text as event_type,
                '{}'::jsonb as payload,'1999-01-01 UTC'::timestamptz as created_at from session_executions;
            insert into session_events values ('unknown',null,'session.unknown','{}','1999-01-01 UTC'),
              ('new',null,'session.output.line','{}','2000-01-01 UTC');
        "#).execute(&pool).await?;
        let cutoff = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(946684800);
        let mut counts = ContentCounts::default();
        for table in [
            ContentTable::Events,
            ContentTable::Events,
            ContentTable::Messages,
            ContentTable::Executions,
        ] {
            assert_eq!(
                store
                    .expire_content_batch(table, cutoff, 1, &mut counts)
                    .await?,
                1
            );
        }
        for table in [
            ContentTable::Events,
            ContentTable::Messages,
            ContentTable::Executions,
        ] {
            assert_eq!(
                store
                    .expire_content_batch(table, cutoff, 1, &mut counts)
                    .await?,
                0
            );
        }
        for query in [
            "select event_id from session_events order by 1",
            "select message_id from session_messages order by 1",
        ] {
            assert_eq!(
                sqlx::query_scalar::<_, String>(query)
                    .fetch_all(&pool)
                    .await?,
                ["boundary", "new", "queued", "running"]
            );
        }
        assert_eq!(
            sqlx::query_scalar::<_, String>(
                "select execution_id from session_executions where request = '{}'"
            )
            .fetch_all(&pool)
            .await?,
            ["old"]
        );
        Ok(())
    }
}
