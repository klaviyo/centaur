-- The coordinator session owns the board and its delivery destination.
create table swarm_board_events (
    id bigint generated always as identity primary key,
    board text not null references sessions(thread_key) on delete cascade,
    author text not null,
    author_name text not null,
    request_key text not null,
    kind text not null,
    item text not null,
    message text not null,
    slack_ts text,
    next_attempt timestamptz not null default now(),
    attempts integer not null default 0,
    unique (board, author, request_key)
);
create index swarm_board_history on swarm_board_events(board, id);
create index swarm_board_pending on swarm_board_events(next_attempt, id) where slack_ts is null;

-- execution_id remains the stable spawn/replay handle across wake-ups.
alter table session_peer_spawns add column resumed_execution_id text;
alter table session_peer_spawns add column last_board_event bigint not null default 0;
create table swarm_board_waits (
    execution_id text primary key references session_executions(execution_id) on delete cascade,
    peer text not null references session_peer_spawns(child_thread_key) on delete cascade,
    board text not null references sessions(thread_key) on delete cascade,
    after_id bigint not null check(after_id >= 0),
    kind text not null,
    item text not null,
    next_check timestamptz not null default now(),
    registered_at timestamptz not null default now()
);
create index swarm_board_wait_match on swarm_board_events(board,kind,item,id);
