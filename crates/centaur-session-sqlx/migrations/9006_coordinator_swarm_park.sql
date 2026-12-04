-- Allow the swarm coordinator (root Slack thread) to register board waits and
-- self-wake without a session_peer_spawns row.
alter table swarm_board_waits
    drop constraint if exists swarm_board_waits_peer_fkey;
alter table swarm_board_waits
    add constraint swarm_board_waits_peer_fkey
    foreign key (peer) references sessions(thread_key) on delete cascade;

alter table swarm_board_waits
    add column if not exists principal text;
alter table swarm_board_waits
    add column if not exists requester_principal text;

-- Monotonic cursor of the latest board event that woke the coordinator,
-- mirroring session_peer_spawns.last_board_event for peers.
create table if not exists swarm_board_coordinators (
    board text primary key references sessions(thread_key) on delete cascade,
    last_board_event bigint not null default 0,
    updated_at timestamptz not null default now()
);
