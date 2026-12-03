-- A running peer's stdout owner delivers this request to the harness.
alter table session_peer_spawns add column if not exists stop_requested boolean not null default false;
