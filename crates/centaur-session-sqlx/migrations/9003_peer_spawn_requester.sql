-- Nullable for peers admitted before requester inheritance.
alter table session_peer_spawns add column if not exists requester_principal text;
