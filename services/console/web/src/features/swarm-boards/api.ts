import { keepPreviousData, useQuery } from "@tanstack/react-query";

import { api, type DataEnvelope, type PageMeta } from "@/lib/api";
import { createQueryKeys } from "@/lib/query-keys";

export const swarmBoardKeys = createQueryKeys("swarm_boards");

export const SWARM_EVENT_KINDS = [
  "ADD",
  "CLAIM",
  "RELEASE",
  "STATUS",
  "HELP",
  "DONE",
  "FAIL",
  "VERIFIED",
  "FIX",
  "START",
  "STOP",
] as const;

export type SwarmEventKind = (typeof SWARM_EVENT_KINDS)[number];
export type ItemStatus = "open" | "claimed" | "done" | "failed" | "help";

export interface SlackThreadRef {
  channel: string;
  thread_ts: string;
  url: string;
}

export interface ItemStatusCounts {
  total: number;
  open: number;
  claimed: number;
  done: number;
  failed: number;
  help: number;
}

export interface PeerCounts {
  total: number;
  active: number;
  parked: number;
  stopped: number;
}

export interface SwarmBoardEvent {
  id: number;
  kind: string;
  item: string;
  author: string;
  author_name: string;
  message: string;
  slack_ts: string | null;
}

export interface SwarmBoardSummary {
  board: string;
  slack: SlackThreadRef | null;
  session_status: string | null;
  principal: string | null;
  created_at: string | null;
  updated_at: string | null;
  event_count: number;
  last_event_id: number;
  last_event: SwarmBoardEvent | null;
  item_counts: ItemStatusCounts;
  peer_counts: PeerCounts;
}

export interface SwarmBoardListMeta extends PageMeta {
  offset: number;
  has_more: boolean;
  next_before_event_id: number | null;
  next_before_board: string | null;
}

export interface SwarmBoardListResponse {
  data: SwarmBoardSummary[];
  meta: SwarmBoardListMeta;
}

export interface DerivedItem {
  item: string;
  status: ItemStatus;
  verified: boolean;
  owner: string | null;
  owner_name: string | null;
  event_count: number;
  first_event_id: number;
  last_event_id: number;
  last_kind: string;
  last_author: string;
  last_author_name: string;
  last_message: string;
}

export interface BoardAuthor {
  author: string;
  author_name: string;
}

export interface SwarmBoardWait {
  execution_id: string;
  peer: string;
  peer_name: string | null;
  after_id: number;
  kind: string;
  item: string;
  next_check: string;
  registered_at: string;
}

export interface SwarmBoardPeer {
  child_thread_key: string;
  name: string | null;
  principal: string;
  requester_principal: string | null;
  state: string;
  derived_state: string;
  execution_id: string | null;
  resumed_execution_id: string | null;
  current_execution_id: string | null;
  execution_status: string | null;
  session_status: string | null;
  harness_type: string | null;
  sandbox_id: string | null;
  stop_requested: boolean;
  last_board_event: number;
  error: string | null;
  created_at: string;
  updated_at: string;
  wait: SwarmBoardWait | null;
}

export interface EventsPage {
  after_id: number;
  limit: number;
  has_more: boolean;
  next_after_id: number | null;
}

export interface SwarmBoardDetail {
  board: string;
  slack: SlackThreadRef | null;
  session_status: string | null;
  principal: string | null;
  created_at: string | null;
  updated_at: string | null;
  event_count: number;
  last_event_id: number;
  item_counts: ItemStatusCounts;
  peer_counts: PeerCounts;
  items: DerivedItem[];
  authors: BoardAuthor[];
  peers: SwarmBoardPeer[];
  waits: SwarmBoardWait[];
  events: SwarmBoardEvent[];
  page: EventsPage;
}

const boardsBase = "/api/v1/console/swarm_boards";
const boardApiPath = (board: string) => `${boardsBase}/${encodeURIComponent(board)}`;

export function useSwarmBoards(params: { page: number; q: string; refetchInterval?: number | false }) {
  return useQuery({
    queryKey: swarmBoardKeys.list({ page: params.page, q: params.q }),
    queryFn: ({ signal }) =>
      api.get<SwarmBoardListResponse>(boardsBase, { page: params.page, q: params.q || undefined }, signal),
    placeholderData: keepPreviousData,
    refetchInterval: params.refetchInterval,
  });
}

export interface BoardEventsQueryParams {
  after_id: number;
  limit: number;
  kind?: string;
  item?: string;
  author?: string;
}

export async function fetchSwarmBoardPage(
  board: string,
  params: BoardEventsQueryParams,
  signal?: AbortSignal,
): Promise<SwarmBoardDetail> {
  const body = await api.get<DataEnvelope<SwarmBoardDetail>>(
    boardApiPath(board),
    {
      after_id: params.after_id,
      limit: params.limit,
      kind: params.kind || undefined,
      item: params.item || undefined,
      author: params.author || undefined,
    },
    signal,
  );
  return body.data;
}

/**
 * Fetches board metadata, derived items, peers, and waits with `limit=1` so
 * periodic auto-refresh stays O(1) requests regardless of how many event pages
 * are loaded in the timeline.
 */
export function useSwarmBoardSummary(board: string, params: { refetchInterval?: number | false }) {
  return useQuery({
    queryKey: swarmBoardKeys.detail(board),
    queryFn: ({ signal }) => fetchSwarmBoardPage(board, { after_id: 0, limit: 1 }, signal),
    refetchInterval: params.refetchInterval,
  });
}

/**
 * Fetches the initial page of filtered events for the timeline. Intentionally
 * omits `keepPreviousData` so filter changes never display stale events from a
 * previous filter while the new page loads.
 */
export function useSwarmBoardFirstPage(
  board: string,
  params: { kind: string; item: string; author: string; limit?: number },
) {
  const limit = params.limit ?? 100;
  return useQuery({
    queryKey: swarmBoardKeys.sub(board, "events", {
      kind: params.kind,
      item: params.item,
      author: params.author,
      limit,
    }),
    queryFn: ({ signal }) =>
      fetchSwarmBoardPage(
        board,
        {
          after_id: 0,
          limit,
          kind: params.kind || undefined,
          item: params.item || undefined,
          author: params.author || undefined,
        },
        signal,
      ),
    // Let `useSwarmBoardSummary` drive live tail catch-up across reconnects and
    // focus changes so a healthy cached page 1 is not replaced by a truncated
    // refetch at a full page boundary; preserve automatic recovery on error.
    refetchOnWindowFocus: (query) => query.state.status === "error",
    refetchOnReconnect: (query) => query.state.status === "error",
  });
}
