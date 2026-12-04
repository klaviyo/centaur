import { onlineManager } from "@tanstack/react-query";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { adminMe, apiResponse, mockApi, operatorMe, renderRoute } from "@/test/utils";

import type { SwarmBoardDetail, SwarmBoardListResponse } from "../api";
import SwarmBoardDetailPage from "./SwarmBoardDetail";
import SwarmBoardsListPage from "./SwarmBoardsList";

const SAMPLE_BOARD = "slack:C09SWARM:1796123456.000100";

const LIST_FIXTURE: SwarmBoardListResponse = {
  data: [
    {
      board: SAMPLE_BOARD,
      slack: {
        channel: "C09SWARM",
        thread_ts: "1796123456.000100",
        url: "https://slack.com/archives/C09SWARM/p1796123456000100",
      },
      session_status: "executing",
      principal: "prn_chan1",
      created_at: "2026-12-03T18:00:00.000Z",
      updated_at: "2026-12-03T18:10:00.000Z",
      event_count: 6,
      last_event_id: 106,
      last_event: {
        id: 106,
        kind: "HELP",
        item: "Q2",
        author: "peer:alpha",
        author_name: "worker-alpha",
        message: "Need review on https://github.com/example/repo/pull/42",
        slack_ts: "1796123460.000106",
      },
      item_counts: { total: 3, open: 1, claimed: 0, done: 1, failed: 0, help: 1 },
      peer_counts: { total: 2, active: 1, parked: 1, stopped: 0 },
    },
  ],
  meta: {
    page: 1,
    limit: 50,
    offset: 0,
    total: 1,
    total_pages: 1,
    has_more: false,
    next_before_event_id: null,
    next_before_board: null,
  },
};

const DETAIL_PAGE_1: SwarmBoardDetail = {
  board: SAMPLE_BOARD,
  slack: {
    channel: "C09SWARM",
    thread_ts: "1796123456.000100",
    url: "https://slack.com/archives/C09SWARM/p1796123456000100",
  },
  session_status: "executing",
  principal: "prn_chan1",
  created_at: "2026-12-03T18:00:00.000Z",
  updated_at: "2026-12-03T18:10:00.000Z",
  event_count: 3,
  last_event_id: 103,
  item_counts: { total: 2, open: 0, claimed: 1, done: 1, failed: 0, help: 0 },
  peer_counts: { total: 2, active: 1, parked: 1, stopped: 0 },
  items: [
    {
      item: "Q1",
      status: "done",
      verified: true,
      owner: "peer:beta",
      owner_name: "worker-beta",
      event_count: 2,
      first_event_id: 101,
      last_event_id: 102,
      last_kind: "VERIFIED",
      last_author: SAMPLE_BOARD,
      last_author_name: "coordinator",
      last_message: "Verified Q1",
    },
    {
      item: "Q2",
      status: "claimed",
      verified: false,
      owner: "peer:alpha",
      owner_name: "worker-alpha",
      event_count: 1,
      first_event_id: 103,
      last_event_id: 103,
      last_kind: "CLAIM",
      last_author: "peer:alpha",
      last_author_name: "worker-alpha",
      last_message: "Investigating https://example.test/logs/9",
    },
  ],
  authors: [
    { author: SAMPLE_BOARD, author_name: "coordinator" },
    { author: "peer:alpha", author_name: "worker-alpha" },
  ],
  peers: [
    {
      child_thread_key: "peer:alpha",
      name: "worker-alpha",
      principal: "prn_chan1",
      requester_principal: null,
      state: "started",
      derived_state: "running",
      execution_id: "exe_1",
      resumed_execution_id: null,
      current_execution_id: "exe_1",
      execution_status: "running",
      session_status: "executing",
      harness_type: "claudecode",
      sandbox_id: "sbx-1",
      stop_requested: false,
      last_board_event: 101,
      error: null,
      created_at: "2026-12-03T18:01:00.000Z",
      updated_at: "2026-12-03T18:09:00.000Z",
      wait: null,
    },
    {
      child_thread_key: "peer:beta",
      name: "worker-beta",
      principal: "prn_chan1",
      requester_principal: null,
      state: "started",
      derived_state: "parked",
      execution_id: "exe_2",
      resumed_execution_id: null,
      current_execution_id: "exe_2",
      execution_status: "completed",
      session_status: "idle",
      harness_type: "codex",
      sandbox_id: "sbx-2",
      stop_requested: false,
      last_board_event: 102,
      error: null,
      created_at: "2026-12-03T18:01:00.000Z",
      updated_at: "2026-12-03T18:08:00.000Z",
      wait: {
        execution_id: "exe_2",
        peer: "peer:beta",
        peer_name: "worker-beta",
        after_id: 102,
        kind: "DONE",
        item: "Q2",
        next_check: "2026-12-03T18:10:05.000Z",
        registered_at: "2026-12-03T18:08:00.000Z",
      },
    },
  ],
  waits: [
    {
      execution_id: "exe_2",
      peer: "peer:beta",
      peer_name: "worker-beta",
      after_id: 102,
      kind: "DONE",
      item: "Q2",
      next_check: "2026-12-03T18:10:05.000Z",
      registered_at: "2026-12-03T18:08:00.000Z",
    },
  ],
  events: [
    {
      id: 101,
      kind: "ADD",
      item: "Q1",
      author: SAMPLE_BOARD,
      author_name: "coordinator",
      message: "Seed Q1",
      slack_ts: "1796.101",
    },
    {
      id: 102,
      kind: "VERIFIED",
      item: "Q1",
      author: SAMPLE_BOARD,
      author_name: "coordinator",
      message: "Verified Q1",
      slack_ts: "1796.102",
    },
  ],
  page: { after_id: 0, limit: 100, has_more: true, next_after_id: 102 },
};

const DETAIL_PAGE_2: SwarmBoardDetail = {
  ...DETAIL_PAGE_1,
  events: [
    {
      id: 103,
      kind: "CLAIM",
      item: "Q2",
      author: "peer:alpha",
      author_name: "worker-alpha",
      message: "Investigating https://example.test/logs/9",
      slack_ts: null,
    },
  ],
  page: { after_id: 102, limit: 100, has_more: false, next_after_id: 103 },
};

afterEach(() => {
  onlineManager.setOnline(true);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Swarm Boards UI", () => {
  it("renders board list with item and peer counts and links to detail", async () => {
    mockApi({ "GET /api/v1/console/swarm_boards": LIST_FIXTURE });
    renderRoute(<SwarmBoardsListPage />, { path: "/console/swarm_boards", me: adminMe() });

    expect(await screen.findByText("C09SWARM · 1796123456.000100")).toBeInTheDocument();
    expect(screen.getByText("1 open")).toBeInTheDocument();
    expect(screen.getByText("1 done")).toBeInTheDocument();
    expect(screen.getByText("1 help")).toBeInTheDocument();
    expect(screen.getByText("2 peers")).toBeInTheDocument();
    expect(screen.getByText("1 active · 1 parked")).toBeInTheDocument();
  });

  it("renders an error alert when the board list request fails", async () => {
    mockApi({
      "GET /api/v1/console/swarm_boards": apiResponse(500, { error: { message: "boom" } }),
    });
    renderRoute(<SwarmBoardsListPage />, { path: "/console/swarm_boards", me: adminMe() });
    expect(await screen.findByText(/Could not load swarm boards: boom/)).toBeInTheDocument();
  });

  it("blocks non-admin operators via RequireAccess", async () => {
    const fetchMock = mockApi({});
    renderRoute(<SwarmBoardsListPage />, {
      path: "/console/swarm_boards",
      me: operatorMe(),
      routes: [{ path: "/console/integrations", element: <p>integrations home</p> }],
    });
    expect(await screen.findByText("integrations home")).toBeInTheDocument();
    expect(fetchMock.calls()).toHaveLength(0);
  });

  it("renders detail items, parked waits, safe clickable links, and cursor Load more", async () => {
    const user = userEvent.setup();
    const encoded = encodeURIComponent(SAMPLE_BOARD);
    mockApi({
      [`GET /api/v1/console/swarm_boards/${encoded}`]: ({ url }: { url: URL }) => {
        const afterId = Number(url.searchParams.get("after_id") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "100");
        if (limit === 1) {
          return { data: { ...DETAIL_PAGE_1, events: DETAIL_PAGE_1.events.slice(0, 1) } };
        }
        return { data: afterId === 0 ? DETAIL_PAGE_1 : DETAIL_PAGE_2 };
      },
    });
    renderRoute(<SwarmBoardDetailPage />, {
      path: "/console/swarm_boards/:board",
      url: `/console/swarm_boards/${encoded}`,
      me: adminMe(),
    });

    expect(await screen.findByText("C09SWARM · 1796123456.000100")).toBeInTheDocument();
    const slackLink = screen.getByRole("link", { name: /Open in Slack/i });
    expect(slackLink).toHaveAttribute("href", "https://slack.com/archives/C09SWARM/p1796123456000100");
    expect(slackLink).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText("Parked wait filter")).toBeInTheDocument();
    expect(screen.getByText("after_id=102 · kind=DONE · item=Q2")).toBeInTheDocument();
    expect(await screen.findByText("Seed Q1")).toBeInTheDocument();

    const link = screen.getByRole("link", { name: "https://example.test/logs/9" });
    expect(link).toHaveAttribute("href", "https://example.test/logs/9");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");

    await user.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => expect(screen.getByText("Pending Slack")).toBeInTheDocument());
  });

  it("recovers from a tail error via Retry and refreshes tail + pending Slack delivery when auto-refresh is paused", async () => {
    const user = userEvent.setup();
    const encoded = encodeURIComponent(SAMPLE_BOARD);
    let phase = 1;
    let tailCalls = 0;

    mockApi({
      [`GET /api/v1/console/swarm_boards/${encoded}`]: ({ url }: { url: URL }) => {
        const afterId = Number(url.searchParams.get("after_id") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "100");
        if (limit === 1) {
          return {
            data: {
              ...DETAIL_PAGE_1,
              event_count: phase === 1 ? 3 : 4,
              last_event_id: phase === 1 ? 103 : 104,
              events: DETAIL_PAGE_1.events.slice(0, 1),
            },
          };
        }
        if (afterId === 0) return { data: DETAIL_PAGE_1 };
        if (phase === 1) return { data: DETAIL_PAGE_2 };

        // Bounded pending revalidation for #103 (after_id=102) returns updated slack_ts.
        if (afterId === 102) {
          return {
            data: {
              ...DETAIL_PAGE_2,
              event_count: 4,
              last_event_id: 104,
              events: [{ ...DETAIL_PAGE_2.events[0], slack_ts: "1796.103" }],
              page: { after_id: 102, limit: 100, has_more: true, next_after_id: 103 },
            },
          };
        }

        // Tail fetch after #103 fails on first attempt, then succeeds on Retry with #104.
        tailCalls += 1;
        if (tailCalls === 1) {
          return apiResponse(500, { error: { message: "transient tail error" } });
        }
        return {
          data: {
            ...DETAIL_PAGE_2,
            event_count: 4,
            last_event_id: 104,
            events: [
              {
                id: 104,
                kind: "DONE",
                item: "Q2",
                author: "peer:alpha",
                author_name: "worker-alpha",
                message: "Completed Q2 cleanly",
                slack_ts: "1796.104",
              },
            ],
            page: { after_id: afterId, limit: 100, has_more: false, next_after_id: 104 },
          },
        };
      },
    });

    renderRoute(<SwarmBoardDetailPage />, {
      path: "/console/swarm_boards/:board",
      url: `/console/swarm_boards/${encoded}`,
      me: adminMe(),
    });

    expect(await screen.findByText("Seed Q1")).toBeInTheDocument();
    // Pause auto-refresh, then page to tail.
    await user.click(screen.getByRole("button", { name: /Auto-refresh: 10s/i }));
    await user.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => expect(screen.getByText("Pending Slack")).toBeInTheDocument());

    // Advance server state; manual Refresh triggers tail fetch -> fails first with 500 while board stays visible.
    phase = 2;
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/Could not load board events: transient tail error/)).toBeInTheDocument();
    expect(screen.getByText("C09SWARM · 1796123456.000100")).toBeInTheDocument();

    // Clicking Retry re-runs tail fetch -> clears error, updates #103 to delivered, appends #104.
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Completed Q2 cleanly")).toBeInTheDocument();
    expect(screen.queryByText(/transient tail error/)).not.toBeInTheDocument();
    expect(screen.queryByText("Pending Slack")).not.toBeInTheDocument();
  });

  it("keeps loaded board visible on summary refresh failure and revalidates pending Slack while hasMore is true", async () => {
    const user = userEvent.setup();
    const encoded = encodeURIComponent(SAMPLE_BOARD);
    let summaryCalls = 0;
    let delivered = false;

    mockApi({
      [`GET /api/v1/console/swarm_boards/${encoded}`]: ({ url }: { url: URL }) => {
        const afterId = Number(url.searchParams.get("after_id") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "100");
        if (limit === 1) {
          summaryCalls += 1;
          if (summaryCalls === 2) {
            return apiResponse(503, { error: { message: "db outage", details: { reason: "session_database_unavailable" } } });
          }
          return { data: { ...DETAIL_PAGE_1, event_count: 4, last_event_id: 104, events: DETAIL_PAGE_1.events.slice(0, 1) } };
        }
        if (afterId === 0) return { data: DETAIL_PAGE_1 };
        // Page 2 has pending Slack on #103 AND still hasMore=true (#104 not loaded yet).
        return {
          data: {
            ...DETAIL_PAGE_2,
            events: [{ ...DETAIL_PAGE_2.events[0], slack_ts: delivered ? "1796.103" : null }],
            page: { after_id: afterId, limit: 100, has_more: true, next_after_id: 103 },
          },
        };
      },
    });

    renderRoute(<SwarmBoardDetailPage />, {
      path: "/console/swarm_boards/:board",
      url: `/console/swarm_boards/${encoded}`,
      me: adminMe(),
    });

    expect(await screen.findByText("Seed Q1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Auto-refresh: 10s/i }));
    await user.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => expect(screen.getByText("Pending Slack")).toBeInTheDocument());

    // Delivery completes while hasMore is still true, AND summary poll fails with 503:
    // loaded board stays visible with inline warning, and bounded pending revalidation clears Pending Slack!
    delivered = true;
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/Showing last loaded board state/)).toBeInTheDocument();
    expect(screen.getByText("C09SWARM · 1796123456.000100")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText("Pending Slack")).not.toBeInTheDocument());
  });

  it("preserves independent retry slots when tail catch-up and pending revalidation both fail", async () => {
    const user = userEvent.setup();
    const encoded = encodeURIComponent(SAMPLE_BOARD);
    let phase = 1;
    let tailAttempts = 0;
    let pendingAttempts = 0;

    mockApi({
      [`GET /api/v1/console/swarm_boards/${encoded}`]: ({ url }: { url: URL }) => {
        const afterId = Number(url.searchParams.get("after_id") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "100");
        if (limit === 1) {
          return {
            data: {
              ...DETAIL_PAGE_1,
              event_count: phase === 1 ? 3 : 4,
              last_event_id: phase === 1 ? 103 : 104,
              events: DETAIL_PAGE_1.events.slice(0, 1),
            },
          };
        }
        if (afterId === 0) return { data: DETAIL_PAGE_1 };
        if (phase === 1) return { data: DETAIL_PAGE_2 };

        if (afterId === 102) {
          pendingAttempts += 1;
          if (pendingAttempts === 1) {
            return apiResponse(500, { error: { message: "pending check failed" } });
          }
          return {
            data: {
              ...DETAIL_PAGE_2,
              events: [{ ...DETAIL_PAGE_2.events[0], slack_ts: "1796.103" }],
              page: { after_id: 102, limit: 100, has_more: true, next_after_id: 103 },
            },
          };
        }
        tailAttempts += 1;
        if (tailAttempts === 1) {
          return apiResponse(500, { error: { message: "tail fetch failed" } });
        }
        return {
          data: {
            ...DETAIL_PAGE_2,
            event_count: 4,
            last_event_id: 104,
            events: [
              {
                id: 104,
                kind: "DONE",
                item: "Q2",
                author: "peer:alpha",
                author_name: "worker-alpha",
                message: "Tail recovered #104",
                slack_ts: "1796.104",
              },
            ],
            page: { after_id: 103, limit: 100, has_more: false, next_after_id: 104 },
          },
        };
      },
    });

    renderRoute(<SwarmBoardDetailPage />, {
      path: "/console/swarm_boards/:board",
      url: `/console/swarm_boards/${encoded}`,
      me: adminMe(),
    });

    expect(await screen.findByText("Seed Q1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Auto-refresh: 10s/i }));
    await user.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => expect(screen.getByText("Pending Slack")).toBeInTheDocument());

    // Both concurrent fetches fail on Refresh; first Retry recovers tail (#104) while keeping pending error visible.
    phase = 2;
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/Could not load board events: tail fetch failed/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Tail recovered #104")).toBeInTheDocument();
    expect(await screen.findByText(/Could not load board events: pending check failed/)).toBeInTheDocument();

    // Second Retry recovers pending revalidation (#103 -> delivered) and clears all errors.
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByText("Pending Slack")).not.toBeInTheDocument());
    expect(screen.queryByText(/Could not load board events/)).not.toBeInTheDocument();
  });

  it("fetches new filtered events via tail on Refresh after an empty filtered tail response", async () => {
    const user = userEvent.setup();
    const encoded = encodeURIComponent(SAMPLE_BOARD);
    let expanded = false;
    const requestedAfterIds: { afterId: number; item: string | null }[] = [];
    const hundredQ1Events = Array.from({ length: 100 }, (_, i) => ({
      id: i + 1,
      kind: "STATUS",
      item: "Q1",
      author: "peer:alpha",
      author_name: "worker-alpha",
      message: `Q1 event #${i + 1}`,
      slack_ts: `1796.${String(i + 1).padStart(6, "0")}`,
    }));

    mockApi({
      [`GET /api/v1/console/swarm_boards/${encoded}`]: ({ url }: { url: URL }) => {
        const afterId = Number(url.searchParams.get("after_id") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "100");
        const item = url.searchParams.get("item");
        if (limit === 1) {
          return {
            data: {
              ...DETAIL_PAGE_1,
              event_count: expanded ? 102 : 101,
              last_event_id: expanded ? 105 : 103,
              events: hundredQ1Events.slice(0, 1),
            },
          };
        }
        requestedAfterIds.push({ afterId, item });
        if (afterId === 0) {
          return {
            data: {
              ...DETAIL_PAGE_1,
              event_count: expanded ? 102 : 100,
              last_event_id: expanded ? 105 : 100,
              events: hundredQ1Events,
              page: { after_id: 0, limit: 100, has_more: expanded, next_after_id: 100 },
            },
          };
        }
        if (!expanded) {
          // Empty filtered tail response for a non-Q1 board event #103.
          return {
            data: {
              ...DETAIL_PAGE_1,
              event_count: 101,
              last_event_id: 103,
              events: [],
              page: { after_id: 100, limit: 100, has_more: false, next_after_id: null },
            },
          };
        }
        return {
          data: {
            ...DETAIL_PAGE_1,
            event_count: 102,
            last_event_id: 105,
            events: [
              {
                id: 105,
                kind: "HELP",
                item: "Q1",
                author: "peer:alpha",
                author_name: "worker-alpha",
                message: "Matching Q1 continuation #105",
                slack_ts: "1796.000105",
              },
            ],
            page: { after_id: 100, limit: 100, has_more: false, next_after_id: 105 },
          },
        };
      },
    });

    renderRoute(<SwarmBoardDetailPage />, {
      path: "/console/swarm_boards/:board",
      url: `/console/swarm_boards/${encoded}`,
      me: adminMe(),
    });

    expect(await screen.findByText("Q1 event #100")).toBeInTheDocument();
    const [firstItemChip] = screen.getAllByRole("button", { name: "Q1" });
    expect(firstItemChip).toBeDefined();
    if (firstItemChip) await user.click(firstItemChip);

    await waitFor(() =>
      expect(requestedAfterIds.some((req) => req.afterId === 100 && req.item === "Q1")).toBe(true),
    );
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();

    // Pause auto-refresh, add matching Q1 event #105, and click Refresh -> tail fetches #105 directly!
    await user.click(screen.getByRole("button", { name: /Auto-refresh: 10s/i }));
    expanded = true;
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("Matching Q1 continuation #105")).toBeInTheDocument();
    expect(
      requestedAfterIds.filter((req) => req.afterId === 100 && req.item === "Q1").length,
    ).toBeGreaterThanOrEqual(2);
  });

  it("does not let a truncated page-1 refetch suppress tail catch-up for later events", async () => {
    const user = userEvent.setup();
    const encoded = encodeURIComponent(SAMPLE_BOARD);
    let phase = 1;
    const tailCursors: number[] = [];

    mockApi({
      [`GET /api/v1/console/swarm_boards/${encoded}`]: ({ url }: { url: URL }) => {
        const afterId = Number(url.searchParams.get("after_id") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "100");
        if (limit === 1) {
          return {
            data: {
              ...DETAIL_PAGE_1,
              event_count: phase === 1 ? 3 : 4,
              last_event_id: phase === 1 ? 103 : 104,
              events: DETAIL_PAGE_1.events.slice(0, 1),
            },
          };
        }
        if (afterId === 0) {
          // Truncated page 1 reports board-wide last_event_id=104 while only returning through 102.
          return {
            data: {
              ...DETAIL_PAGE_1,
              last_event_id: phase === 1 ? 103 : 104,
              page: { after_id: 0, limit: 100, has_more: true, next_after_id: 102 },
            },
          };
        }
        if (afterId === 102) {
          return {
            data: {
              ...DETAIL_PAGE_2,
              last_event_id: 103,
              events: [{ ...DETAIL_PAGE_2.events[0], slack_ts: "1796.103" }],
              page: { after_id: 102, limit: 100, has_more: false, next_after_id: 103 },
            },
          };
        }
        tailCursors.push(afterId);
        return {
          data: {
            ...DETAIL_PAGE_2,
            event_count: 4,
            last_event_id: 104,
            events: [
              {
                id: 104,
                kind: "STATUS",
                item: "Q2",
                author: "peer:alpha",
                author_name: "worker-alpha",
                message: "Event #104 caught up after reconnect",
                slack_ts: "1796.104",
              },
            ],
            page: { after_id: 103, limit: 100, has_more: false, next_after_id: 104 },
          },
        };
      },
    });

    const { queryClient } = renderRoute(<SwarmBoardDetailPage />, {
      path: "/console/swarm_boards/:board",
      url: `/console/swarm_boards/${encoded}`,
      me: adminMe(),
    });

    expect(await screen.findByText("Seed Q1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => expect(screen.getAllByText(/Investigating/)).toHaveLength(2));

    // Simulate reconnect: truncated page 1 refetches first with board-wide last_event_id=104,
    // then summary poll arrives. Tail catch-up must still fetch from cursor 103!
    phase = 2;
    await queryClient.refetchQueries({ queryKey: ["swarm_boards", "detail", SAMPLE_BOARD, "events"] });
    await queryClient.refetchQueries({ queryKey: ["swarm_boards", "detail", SAMPLE_BOARD], exact: true });

    expect(await screen.findByText("Event #104 caught up after reconnect")).toBeInTheDocument();
    expect(tailCursors).toContain(103);
  });

  it("auto-catches up from event 100 to 101 across a full page boundary on real onlineManager reconnect", async () => {
    const encoded = encodeURIComponent(SAMPLE_BOARD);
    let hasEvent101 = false;
    const requestedCursors: number[] = [];
    const hundredEvents = Array.from({ length: 100 }, (_, i) => ({
      id: i + 1,
      kind: "STATUS",
      item: "Q1",
      author: "peer:alpha",
      author_name: "worker-alpha",
      message: `Event #${i + 1}`,
      slack_ts: `1796.${String(i + 1).padStart(6, "0")}`,
    }));

    mockApi({
      [`GET /api/v1/console/swarm_boards/${encoded}`]: ({ url }: { url: URL }) => {
        const afterId = Number(url.searchParams.get("after_id") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "100");
        if (limit === 1) {
          return {
            data: {
              ...DETAIL_PAGE_1,
              event_count: hasEvent101 ? 101 : 100,
              last_event_id: hasEvent101 ? 101 : 100,
              events: hundredEvents.slice(0, 1),
            },
          };
        }
        requestedCursors.push(afterId);
        if (afterId === 0) {
          return {
            data: {
              ...DETAIL_PAGE_1,
              event_count: hasEvent101 ? 101 : 100,
              last_event_id: hasEvent101 ? 101 : 100,
              events: hundredEvents,
              page: { after_id: 0, limit: 100, has_more: hasEvent101, next_after_id: 100 },
            },
          };
        }
        return {
          data: {
            ...DETAIL_PAGE_1,
            event_count: 101,
            last_event_id: 101,
            events: [
              {
                id: 101,
                kind: "DONE",
                item: "Q1",
                author: "peer:alpha",
                author_name: "worker-alpha",
                message: "Event #101 crossed page boundary",
                slack_ts: "1796.000101",
              },
            ],
            page: { after_id: 100, limit: 100, has_more: false, next_after_id: 101 },
          },
        };
      },
    });

    renderRoute(<SwarmBoardDetailPage />, {
      path: "/console/swarm_boards/:board",
      url: `/console/swarm_boards/${encoded}`,
      me: adminMe(),
    });

    expect(await screen.findByText("Event #100")).toBeInTheDocument();

    // Trigger a genuine TanStack Query offline -> online transition: summary
    // refetches while healthy page 1 respects refetchOnReconnect=false, so tail
    // catch-up automatically requests after_id=100 and displays event #101.
    onlineManager.setOnline(false);
    hasEvent101 = true;
    onlineManager.setOnline(true);

    expect(await screen.findByText("Event #101 crossed page boundary")).toBeInTheDocument();
    expect(requestedCursors).toEqual([0, 100]);
  });

  it("fetches event 101 via Refresh at a 100-event page boundary with auto-refresh paused", async () => {
    const user = userEvent.setup();
    const encoded = encodeURIComponent(SAMPLE_BOARD);
    let hasEvent101 = false;
    const requestedCursors: number[] = [];
    const hundredEvents = Array.from({ length: 100 }, (_, i) => ({
      id: i + 1,
      kind: "STATUS",
      item: "Q1",
      author: "peer:alpha",
      author_name: "worker-alpha",
      message: `Boundary #${i + 1}`,
      slack_ts: `1796.${String(i + 1).padStart(6, "0")}`,
    }));

    mockApi({
      [`GET /api/v1/console/swarm_boards/${encoded}`]: ({ url }: { url: URL }) => {
        const afterId = Number(url.searchParams.get("after_id") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "100");
        if (limit === 1) {
          return {
            data: {
              ...DETAIL_PAGE_1,
              event_count: hasEvent101 ? 101 : 100,
              last_event_id: hasEvent101 ? 101 : 100,
              events: hundredEvents.slice(0, 1),
            },
          };
        }
        requestedCursors.push(afterId);
        if (afterId === 0) {
          return {
            data: {
              ...DETAIL_PAGE_1,
              event_count: hasEvent101 ? 101 : 100,
              last_event_id: hasEvent101 ? 101 : 100,
              events: hundredEvents,
              page: { after_id: 0, limit: 100, has_more: hasEvent101, next_after_id: 100 },
            },
          };
        }
        return {
          data: {
            ...DETAIL_PAGE_1,
            event_count: 101,
            last_event_id: 101,
            events: [
              {
                id: 101,
                kind: "DONE",
                item: "Q1",
                author: "peer:alpha",
                author_name: "worker-alpha",
                message: "Manual refresh loaded #101",
                slack_ts: "1796.000101",
              },
            ],
            page: { after_id: 100, limit: 100, has_more: false, next_after_id: 101 },
          },
        };
      },
    });

    renderRoute(<SwarmBoardDetailPage />, {
      path: "/console/swarm_boards/:board",
      url: `/console/swarm_boards/${encoded}`,
      me: adminMe(),
    });

    expect(await screen.findByText("Boundary #100")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Auto-refresh: 10s/i }));

    hasEvent101 = true;
    await user.click(screen.getByRole("button", { name: "Refresh" }));

    expect(await screen.findByText("Manual refresh loaded #101")).toBeInTheDocument();
    expect(requestedCursors).toEqual([0, 100]);
  });

  it("renders zero-event boards with spawned peers cleanly in list view", async () => {
    mockApi({
      "GET /api/v1/console/swarm_boards": {
        ...LIST_FIXTURE,
        data: [
          {
            ...LIST_FIXTURE.data[0],
            event_count: 0,
            last_event_id: 0,
            last_event: null,
            item_counts: { total: 0, open: 0, claimed: 0, done: 0, failed: 0, help: 0 },
          },
        ],
      },
    });
    renderRoute(<SwarmBoardsListPage />, { path: "/console/swarm_boards", me: adminMe() });
    expect(await screen.findByText("No events yet")).toBeInTheDocument();
    expect(screen.getByText("0 events")).toBeInTheDocument();
  });
});
