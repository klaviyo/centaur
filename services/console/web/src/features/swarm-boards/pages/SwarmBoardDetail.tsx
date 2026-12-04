import { Clock, Download, ExternalLink, Pause, Play, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useParams } from "react-router";

import { ErrorAlert, WarningAlert } from "@/components/alerts";
import { BackLink } from "@/components/back-link";
import { CopyButton } from "@/components/copy-button";
import { DataTable, type Column } from "@/components/data-table";
import { EmptyState } from "@/components/empty-state";
import { LocalTime } from "@/components/local-time";
import { SectionHeading, useDocumentTitle } from "@/components/page-header";
import { RequireAccess } from "@/components/require-access";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ApiError, errorMessage } from "@/lib/api";
import { pluralize, truncateMiddle } from "@/lib/format";
import { cn } from "@/lib/utils";

import {
  fetchSwarmBoardPage,
  SWARM_EVENT_KINDS,
  useSwarmBoardFirstPage,
  useSwarmBoardSummary,
  type DerivedItem,
  type ItemStatus,
  type SwarmBoardDetail,
  type SwarmBoardEvent,
  type SwarmBoardPeer,
  type SwarmBoardWait,
} from "../api";
import {
  AUTO_REFRESH_INTERVAL_MS,
  boardDisplayLabel,
  itemStatusLabel,
  safeSlackThreadUrl,
  SESSION_DB_UNAVAILABLE,
} from "../sections/format";
import { LinkifiedText } from "../sections/LinkifiedText";
import { EventKindBadge, ItemStatusPill, PeerStatePill } from "../sections/SwarmBadges";

// Outside valid_item ([A-Za-z0-9_-]), valid_kind, and author keys so it cannot
// collide with any real board item or filter value.
const ALL_VALUE = "*";
const TIMELINE_PAGE_SIZE = 100;
const MAX_LOAD_ALL_PAGES = 50;

export default function SwarmBoardDetailPage() {
  const { board = "" } = useParams();
  return (
    <RequireAccess allowed={(me) => me.nav.swarm_boards}>
      <SwarmBoardDetailRoute key={board} board={board} />
    </RequireAccess>
  );
}

interface ForwardFailure {
  kind: "one" | "all" | "tail";
  cursor: number;
  error: unknown;
}

interface PendingFailure {
  cursor: number;
  error: unknown;
}

interface ExtraTimelineState {
  filterKey: string;
  events: SwarmBoardEvent[];
  hasMore: boolean | null;
  nextAfterId: number | null;
  lastObservedBoardEventId: number;
  forwardFailure: ForwardFailure | null;
  pendingFailure: PendingFailure | null;
}

function emptyExtraState(filterKey: string): ExtraTimelineState {
  return {
    filterKey,
    events: [],
    hasMore: null,
    nextAfterId: null,
    lastObservedBoardEventId: 0,
    forwardFailure: null,
    pendingFailure: null,
  };
}

/**
 * Merges base and updated/appended events in ascending ID order. Confirmed
 * Slack delivery timestamps (`slack_ts !== null`) are monotonic so an older
 * snapshot can never mask a confirmed delivery with `null`.
 */
function mergeEvents(base: SwarmBoardEvent[], updates: SwarmBoardEvent[]): SwarmBoardEvent[] {
  if (updates.length === 0) return base;
  const byId = new Map<number, SwarmBoardEvent>();
  for (const event of base) byId.set(event.id, event);
  for (const event of updates) {
    const existing = byId.get(event.id);
    if (existing && existing.slack_ts !== null && event.slack_ts === null) {
      byId.set(event.id, { ...event, slack_ts: existing.slack_ts });
    } else {
      byId.set(event.id, event);
    }
  }
  return Array.from(byId.values()).sort((a, b) => a.id - b.id);
}

function SwarmBoardDetailRoute({ board }: { board: string }) {
  const [statusFilter, setStatusFilter] = useState<ItemStatus | "all">("all");
  const [kindFilter, setKindFilter] = useState("");
  const [itemFilter, setItemFilter] = useState("");
  const [authorFilter, setAuthorFilter] = useState("");
  const [autoRefresh, setAutoRefresh] = useState(true);

  const filterKey = `${board}\0${kindFilter}\0${itemFilter}\0${authorFilter}`;
  const [extra, setExtra] = useState<ExtraTimelineState>(() => emptyExtraState(filterKey));
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadingAll, setLoadingAll] = useState(false);
  const [revalidatingPending, setRevalidatingPending] = useState(false);

  const runGenRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const pendingGenRef = useRef(0);
  const pendingAbortRef = useRef<AbortController | null>(null);
  const lastPolledSummaryAtRef = useRef(0);

  const cancelInFlight = useCallback(() => {
    runGenRef.current += 1;
    abortRef.current?.abort();
    abortRef.current = null;
    pendingGenRef.current += 1;
    pendingAbortRef.current?.abort();
    pendingAbortRef.current = null;
    setLoadingMore(false);
    setLoadingAll(false);
    setRevalidatingPending(false);
  }, []);

  useEffect(() => {
    cancelInFlight();
    lastPolledSummaryAtRef.current = 0;
    setExtra(emptyExtraState(filterKey));
    return () => {
      cancelInFlight();
    };
  }, [filterKey, cancelInFlight]);

  const summary = useSwarmBoardSummary(board, {
    refetchInterval: autoRefresh ? AUTO_REFRESH_INTERVAL_MS : false,
  });

  const firstPage = useSwarmBoardFirstPage(board, {
    kind: kindFilter,
    item: itemFilter,
    author: authorFilter,
    limit: TIMELINE_PAGE_SIZE,
  });

  const activeExtra = extra.filterKey === filterKey ? extra : emptyExtraState(filterKey);
  const firstPageData = firstPage.data;
  const events = useMemo(
    () => mergeEvents(firstPageData?.events ?? [], activeExtra.events),
    [firstPageData, activeExtra.events],
  );

  const firstPageCursor =
    firstPageData?.page.next_after_id ??
    (firstPageData && firstPageData.events.length > 0
      ? (firstPageData.events[firstPageData.events.length - 1]?.id ?? 0)
      : 0);
  const extraBeyondFirstPage =
    activeExtra.nextAfterId !== null && activeExtra.nextAfterId > firstPageCursor;

  const hasMore = extraBeyondFirstPage
    ? (activeExtra.hasMore ?? false)
    : Boolean(firstPageData?.page.has_more);
  const nextAfterId = extraBeyondFirstPage
    ? activeExtra.nextAfterId
    : (firstPageData?.page.next_after_id ??
      (events.length > 0 ? (events[events.length - 1]?.id ?? null) : null));

  // Only a complete page-1 snapshot (read inside the same REPEATABLE READ tx as
  // `last_event_id`) can advance the tail watermark.
  const firstPageWatermark =
    firstPageData && !firstPageData.page.has_more ? firstPageData.last_event_id : 0;
  const lastObservedBoardEventId = Math.max(
    activeExtra.lastObservedBoardEventId,
    firstPageWatermark,
  );
  const summaryLastEventId = summary.data?.last_event_id ?? 0;

  const earliestPendingId = useMemo(() => {
    for (const event of events) {
      if (event.slack_ts === null) return event.id;
    }
    return null;
  }, [events]);

  const loadedEventIds = useMemo(() => new Set(events.map((event) => event.id)), [events]);

  // Bounded O(1) revalidation of visible `Pending Slack` rows: fetches at most
  // one page starting just before the earliest pending loaded event and updates
  // ONLY already-loaded event rows in place, never mutating `hasMore` or
  // `nextAfterId` and working regardless of whether more history exists.
  const revalidatePending = useCallback(
    async (explicitCursor?: number) => {
      if (revalidatingPending || firstPage.isLoading) return;
      const cursor =
        explicitCursor ?? (earliestPendingId !== null ? Math.max(0, earliestPendingId - 1) : null);
      if (cursor === null) return;

      const gen = ++pendingGenRef.current;
      pendingAbortRef.current?.abort();
      const controller = new AbortController();
      pendingAbortRef.current = controller;
      setRevalidatingPending(true);
      setExtra((prev) =>
        prev.filterKey === filterKey ? { ...prev, pendingFailure: null } : prev,
      );

      try {
        const page = await fetchSwarmBoardPage(
          board,
          {
            after_id: cursor,
            limit: TIMELINE_PAGE_SIZE,
            kind: kindFilter || undefined,
            item: itemFilter || undefined,
            author: authorFilter || undefined,
          },
          controller.signal,
        );
        if (controller.signal.aborted || pendingGenRef.current !== gen) return;
        // Apply only confirmed (non-null) Slack timestamps to already-loaded rows
        // so an older snapshot can never shadow a confirmed delivery.
        const updates = page.events.filter(
          (event) => loadedEventIds.has(event.id) && event.slack_ts !== null,
        );
        setExtra((prev) => {
          const base = prev.filterKey === filterKey ? prev : emptyExtraState(filterKey);
          return {
            ...base,
            events: updates.length > 0 ? mergeEvents(base.events, updates) : base.events,
            pendingFailure: null,
          };
        });
      } catch (error) {
        if (controller.signal.aborted || pendingGenRef.current !== gen) return;
        setExtra((prev) => {
          const base = prev.filterKey === filterKey ? prev : emptyExtraState(filterKey);
          return {
            ...base,
            pendingFailure: { cursor, error },
          };
        });
      } finally {
        if (pendingGenRef.current === gen) {
          setRevalidatingPending(false);
          pendingAbortRef.current = null;
        }
      }
    },
    [
      authorFilter,
      board,
      earliestPendingId,
      filterKey,
      firstPage.isLoading,
      itemFilter,
      kindFilter,
      loadedEventIds,
      revalidatingPending,
    ],
  );

  // Forward cursor fetcher for Load more ("one"), Load all ("all"), and tail
  // catch-up ("tail"). Saves the exact failed operation and request cursor so
  // Retry resumes from the exact point of failure without losing progress.
  const fetchPages = useCallback(
    async (mode: "one" | "all" | "tail", resumeCursor?: number) => {
      if (loadingMore || loadingAll || firstPage.isLoading) return;
      const startAfterId = resumeCursor ?? (mode === "tail" ? (nextAfterId ?? 0) : nextAfterId);
      if (startAfterId === null) return;
      if (mode !== "tail" && !hasMore && resumeCursor === undefined) return;

      const gen = ++runGenRef.current;
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      setLoadingMore(mode !== "all");
      setLoadingAll(mode === "all");
      setExtra((prev) =>
        prev.filterKey === filterKey ? { ...prev, forwardFailure: null } : prev,
      );

      let cursor = startAfterId;
      let remaining = mode === "one" ? 1 : MAX_LOAD_ALL_PAGES;

      try {
        while (remaining > 0 && runGenRef.current === gen && !controller.signal.aborted) {
          const page = await fetchSwarmBoardPage(
            board,
            {
              after_id: cursor,
              limit: TIMELINE_PAGE_SIZE,
              kind: kindFilter || undefined,
              item: itemFilter || undefined,
              author: authorFilter || undefined,
            },
            controller.signal,
          );
          if (controller.signal.aborted || runGenRef.current !== gen) return;
          setExtra((prev) => {
            const base = prev.filterKey === filterKey ? prev : emptyExtraState(filterKey);
            const merged = mergeEvents(base.events, page.events);
            const advancedBeyondCursor = page.events.length > 0 || page.page.has_more;
            const nextCursor = advancedBeyondCursor
              ? Math.max(
                  cursor,
                  base.nextAfterId ?? 0,
                  page.page.next_after_id ?? 0,
                  merged.length > 0 ? (merged[merged.length - 1]?.id ?? 0) : 0,
                )
              : base.nextAfterId;
            return {
              ...base,
              filterKey,
              events: merged,
              hasMore: advancedBeyondCursor ? page.page.has_more : base.hasMore,
              nextAfterId: nextCursor,
              lastObservedBoardEventId: page.page.has_more
                ? base.lastObservedBoardEventId
                : Math.max(base.lastObservedBoardEventId, page.last_event_id),
              forwardFailure: null,
            };
          });
          remaining -= 1;
          if (
            !page.page.has_more ||
            page.page.next_after_id === null ||
            page.page.next_after_id <= cursor
          ) {
            break;
          }
          cursor = page.page.next_after_id;
        }
      } catch (error) {
        if (controller.signal.aborted || runGenRef.current !== gen) return;
        setExtra((prev) => ({
          ...(prev.filterKey === filterKey ? prev : emptyExtraState(filterKey)),
          forwardFailure: { kind: mode, cursor, error },
        }));
      } finally {
        if (runGenRef.current === gen) {
          setLoadingMore(false);
          setLoadingAll(false);
          abortRef.current = null;
        }
      }
    },
    [
      authorFilter,
      board,
      filterKey,
      firstPage.isLoading,
      hasMore,
      itemFilter,
      kindFilter,
      loadingAll,
      loadingMore,
      nextAfterId,
    ],
  );

  // Automatic tail catch-up (when at tail) AND bounded pending-Slack
  // revalidation (independent of `hasMore`) driven by the O(1) summary poll.
  useEffect(() => {
    if (!autoRefresh || firstPage.isLoading || firstPage.isError || summary.dataUpdatedAt === 0) {
      return;
    }
    if (summary.dataUpdatedAt <= lastPolledSummaryAtRef.current) return;

    const needsTail = !hasMore && summaryLastEventId > lastObservedBoardEventId && !loadingMore && !loadingAll;
    const needsPending = earliestPendingId !== null && !revalidatingPending;
    if (!needsTail && !needsPending) return;

    lastPolledSummaryAtRef.current = summary.dataUpdatedAt;
    if (needsTail) void fetchPages("tail");
    if (needsPending) void revalidatePending();
  }, [
    autoRefresh,
    earliestPendingId,
    fetchPages,
    firstPage.isError,
    firstPage.isLoading,
    hasMore,
    lastObservedBoardEventId,
    loadingAll,
    loadingMore,
    revalidatingPending,
    revalidatePending,
    summary.dataUpdatedAt,
    summaryLastEventId,
  ]);

  const detail = summary.data;
  const titleLabel = detail ? boardDisplayLabel(detail.board, detail.slack).primary : board;
  useDocumentTitle(titleLabel);

  const back = (
    <div className="mb-6">
      <BackLink to="/console/swarm_boards">back to swarm boards</BackLink>
    </div>
  );

  if (summary.isLoading) return <p className="text-sm text-muted-foreground">Loading…</p>;

  if (summary.error instanceof ApiError && summary.error.status === 404) {
    return (
      <>
        {back}
        <EmptyState>
          No swarm board found for <span className="font-mono text-foreground">{board}</span>.
        </EmptyState>
      </>
    );
  }
  if (!detail) {
    if (summary.error instanceof ApiError && summary.error.reason === "session_database_unavailable") {
      return (
        <>
          {back}
          <WarningAlert className="mb-4 px-4 py-3">{SESSION_DB_UNAVAILABLE}</WarningAlert>
        </>
      );
    }
    return (
      <>
        {back}
        <ErrorAlert>Could not load this swarm board: {errorMessage(summary.error)}</ErrorAlert>
      </>
    );
  }

  const handleManualRefresh = () => {
    lastPolledSummaryAtRef.current = Date.now();
    void summary.refetch();
    const shouldRefetchFirstPage = !extraBeyondFirstPage || firstPage.isError;
    if (shouldRefetchFirstPage) {
      void firstPage.refetch();
      // Page 1 reload refreshes the first page's rows; only re-run forward or
      // pending recovery if a prior failure remains.
      if (activeExtra.forwardFailure) {
        void fetchPages(activeExtra.forwardFailure.kind, activeExtra.forwardFailure.cursor);
      }
      if (activeExtra.pendingFailure) {
        void revalidatePending(activeExtra.pendingFailure.cursor);
      }
      return;
    }
    if (earliestPendingId !== null || activeExtra.pendingFailure) {
      void revalidatePending(activeExtra.pendingFailure?.cursor);
    }
    if (!hasMore || activeExtra.forwardFailure?.kind === "tail") {
      void fetchPages("tail", activeExtra.forwardFailure?.kind === "tail" ? activeExtra.forwardFailure.cursor : undefined);
    }
  };

  const handleRetryTimeline = () => {
    if (firstPage.isError) {
      void firstPage.refetch();
      return;
    }
    if (activeExtra.forwardFailure) {
      void fetchPages(activeExtra.forwardFailure.kind, activeExtra.forwardFailure.cursor);
      return;
    }
    if (activeExtra.pendingFailure) {
      void revalidatePending(activeExtra.pendingFailure.cursor);
      return;
    }
    if (hasMore) {
      void fetchPages("one");
    } else {
      void fetchPages("tail");
    }
  };

  const timelineError =
    firstPage.error ?? activeExtra.forwardFailure?.error ?? activeExtra.pendingFailure?.error ?? null;

  return (
    <SwarmBoardView
      detail={detail}
      summaryError={summary.isError ? summary.error : null}
      events={events}
      timelineLoading={firstPage.isLoading}
      timelineError={timelineError}
      onRetryTimeline={handleRetryTimeline}
      statusFilter={statusFilter}
      onStatusFilterChange={setStatusFilter}
      kindFilter={kindFilter}
      itemFilter={itemFilter}
      authorFilter={authorFilter}
      onKindFilterChange={setKindFilter}
      onItemFilterChange={setItemFilter}
      onAuthorFilterChange={setAuthorFilter}
      autoRefresh={autoRefresh}
      onToggleAutoRefresh={() => setAutoRefresh((current) => !current)}
      isFetching={summary.isFetching || firstPage.isFetching || loadingMore || loadingAll || revalidatingPending}
      onRefresh={handleManualRefresh}
      hasNextPage={hasMore && !firstPage.isLoading}
      isFetchingNextPage={loadingMore}
      loadingAll={loadingAll}
      onLoadMore={() => void fetchPages("one")}
      onLoadAll={() => void fetchPages("all")}
    />
  );
}

interface SwarmBoardViewProps {
  detail: SwarmBoardDetail;
  summaryError: unknown;
  events: SwarmBoardEvent[];
  timelineLoading: boolean;
  timelineError: unknown;
  onRetryTimeline: () => void;
  statusFilter: ItemStatus | "all";
  onStatusFilterChange: (next: ItemStatus | "all") => void;
  kindFilter: string;
  itemFilter: string;
  authorFilter: string;
  onKindFilterChange: (next: string) => void;
  onItemFilterChange: (next: string) => void;
  onAuthorFilterChange: (next: string) => void;
  autoRefresh: boolean;
  onToggleAutoRefresh: () => void;
  isFetching: boolean;
  onRefresh: () => void;
  hasNextPage: boolean;
  isFetchingNextPage: boolean;
  loadingAll: boolean;
  onLoadMore: () => void;
  onLoadAll: () => void;
}

function SwarmBoardView({
  detail,
  summaryError,
  events,
  timelineLoading,
  timelineError,
  onRetryTimeline,
  statusFilter,
  onStatusFilterChange,
  kindFilter,
  itemFilter,
  authorFilter,
  onKindFilterChange,
  onItemFilterChange,
  onAuthorFilterChange,
  autoRefresh,
  onToggleAutoRefresh,
  isFetching,
  onRefresh,
  hasNextPage,
  isFetchingNextPage,
  loadingAll,
  onLoadMore,
  onLoadAll,
}: SwarmBoardViewProps) {
  const label = boardDisplayLabel(detail.board, detail.slack);
  const slackUrl = safeSlackThreadUrl(detail.slack);
  const summaryUnavailable =
    summaryError instanceof ApiError && summaryError.reason === "session_database_unavailable";

  const visibleItems = useMemo(
    () => (statusFilter === "all" ? detail.items : detail.items.filter((item) => item.status === statusFilter)),
    [detail.items, statusFilter],
  );

  const filterByItem = useCallback(
    (itemName: string) => {
      onItemFilterChange(itemName);
      document.getElementById("swarm-event-timeline")?.scrollIntoView({ behavior: "smooth", block: "start" });
    },
    [onItemFilterChange],
  );

  const itemColumns: Column<DerivedItem>[] = useMemo(
    () => [
      {
        id: "item",
        header: "Item",
        className: "whitespace-nowrap font-mono text-xs font-medium",
        cell: (row) => (
          <button
            type="button"
            onClick={() => filterByItem(row.item)}
            className="rounded bg-muted px-2 py-0.5 font-mono text-xs font-medium text-foreground hover:bg-primary/15 hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            title={`Filter timeline to ${row.item}`}
          >
            {row.item}
          </button>
        ),
      },
      {
        id: "status",
        header: "Status",
        className: "whitespace-nowrap",
        cell: (row) => <ItemStatusPill status={row.status} verified={row.verified} />,
      },
      {
        id: "owner",
        header: "Owner",
        className: "whitespace-nowrap text-xs",
        cell: (row) =>
          row.owner ? (
            <div>
              <div className="font-medium text-foreground">{row.owner_name ?? row.owner}</div>
              <div className="font-mono text-[11px] text-muted-foreground" title={row.owner}>
                {truncateMiddle(row.owner, 28)}
              </div>
            </div>
          ) : (
            <span className="text-muted-foreground">—</span>
          ),
      },
      {
        id: "latest",
        header: "Latest update",
        cell: (row) => (
          <div className="min-w-0 max-w-xl">
            <div className="flex flex-wrap items-center gap-1.5">
              <EventKindBadge kind={row.last_kind} />
              <span className="text-xs font-medium text-foreground">{row.last_author_name}</span>
              <span className="font-mono text-[11px] text-muted-foreground">#{row.last_event_id}</span>
            </div>
            <div className="mt-1 text-xs text-foreground">
              <LinkifiedText text={row.last_message || "—"} />
            </div>
          </div>
        ),
      },
      {
        id: "events",
        header: "Events",
        className: "whitespace-nowrap text-right text-xs text-muted-foreground",
        headerClassName: "text-right",
        cell: (row) => (
          <button
            type="button"
            onClick={() => filterByItem(row.item)}
            className="font-mono text-xs text-primary hover:underline focus-visible:rounded-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {pluralize(row.event_count, "event")}
          </button>
        ),
      },
    ],
    [filterByItem],
  );

  const statusTabs: { id: ItemStatus | "all"; label: string; count: number }[] = [
    { id: "all", label: "All", count: detail.item_counts.total },
    { id: "open", label: itemStatusLabel("open"), count: detail.item_counts.open },
    { id: "claimed", label: itemStatusLabel("claimed"), count: detail.item_counts.claimed },
    { id: "done", label: itemStatusLabel("done"), count: detail.item_counts.done },
    { id: "help", label: itemStatusLabel("help"), count: detail.item_counts.help },
    { id: "failed", label: itemStatusLabel("failed"), count: detail.item_counts.failed },
  ];

  const hasFilters = Boolean(kindFilter || itemFilter || authorFilter);
  const peerKeys = new Set(detail.peers.map((peer) => peer.child_thread_key));
  const orphanWaits = detail.waits.filter((wait) => !peerKeys.has(wait.peer));

  return (
    <>
      <div className="mb-8">
        <BackLink to="/console/swarm_boards">back to swarm boards</BackLink>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <h1 className="break-all font-mono text-xl font-semibold tracking-tight sm:text-2xl" title={detail.board}>
            {truncateMiddle(label.primary, 64)}
          </h1>
          <CopyButton value={detail.board} label="Copy board key" />
          {slackUrl && (
            <Button asChild variant="outline" size="sm">
              <a href={slackUrl} target="_blank" rel="noopener noreferrer">
                <ExternalLink className="size-3.5" aria-hidden="true" />
                Open in Slack
              </a>
            </Button>
          )}
          <Badge variant="outline" className="text-xs font-normal text-muted-foreground">
            Read-only
          </Badge>
          {detail.session_status && (
            <Badge variant="outline" className="text-xs font-normal text-muted-foreground">
              {detail.session_status}
            </Badge>
          )}
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              aria-pressed={autoRefresh}
              onClick={onToggleAutoRefresh}
            >
              {autoRefresh ? <Pause className="size-3.5" aria-hidden="true" /> : <Play className="size-3.5" aria-hidden="true" />}
              {autoRefresh ? "Auto-refresh: 10s" : "Auto-refresh: off"}
            </Button>
            <Button type="button" variant="outline" size="sm" disabled={isFetching} onClick={onRefresh}>
              <RefreshCw className={cn("size-3.5", isFetching && "animate-spin")} aria-hidden="true" />
              Refresh
            </Button>
          </div>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          {label.secondary && <span className="font-mono">{label.secondary}</span>}
          {detail.principal && (
            <>
              <span>·</span>
              <span className="font-mono">{detail.principal}</span>
            </>
          )}
          <span>·</span>
          <span>{pluralize(detail.event_count, "event")}</span>
          <span>·</span>
          <span>{pluralize(detail.item_counts.total, "item")}</span>
          <span>·</span>
          <span>
            {pluralize(detail.peer_counts.total, "peer")} ({detail.peer_counts.active} active,{" "}
            {detail.peer_counts.parked} parked)
          </span>
          {detail.updated_at && (
            <>
              <span>·</span>
              <span>
                Updated <LocalTime value={detail.updated_at} format="relative" />
              </span>
            </>
          )}
        </div>
      </div>

      {Boolean(summaryError) &&
        (summaryUnavailable ? (
          <WarningAlert className="mb-6 px-4 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>{SESSION_DB_UNAVAILABLE} Showing last loaded board state.</span>
              <Button type="button" variant="outline" size="sm" disabled={isFetching} onClick={onRefresh}>
                Retry refresh
              </Button>
            </div>
          </WarningAlert>
        ) : (
          <ErrorAlert className="mb-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>Could not refresh swarm board summary: {errorMessage(summaryError)}</span>
              <Button type="button" variant="outline" size="sm" disabled={isFetching} onClick={onRefresh}>
                Retry refresh
              </Button>
            </div>
          </ErrorAlert>
        ))}

      {/* Section 1: Items Board / Table */}
      <section className="mb-8" aria-label="Items">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <SectionHeading>Items</SectionHeading>
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter items by status">
            {statusTabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                aria-pressed={statusFilter === tab.id}
                onClick={() => onStatusFilterChange(tab.id)}
                className={cn(
                  "inline-flex h-7 items-center gap-1.5 rounded-full border px-3 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  statusFilter === tab.id
                    ? "border-primary/40 bg-primary/10 text-primary"
                    : "border-input text-muted-foreground hover:bg-accent hover:text-foreground dark:bg-input/30",
                )}
              >
                {tab.label}
                <span className="font-mono text-[11px] opacity-80">{tab.count}</span>
              </button>
            ))}
          </div>
        </div>
        <DataTable
          caption="Derived swarm board items"
          columns={itemColumns}
          rows={visibleItems}
          rowKey={(row) => row.item}
          empty={
            statusFilter === "all"
              ? "No items have been posted to this board yet."
              : `No ${itemStatusLabel(statusFilter).toLowerCase()} items.`
          }
        />
      </section>

      {/* Section 2: Peers & Parked Waits */}
      <section className="mb-8" aria-label="Peers and Waits">
        <SectionHeading className="mb-3">
          Peers &amp; Waits
        </SectionHeading>
        {detail.peers.length === 0 && orphanWaits.length === 0 ? (
          <div className="rounded-xl border border-dashed bg-card/50 px-5 py-4 text-sm text-muted-foreground">
            No spawned peers or parked waits on this board.
          </div>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {detail.peers.map((peer) => (
              <PeerCard key={peer.child_thread_key} peer={peer} />
            ))}
            {orphanWaits.map((wait) => (
              <OrphanWaitCard key={wait.execution_id} wait={wait} />
            ))}
          </div>
        )}
      </section>

      {/* Section 3: Event Timeline / Message Log */}
      <section id="swarm-event-timeline" aria-label="Event Timeline">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <SectionHeading>Event Timeline</SectionHeading>
          <span className="text-xs text-muted-foreground">
            {timelineLoading ? (
              "Loading events…"
            ) : (
              <>
                Showing {events.length.toLocaleString("en-US")}
                {!hasFilters ? ` of ${detail.event_count.toLocaleString("en-US")}` : ""}{" "}
                {events.length === 1 ? "event" : "events"}
                {hasNextPage ? " (more available)" : ""}
              </>
            )}
          </span>
        </div>

        <div className="mb-4 flex flex-wrap items-center gap-2 rounded-xl border bg-card p-3 shadow-xs">
          <Select
            value={kindFilter || ALL_VALUE}
            onValueChange={(value) => onKindFilterChange(value === ALL_VALUE ? "" : value)}
          >
            <SelectTrigger aria-label="Filter by event kind" className="h-8 w-40 text-xs">
              <SelectValue placeholder="All kinds" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL_VALUE}>All kinds</SelectItem>
              {SWARM_EVENT_KINDS.map((kind) => (
                <SelectItem key={kind} value={kind}>
                  {kind}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={itemFilter || ALL_VALUE}
            onValueChange={(value) => onItemFilterChange(value === ALL_VALUE ? "" : value)}
          >
            <SelectTrigger aria-label="Filter by item" className="h-8 w-44 text-xs">
              <SelectValue placeholder="All items" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL_VALUE}>All items</SelectItem>
              {detail.items.map((item) => (
                <SelectItem key={item.item} value={item.item}>
                  {item.item}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={authorFilter || ALL_VALUE}
            onValueChange={(value) => onAuthorFilterChange(value === ALL_VALUE ? "" : value)}
          >
            <SelectTrigger aria-label="Filter by author" className="h-8 w-48 text-xs">
              <SelectValue placeholder="All authors" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL_VALUE}>All authors</SelectItem>
              {detail.authors.map((entry) => (
                <SelectItem key={entry.author} value={entry.author}>
                  {entry.author_name} ({truncateMiddle(entry.author, 20)})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          {hasFilters && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                onKindFilterChange("");
                onItemFilterChange("");
                onAuthorFilterChange("");
              }}
            >
              Clear filters
            </Button>
          )}
        </div>

        {Boolean(timelineError) && (
          <ErrorAlert className="mb-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>Could not load board events: {errorMessage(timelineError)}</span>
              <Button type="button" variant="outline" size="sm" onClick={onRetryTimeline}>
                Retry
              </Button>
            </div>
          </ErrorAlert>
        )}

        {timelineLoading ? (
          <div className="rounded-xl border bg-card px-5 py-6 text-sm text-muted-foreground shadow-xs">
            Loading events…
          </div>
        ) : events.length === 0 ? (
          <EmptyState>
            {hasFilters ? "No events match the selected filters." : "No events have been posted yet."}
          </EmptyState>
        ) : (
          <ol className="divide-y divide-border/70 rounded-xl border bg-card shadow-xs">
            {events.map((event) => (
              <li key={event.id} className="px-4 py-3.5 sm:px-5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-muted-foreground">#{event.id}</span>
                  <EventKindBadge kind={event.kind} />
                  <button
                    type="button"
                    onClick={() => onItemFilterChange(event.item)}
                    className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] font-medium text-foreground hover:bg-primary/15 hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    title={`Filter timeline to ${event.item}`}
                  >
                    {event.item}
                  </button>
                  <span className="text-xs font-medium text-foreground">{event.author_name}</span>
                  <span className="font-mono text-[11px] text-muted-foreground" title={event.author}>
                    {truncateMiddle(event.author, 32)}
                  </span>
                  <span className="ml-auto font-mono text-[11px] text-muted-foreground">
                    {event.slack_ts ? (
                      <span title={`Slack ts ${event.slack_ts}`}>Slack delivered</span>
                    ) : (
                      <span className="text-warning">Pending Slack</span>
                    )}
                  </span>
                </div>
                <div className="mt-2 text-sm leading-6 text-foreground">
                  <LinkifiedText text={event.message} />
                </div>
              </li>
            ))}
          </ol>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs text-muted-foreground">
            {timelineLoading
              ? "Fetching filtered events…"
              : hasNextPage
                ? "Older-to-newer cursor pagination active."
                : `Reached the end of ${hasFilters ? "matching " : ""}board events.`}
          </span>
          {hasNextPage && (
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={isFetchingNextPage || loadingAll}
                onClick={onLoadMore}
              >
                {isFetchingNextPage && !loadingAll ? "Loading…" : "Load more"}
              </Button>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={isFetchingNextPage || loadingAll}
                onClick={onLoadAll}
              >
                <Download className="size-3.5" aria-hidden="true" />
                {loadingAll ? "Loading all…" : "Load all"}
              </Button>
            </div>
          )}
        </div>
      </section>
    </>
  );
}

function PeerCard({ peer }: { peer: SwarmBoardPeer }) {
  return (
    <Card className="gap-0 px-4 py-4 shadow-xs">
      <div className="space-y-2.5">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <div className="truncate text-sm font-medium text-foreground">
              {peer.name ?? truncateMiddle(peer.child_thread_key, 24)}
            </div>
            <div className="truncate font-mono text-[11px] text-muted-foreground" title={peer.child_thread_key}>
              {truncateMiddle(peer.child_thread_key, 32)}
            </div>
          </div>
          <PeerStatePill state={peer.derived_state} />
        </div>

        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
          {peer.harness_type && <span>Harness: {peer.harness_type}</span>}
          {peer.execution_status && <span>Execution: {peer.execution_status}</span>}
          {peer.last_board_event > 0 && <span className="font-mono">Last wake #{peer.last_board_event}</span>}
        </div>

        {peer.wait && (
          <div className="rounded-lg border border-warning/30 bg-warning/10 px-2.5 py-2 text-xs text-warning">
            <div className="flex items-center gap-1.5 font-medium">
              <Clock className="size-3.5 shrink-0" aria-hidden="true" />
              Parked wait filter
            </div>
            <div className="mt-1 font-mono text-[11px]">
              after_id={peer.wait.after_id} · kind={peer.wait.kind} · item={peer.wait.item}
            </div>
            <div className="mt-0.5 text-[11px] opacity-85">
              Registered <LocalTime value={peer.wait.registered_at} format="relative" />
            </div>
          </div>
        )}

        {peer.error && (
          <div className="rounded-md border border-destructive/30 bg-destructive/10 px-2.5 py-1.5 text-xs text-destructive">
            {peer.error}
          </div>
        )}
      </div>
    </Card>
  );
}

function OrphanWaitCard({ wait }: { wait: SwarmBoardWait }) {
  return (
    <Card className="gap-0 border-warning/30 px-4 py-4 shadow-xs">
      <div className="space-y-1.5">
        <div className="flex items-center justify-between gap-2">
          <span className="truncate text-sm font-medium text-foreground">
            {wait.peer_name ?? truncateMiddle(wait.peer, 24)}
          </span>
          <PeerStatePill state="parked" />
        </div>
        <div className="font-mono text-[11px] text-warning">
          after_id={wait.after_id} · kind={wait.kind} · item={wait.item}
        </div>
        <div className="text-[11px] text-muted-foreground">
          Registered <LocalTime value={wait.registered_at} format="relative" />
        </div>
      </div>
    </Card>
  );
}
