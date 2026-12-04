import { Pause, Play, RefreshCw } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";

import { ErrorAlert, WarningAlert } from "@/components/alerts";
import { DataTable, type Column } from "@/components/data-table";
import { LocalTime } from "@/components/local-time";
import { PageHeader, useDocumentTitle } from "@/components/page-header";
import { usePageParam } from "@/components/pagination";
import { RequireAccess } from "@/components/require-access";
import { SearchBox } from "@/components/search-box";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ApiError, errorMessage } from "@/lib/api";
import { pluralize, truncateMiddle } from "@/lib/format";
import { cn } from "@/lib/utils";

import { useSwarmBoards, type SwarmBoardSummary } from "../api";
import {
  AUTO_REFRESH_INTERVAL_MS,
  boardDisplayLabel,
  SESSION_DB_UNAVAILABLE,
  swarmBoardPath,
} from "../sections/format";
import { EventKindBadge, ItemCountsSummary } from "../sections/SwarmBadges";

export default function SwarmBoardsListPage() {
  return (
    <RequireAccess allowed={(me) => me.nav.swarm_boards}>
      <SwarmBoardsList />
    </RequireAccess>
  );
}

const columns: Column<SwarmBoardSummary>[] = [
  {
    id: "board",
    header: "Board",
    cell: (row) => {
      const label = boardDisplayLabel(row.board, row.slack);
      return (
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <Link
              to={swarmBoardPath(row.board)}
              title={row.board}
              className="font-mono text-xs font-medium text-foreground hover:text-primary hover:underline"
            >
              {truncateMiddle(label.primary, 48)}
            </Link>
            {row.session_status && (
              <Badge variant="outline" className="text-[11px] font-normal text-muted-foreground">
                {row.session_status}
              </Badge>
            )}
          </div>
          {label.secondary && (
            <div className="mt-1 truncate font-mono text-[11px] text-muted-foreground" title={label.secondary}>
              {truncateMiddle(label.secondary, 52)}
            </div>
          )}
        </div>
      );
    },
  },
  {
    id: "items",
    header: "Items",
    className: "min-w-44",
    cell: (row) => (
      <div>
        <ItemCountsSummary counts={row.item_counts} />
        {row.item_counts.total > 0 && (
          <div className="mt-1 text-[11px] text-muted-foreground">
            {pluralize(row.item_counts.total, "item")}
          </div>
        )}
      </div>
    ),
  },
  {
    id: "peers",
    header: "Peers",
    className: "whitespace-nowrap text-xs",
    cell: (row) => {
      const { total, active, parked } = row.peer_counts;
      if (total === 0) return <span className="text-muted-foreground">0 peers</span>;
      const parts: string[] = [];
      if (active > 0) parts.push(`${active} active`);
      if (parked > 0) parts.push(`${parked} parked`);
      return (
        <div>
          <div className="font-medium text-foreground">{pluralize(total, "peer")}</div>
          {parts.length > 0 && <div className="mt-0.5 text-[11px] text-muted-foreground">{parts.join(" · ")}</div>}
        </div>
      );
    },
  },
  {
    id: "latest",
    header: "Latest event",
    cell: (row) =>
      row.last_event ? (
        <div className="min-w-0 max-w-sm">
          <div className="flex flex-wrap items-center gap-1.5">
            <EventKindBadge kind={row.last_event.kind} />
            <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-foreground">
              {row.last_event.item}
            </span>
            <span className="text-xs text-muted-foreground">{row.last_event.author_name}</span>
          </div>
          <p className="mt-1 truncate text-xs text-muted-foreground" title={row.last_event.message}>
            {row.last_event.message || "—"}
          </p>
        </div>
      ) : (
        <span className="text-xs text-muted-foreground">No events yet</span>
      ),
  },
  {
    id: "activity",
    header: "Activity",
    className: "whitespace-nowrap text-xs text-muted-foreground",
    cell: (row) => (
      <div>
        <div className="font-medium text-foreground">{pluralize(row.event_count, "event")}</div>
        <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
          {row.last_event_id > 0 ? `#${row.last_event_id}` : "—"}
          {row.updated_at && (
            <>
              {" · "}
              <LocalTime value={row.updated_at} format="relative" />
            </>
          )}
        </div>
      </div>
    ),
  },
];

function SwarmBoardsList() {
  useDocumentTitle("Swarm Boards");
  const [params] = useSearchParams();
  const q = params.get("q") ?? "";
  const [page, setPage] = usePageParam();
  const [autoRefresh, setAutoRefresh] = useState(true);

  const list = useSwarmBoards({
    page,
    q,
    refetchInterval: autoRefresh ? AUTO_REFRESH_INTERVAL_MS : false,
  });

  const unavailable = list.error instanceof ApiError && list.error.reason === "session_database_unavailable";

  return (
    <>
      <PageHeader
        title="Swarm Boards"
        subtitle="Read-only view of Slack swarm coordination boards, item states, peers, and event timelines."
        actions={
          <>
            <Button
              type="button"
              variant="outline"
              size="sm"
              aria-pressed={autoRefresh}
              onClick={() => setAutoRefresh((current) => !current)}
            >
              {autoRefresh ? <Pause className="size-3.5" aria-hidden="true" /> : <Play className="size-3.5" aria-hidden="true" />}
              {autoRefresh ? "Auto-refresh: 10s" : "Auto-refresh: off"}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={list.isFetching}
              onClick={() => void list.refetch()}
            >
              <RefreshCw className={cn("size-3.5", list.isFetching && "animate-spin")} aria-hidden="true" />
              Refresh
            </Button>
          </>
        }
      />

      <SearchBox
        placeholder="Filter by board key, channel, item, or author…"
        label="Search swarm boards"
      />

      {unavailable && <WarningAlert className="mb-4 px-4 py-3">{SESSION_DB_UNAVAILABLE}</WarningAlert>}

      {list.isError && !unavailable ? (
        <ErrorAlert>Could not load swarm boards: {errorMessage(list.error)}</ErrorAlert>
      ) : (
        <DataTable
          caption="Swarm boards"
          columns={columns}
          rows={unavailable ? [] : list.data?.data}
          loading={list.isLoading}
          rowKey={(row) => row.board}
          empty={
            unavailable
              ? "No swarm boards available."
              : q
                ? "No swarm boards match this search."
                : "No swarm boards yet."
          }
          pagination={
            list.data && !list.isError
              ? { meta: list.data.meta, unit: "board", onPageChange: setPage }
              : undefined
          }
        />
      )}
    </>
  );
}
