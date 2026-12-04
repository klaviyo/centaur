import { StatusBadge } from "@/components/badges";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

import type { ItemStatus, ItemStatusCounts } from "../api";
import { eventKindTone, itemStatusLabel, itemStatusTone, peerStateTone } from "./format";

const KIND_STYLES: Record<string, string> = {
  success: "border-success/25 bg-success/10 text-success",
  danger: "border-destructive/25 bg-destructive/10 text-destructive",
  warning: "border-warning/25 bg-warning/10 text-warning",
  info: "border-info/25 bg-info/10 text-info",
  brand: "border-primary/25 bg-primary/10 text-primary",
  neutral: "border-border bg-muted text-muted-foreground",
};

export function ItemStatusPill({ status, verified }: { status: ItemStatus; verified?: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <StatusBadge tone={itemStatusTone(status)}>{itemStatusLabel(status)}</StatusBadge>
      {verified && (
        <Badge variant="outline" className="border-success/30 bg-success/10 text-[11px] text-success">
          Verified
        </Badge>
      )}
    </span>
  );
}

export function PeerStatePill({ state }: { state: string }) {
  const label = state.charAt(0).toUpperCase() + state.slice(1);
  return <StatusBadge tone={peerStateTone(state)}>{label}</StatusBadge>;
}

export function EventKindBadge({ kind, className }: { kind: string; className?: string }) {
  const tone = eventKindTone(kind);
  return (
    <Badge
      variant="outline"
      className={cn("rounded-md font-mono text-[11px] font-medium", KIND_STYLES[tone], className)}
    >
      {kind}
    </Badge>
  );
}

export function ItemCountsSummary({ counts }: { counts: ItemStatusCounts }) {
  if (counts.total === 0) {
    return <span className="text-xs text-muted-foreground">No items</span>;
  }
  const buckets: { key: ItemStatus; count: number; label: string }[] = [
    { key: "open", count: counts.open, label: "open" },
    { key: "claimed", count: counts.claimed, label: "claimed" },
    { key: "done", count: counts.done, label: "done" },
    { key: "help", count: counts.help, label: "help" },
    { key: "failed", count: counts.failed, label: "failed" },
  ];
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {buckets
        .filter((bucket) => bucket.count > 0)
        .map((bucket) => (
          <StatusBadge key={bucket.key} tone={itemStatusTone(bucket.key)}>
            {bucket.count} {bucket.label}
          </StatusBadge>
        ))}
    </div>
  );
}
