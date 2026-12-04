import type { StatusTone } from "@/components/badges";

import type { ItemStatus, SlackThreadRef } from "../api";

export const SESSION_DB_UNAVAILABLE =
  "The session database is unavailable, so swarm boards cannot be loaded right now.";

export const AUTO_REFRESH_INTERVAL_MS = 10_000;

export function swarmBoardPath(board: string): string {
  return `/console/swarm_boards/${encodeURIComponent(board)}`;
}

export function boardDisplayLabel(
  board: string,
  slack: SlackThreadRef | null,
): { primary: string; secondary: string | null } {
  if (slack) {
    return {
      primary: `${slack.channel} · ${slack.thread_ts}`,
      secondary: board,
    };
  }
  return { primary: board, secondary: null };
}

export function safeSlackThreadUrl(slack: SlackThreadRef | null): string | null {
  if (!slack) return null;
  const candidate =
    slack.url ||
    (slack.channel && slack.thread_ts
      ? `https://slack.com/archives/${encodeURIComponent(slack.channel)}/p${slack.thread_ts.replace(".", "")}`
      : "");
  if (!candidate) return null;
  try {
    const parsed = new URL(candidate);
    return parsed.protocol === "https:" ? parsed.href : null;
  } catch {
    return null;
  }
}

export function itemStatusTone(status: ItemStatus): StatusTone {
  switch (status) {
    case "done":
      return "success";
    case "claimed":
      return "info";
    case "failed":
      return "danger";
    case "help":
      return "warning";
    case "open":
    default:
      return "neutral";
  }
}

export function itemStatusLabel(status: ItemStatus): string {
  switch (status) {
    case "open":
      return "Open";
    case "claimed":
      return "Claimed";
    case "done":
      return "Done";
    case "failed":
      return "Failed";
    case "help":
      return "Help";
  }
}

export function peerStateTone(state: string): StatusTone {
  switch (state) {
    case "running":
      return "info";
    case "parked":
      return "warning";
    case "completed":
      return "brand";
    case "failed":
      return "danger";
    default:
      return "neutral";
  }
}

export function eventKindTone(kind: string): StatusTone {
  switch (kind) {
    case "DONE":
    case "VERIFIED":
      return "success";
    case "FAIL":
      return "danger";
    case "HELP":
      return "warning";
    case "CLAIM":
    case "START":
    case "FIX":
      return "info";
    case "ADD":
      return "brand";
    default:
      return "neutral";
  }
}

export type TextSegment =
  | { type: "text"; text: string }
  | { type: "link"; href: string; text: string };

const URL_PATTERN = /https?:\/\/[^\s<>]+/gi;
const TRAILING_PUNCTUATION = /[.,;:!?'"`]+$/;

function trimTrailingPunctuation(raw: string): { candidate: string; trailing: string } {
  let candidate = raw;
  let trailing = "";

  while (candidate.length > 0) {
    const punctMatch = candidate.match(TRAILING_PUNCTUATION);
    if (punctMatch) {
      const cut = punctMatch[0];
      candidate = candidate.slice(0, -cut.length);
      trailing = cut + trailing;
      continue;
    }
    const last = candidate[candidate.length - 1];
    if (last === ")" || last === "]" || last === "}") {
      const opener = last === ")" ? "(" : last === "]" ? "[" : "{";
      const opens = candidate.split(opener).length - 1;
      const closes = candidate.split(last).length - 1;
      if (closes > opens) {
        candidate = candidate.slice(0, -1);
        trailing = last + trailing;
        continue;
      }
    }
    break;
  }

  return { candidate, trailing };
}

function safeHttpUrl(candidate: string): string | null {
  try {
    const parsed = new URL(candidate);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.href : null;
  } catch {
    return null;
  }
}

/**
 * Splits plain text into literal text segments and validated http(s) links so
 * URLs in board messages are clickable without parsing raw HTML or allowing
 * unsafe schemes.
 */
export function splitTextWithSafeUrls(text: string): TextSegment[] {
  const segments: TextSegment[] = [];
  const pushText = (value: string) => {
    if (!value) return;
    const prev = segments[segments.length - 1];
    if (prev && prev.type === "text") {
      prev.text += value;
    } else {
      segments.push({ type: "text", text: value });
    }
  };
  let cursor = 0;
  URL_PATTERN.lastIndex = 0;

  let match: RegExpExecArray | null;
  while ((match = URL_PATTERN.exec(text)) !== null) {
    const start = match.index;
    const raw = match[0];
    if (start > cursor) {
      pushText(text.slice(cursor, start));
    }
    const { candidate, trailing } = trimTrailingPunctuation(raw);
    const href = safeHttpUrl(candidate);
    if (href) {
      segments.push({ type: "link", href, text: candidate });
      pushText(trailing);
    } else {
      pushText(raw);
    }
    cursor = start + raw.length;
  }

  if (cursor < text.length) {
    pushText(text.slice(cursor));
  }
  return segments;
}
