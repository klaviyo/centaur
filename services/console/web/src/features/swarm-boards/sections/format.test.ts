import { describe, expect, it } from "vitest";

import { boardDisplayLabel, safeSlackThreadUrl, splitTextWithSafeUrls, swarmBoardPath } from "./format";

describe("swarm board format helpers", () => {
  it("formats Slack and non-Slack board labels cleanly", () => {
    const slack = {
      channel: "C0123",
      thread_ts: "1796123456.123456",
      url: "https://slack.com/archives/C0123/p1796123456123456",
    };
    expect(boardDisplayLabel("slack:C0123:1796123456.123456", slack)).toEqual({
      primary: "C0123 · 1796123456.123456",
      secondary: "slack:C0123:1796123456.123456",
    });
    expect(safeSlackThreadUrl(slack)).toBe("https://slack.com/archives/C0123/p1796123456123456");
    expect(safeSlackThreadUrl({ ...slack, url: "javascript:alert(1)" })).toBeNull();
    expect(boardDisplayLabel("custom:board-1", null)).toEqual({
      primary: "custom:board-1",
      secondary: null,
    });
  });

  it("percent-encodes colons in board route paths", () => {
    expect(swarmBoardPath("slack:C0123:1796.000001")).toBe("/console/swarm_boards/slack%3AC0123%3A1796.000001");
  });

  it("linkifies http(s) URLs with clean punctuation trimming and ignores unsafe schemes", () => {
    expect(
      splitTextWithSafeUrls(
        "Opened PR (https://github.com/org/repo/pull/101), see https://en.wikipedia.org/wiki/Swarm_(computing) and javascript:alert(1).",
      ),
    ).toEqual([
      { type: "text", text: "Opened PR (" },
      { type: "link", href: "https://github.com/org/repo/pull/101", text: "https://github.com/org/repo/pull/101" },
      { type: "text", text: "), see " },
      {
        type: "link",
        href: "https://en.wikipedia.org/wiki/Swarm_(computing)",
        text: "https://en.wikipedia.org/wiki/Swarm_(computing)",
      },
      { type: "text", text: " and javascript:alert(1)." },
    ]);
  });
});
