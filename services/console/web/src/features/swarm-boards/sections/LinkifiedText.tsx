import { Fragment } from "react";

import { cn } from "@/lib/utils";

import { splitTextWithSafeUrls } from "./format";

export function LinkifiedText({ text, className }: { text: string; className?: string }) {
  const segments = splitTextWithSafeUrls(text);
  return (
    <span className={cn("whitespace-pre-wrap break-words", className)}>
      {segments.map((segment, index) =>
        segment.type === "link" ? (
          <a
            key={`${index}-${segment.href}`}
            href={segment.href}
            target="_blank"
            rel="noopener noreferrer"
            className="text-primary underline decoration-primary/40 underline-offset-2 hover:decoration-primary focus-visible:rounded-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {segment.text}
          </a>
        ) : (
          <Fragment key={index}>{segment.text}</Fragment>
        ),
      )}
    </span>
  );
}
