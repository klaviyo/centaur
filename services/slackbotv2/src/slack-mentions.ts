/**
 * Slack resolves a user-group mention only as `<!subteam^S…>`. Agents
 * sometimes write a group ID (always `S…`) with user-mention syntax, `<@S…>`,
 * or bare, `@S…` (which the Chat SDK then links as `<@S…>`), and Slack shows
 * the raw ID instead of notifying the group. This rewrites both forms in
 * outgoing text to `<!subteam^S…>`. User (`U…`/`W…`), channel and special
 * mentions are left alone, as is anything inside inline code or a fenced code
 * block.
 *
 * Streaming-safe like CitationTextFilter: a token split across chunks is held
 * back until it can be decided.
 */

// The longest stretch held back while waiting for a possible mention to end.
const MAX_PENDING = 256
const USER_GROUP_MENTION = /^<@(S[A-Z0-9]+)(\|[^<>\n]*)?>/
const PARTIAL_USER_GROUP_MENTION = /^<(?:@(?:S[A-Z0-9]*(?:\|[^<>\n]*)?)?)?$/
const BARE_USER_GROUP = /^@(S[A-Z0-9]{6,})(?![A-Za-z0-9_])/
const PARTIAL_BARE_USER_GROUP = /^@(?:S[A-Z0-9]*)?$/
// A bare `@` starts a mention only at the start, after whitespace, or after
// opening punctuation, never inside a word, an email address, or a URL.
const BEFORE_BARE_MENTION = /^$|[\s([{"'*_~>,;]/

export class SlackMentionFilter {
  private pending = ''
  /** The last character already emitted, for the boundary before a bare `@`. */
  private last = ''
  private fenced = false
  /** Length of the backtick run that opened the current inline code span. */
  private inlineRun = 0

  append(text: string): string {
    return this.consume(this.pending + text, false)
  }

  finish(): string {
    return this.consume(this.pending, true)
  }

  private consume(text: string, final: boolean): string {
    this.pending = ''
    let output = ''
    let offset = 0
    const hold = (at: number): string => {
      this.pending = text.slice(at)
      this.remember(text, at)
      return output
    }
    while (offset < text.length) {
      const character = text[offset]!
      if (character === '`') {
        let run = 1
        while (text[offset + run] === '`') run += 1
        if (!final && offset + run === text.length) return hold(offset)
        if (run >= 3 && this.inlineRun === 0) this.fenced = !this.fenced
        else if (!this.fenced && this.inlineRun === 0) this.inlineRun = run
        else if (!this.fenced && run === this.inlineRun) this.inlineRun = 0
        output += text.slice(offset, offset + run)
        offset += run
        continue
      }
      if (character === '\n') this.inlineRun = 0
      if (this.fenced || this.inlineRun > 0 || (character !== '<' && character !== '@')) {
        output += character
        offset += 1
        continue
      }
      const rest = text.slice(offset)
      if (character === '<') {
        const match = USER_GROUP_MENTION.exec(rest)
        if (match) {
          output += `<!subteam^${match[1]}${match[2] ?? ''}>`
          offset += match[0].length
          continue
        }
        if (!final && rest.length <= MAX_PENDING && PARTIAL_USER_GROUP_MENTION.test(rest)) {
          return hold(offset)
        }
      } else if (BEFORE_BARE_MENTION.test(offset > 0 ? text[offset - 1]! : this.last)) {
        if (!final && rest.length <= MAX_PENDING && PARTIAL_BARE_USER_GROUP.test(rest)) {
          return hold(offset)
        }
        const match = BARE_USER_GROUP.exec(rest)
        // A digit separates a group ID from an all-caps word such as @SUPPORT.
        if (match && /\d/.test(match[1]!)) {
          output += `<!subteam^${match[1]}>`
          offset += match[0].length
          continue
        }
      }
      output += character
      offset += 1
    }
    this.remember(text, text.length)
    return output
  }

  private remember(text: string, end: number): void {
    if (end > 0) this.last = text[end - 1]!
  }
}

/** Rewrites user-group IDs written as user mentions in complete text. */
export function normalizeSlackUserGroupMentions(text: string): string {
  const filter = new SlackMentionFilter()
  return filter.append(text) + filter.finish()
}
