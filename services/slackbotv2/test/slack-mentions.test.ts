import { describe, expect, it } from 'bun:test'
import { normalizeSlackUserGroupMentions, SlackMentionFilter } from '../src/slack-mentions'

function streamed(text: string, parts: string[] = [text]): string {
  const filter = new SlackMentionFilter()
  return parts.map(part => filter.append(part)).join('') + filter.finish()
}

function everySplit(text: string): string[][] {
  const splits: string[][] = [[...text]]
  for (let at = 1; at < text.length; at += 1) splits.push([text.slice(0, at), text.slice(at)])
  return splits
}

/** The stream filter gives the same output however the text is chunked. */
function expectStreamed(text: string, expected: string): void {
  for (const parts of everySplit(text)) expect(streamed(text, parts)).toBe(expected)
}

describe('Slack user-group mentions in streamed text', () => {
  it('rewrites a user group written with user-mention syntax', () => {
    expectStreamed('Hey <@S0BRZ82M9EY>, could someone take a look?',
      'Hey <!subteam^S0BRZ82M9EY>, could someone take a look?')
    expectStreamed('<@S0BRZ82M9EY|harness>', '<!subteam^S0BRZ82M9EY|harness>')
  })

  it('leaves user, channel, special and correct user-group mentions unchanged', () => {
    const text = 'Hi <@U0BMTJ9UF0F>, <@W012ABCDEF>, <@U0BN06Y0C7M|thomas.young>, ' +
      '<!subteam^S0C22UJFAUA>, <!subteam^S0BRZ82M9EY|@harness>, <#C0ADMQPC9BP>, ' +
      '<#C0ADMQPC9BP|composer-dev-team>, <!here>, <!channel>, <!everyone>.'
    expectStreamed(text, text)
  })

  it('leaves bare IDs, escaped text and links as written', () => {
    const text = 'Hey @S0BRZ82M9EY and cc:@S0C22UJFAUA, &lt;@S0BRZ82M9EY&gt;, ' +
      '<https://example.com|Hey @S0BRZ82M9EY>, https://example.com/?q=(@S0BRZ82M9EY)'
    expectStreamed(text, text)
  })

  it('leaves inline code and fenced code untouched', () => {
    const text = [
      'Use `<@S0BRZ82M9EY>` or ``<@S0BRZ82M9EY>`` literally, then <@S0BRZ82M9EY>.',
      '```',
      '<@S0BRZ82M9EY>',
      '```',
      '~~~',
      '<@S0BRZ82M9EY>',
      '~~~',
      'after <@S0BRZ82M9EY>'
    ].join('\n')
    expectStreamed(text, text
      .replace('then <@S0BRZ82M9EY>.', 'then <!subteam^S0BRZ82M9EY>.')
      .replace('after <@S0BRZ82M9EY>', 'after <!subteam^S0BRZ82M9EY>'))
  })

  it('keeps a longer fence open across a shorter inner fence', () => {
    const text = '````\n```\n<@S0BRZ82M9EY>\n```\n````\nafter <@S0BRZ82M9EY>'
    expectStreamed(text, text.replace('after <@S0BRZ82M9EY>', 'after <!subteam^S0BRZ82M9EY>'))
  })

  it('closes a fence only on a bare marker line', () => {
    const text = '```\n``` not a close\n<@S0BRZ82M9EY>\n   ```\nafter <@S0BRZ82M9EY>'
    expectStreamed(text, text.replace('after <@S0BRZ82M9EY>', 'after <!subteam^S0BRZ82M9EY>'))
  })

  it('does not open a fence whose backtick info string contains a backtick', () => {
    expectStreamed('```a`b\n<@S0BRZ82M9EY>', '```a`b\n<!subteam^S0BRZ82M9EY>')
  })

  it('treats a backtick after an odd number of backslashes as literal', () => {
    expectStreamed('a \\` tick then <@S0BRZ82M9EY>', 'a \\` tick then <!subteam^S0BRZ82M9EY>')
    expectStreamed('a \\\\` code <@S0BRZ82M9EY>` then <@S0BRZ82M9EY>',
      'a \\\\` code <@S0BRZ82M9EY>` then <!subteam^S0BRZ82M9EY>')
    expectStreamed('a \\\\\\` tick then <@S0BRZ82M9EY>', 'a \\\\\\` tick then <!subteam^S0BRZ82M9EY>')
  })

  it('ends an open code span at the newline', () => {
    expectStreamed('a stray ` tick\n<@S0BRZ82M9EY>', 'a stray ` tick\n<!subteam^S0BRZ82M9EY>')
  })

  it('treats a fence inside a block quote as code, and rewrites quoted prose', () => {
    const text = '> Hey <@S0BRZ82M9EY>\n> ```\n> <@S0BRZ82M9EY>\n> ```\n>> after <@S0BRZ82M9EY>'
    expectStreamed(text, text
      .replace('> Hey <@S0BRZ82M9EY>', '> Hey <!subteam^S0BRZ82M9EY>')
      .replace('>> after <@S0BRZ82M9EY>', '>> after <!subteam^S0BRZ82M9EY>'))
  })

  it('leaves the inside of another Slack token alone', () => {
    const text = '<https://example.com|Hey <@S0BRZ82M9EY>> then <https://example.com|link> <@S0BRZ82M9EY>'
    expectStreamed(text, text.replace('link> <@S0BRZ82M9EY>', 'link> <!subteam^S0BRZ82M9EY>'))
  })

  it('rewrites only group-shaped IDs, as the SDK patch recognizes them', () => {
    const text = '<@SUPPORT>, <@S12> and <@S1234567> stay; <@S12345678> changes.'
    expectStreamed(text, text.replace('<@S12345678>', '<!subteam^S12345678>'))
  })

  it('counts nested Slack tokens', () => {
    const text = '<https://example.com|<@U0BMTJ9UF0F> and <@S0BRZ82M9EY>> then <@S0BRZ82M9EY>'
    expectStreamed(text, text.replace('> then <@S0BRZ82M9EY>', '> then <!subteam^S0BRZ82M9EY>'))
  })

  it('treats a < that does not open a Slack token as text', () => {
    expectStreamed('1 < 2, ask <@S0BRZ82M9EY>', '1 < 2, ask <!subteam^S0BRZ82M9EY>')
    expectStreamed('takes <5 min, cc <@S0BRZ82M9EY>', 'takes <5 min, cc <!subteam^S0BRZ82M9EY>')
    expectStreamed('a <b> c <@S0BRZ82M9EY>', 'a <b> c <!subteam^S0BRZ82M9EY>')
  })

  it('keeps backticks inside a Slack token out of the code state', () => {
    const text = '<https://example.com|a ` label> Ask <@S0BRZ82M9EY>'
    expectStreamed(text, text.replace('Ask <@S0BRZ82M9EY>', 'Ask <!subteam^S0BRZ82M9EY>'))
  })

  it('ends a quoted fence with its block quote', () => {
    const text = '> ```\n> <@S0BRZ82M9EY>\n\nAsk <@S0BRZ82M9EY>'
    expectStreamed(text, text.replace('Ask <@S0BRZ82M9EY>', 'Ask <!subteam^S0BRZ82M9EY>'))
    const nested = '>> ```\n>> <@S0BRZ82M9EY>\n> back in the outer quote <@S0BRZ82M9EY>'
    expectStreamed(nested, nested.replace('quote <@S0BRZ82M9EY>', 'quote <!subteam^S0BRZ82M9EY>'))
  })

  it('does not close an unquoted fence on a quoted marker line', () => {
    const text = '```markdown\n> ```\n<@S0BRZ82M9EY>\n```\nafter <@S0BRZ82M9EY>'
    expectStreamed(text, text.replace('after <@S0BRZ82M9EY>', 'after <!subteam^S0BRZ82M9EY>'))
  })

  it('caps a token opener at the same length whole or split', () => {
    const long = `<${'h'.repeat(255)}:x|<@S0BRZ82M9EY>> <@S0BRZ82M9EY>`
    expect(streamed(long)).toBe(streamed(long, [...long]))
    const short = `<${'h'.repeat(20)}:x|<@S0BRZ82M9EY>> <@S0BRZ82M9EY>`
    expectStreamed(short, short.replace('> <@S0BRZ82M9EY>', '> <!subteam^S0BRZ82M9EY>'))
  })

  it('leaves a token escaped by an odd number of backslashes', () => {
    expectStreamed('Write \\<@S0BRZ82M9EY> literally, ask <@S0BRZ82M9EY>',
      'Write \\<@S0BRZ82M9EY> literally, ask <!subteam^S0BRZ82M9EY>')
    expectStreamed('odd \\\\\\<@S0BRZ82M9EY>', 'odd \\\\\\<@S0BRZ82M9EY>')
    expectStreamed('even \\\\<@S0BRZ82M9EY>', 'even \\\\<!subteam^S0BRZ82M9EY>')
  })

  it('still counts an escaped token for nesting and code state', () => {
    const nested = '<https://example.com|show \\<@U012345678\\> and <@S012345678>> then <@S087654321>'
    expectStreamed(nested, nested.replace('then <@S087654321>', 'then <!subteam^S087654321>'))
    const label = '\\<https://a.com|`x> <@S0BRZ82M9EY>'
    expectStreamed(label, label.replace('> <@S0BRZ82M9EY>', '> <!subteam^S0BRZ82M9EY>'))
  })

  it('leaves an HTML-escaped explicit token as written', () => {
    expectStreamed('Write &lt;@S0BRZ82M9EY&gt; literally', 'Write &lt;@S0BRZ82M9EY&gt; literally')
  })

  it('emits backtick and tilde runs immediately, however long', () => {
    const filter = new SlackMentionFilter()
    for (let index = 0; index < 1000; index += 1) expect(filter.append('`')).toBe('`')
    for (let index = 0; index < 1000; index += 1) expect(filter.append('~')).toBe('~')
    expect(filter.finish()).toBe('')
  })

  it('holds back only a possible user-group token, and at most MAX_TOKEN characters', () => {
    const filter = new SlackMentionFilter()
    expect(filter.append('Plain text, <b> and ')).toBe('Plain text, <b> and ')
    expect(filter.append('<@S0BR')).toBe('')
    expect(filter.append('Z82M9EY> ok <@U0B')).toBe('<!subteam^S0BRZ82M9EY> ok <@U0B')
    expect(filter.append('MTJ9UF0F> tail <@')).toBe('MTJ9UF0F> tail ')
    expect(filter.finish()).toBe('<@')

    const long = `<@S0BRZ82M9EY|${'x'.repeat(300)}>`
    expect(streamed(long)).toBe(long)
    expect(streamed(long, [...long])).toBe(long)
    const held = new SlackMentionFilter()
    expect(held.append(long.slice(0, 255))).toBe('')
    expect(held.append(long.slice(255, 256))).toBe(long.slice(0, 256))
  })

  it('converts a token at the length limit however it is chunked', () => {
    const label = 'x'.repeat(256 - '<@S0BRZ82M9EY|>'.length)
    const token = `<@S0BRZ82M9EY|${label}>`
    expect(token.length).toBe(256)
    expectStreamed(token, `<!subteam^S0BRZ82M9EY|${label}>`)
  })

  it('flushes an unfinished token at completion', () => {
    expect(streamed('broken <@S0BRZ82M9EY')).toBe('broken <@S0BRZ82M9EY')
  })
})

describe('Slack user-group mentions in posted text', () => {
  it('rewrites explicit tokens and leaves bare IDs to the SDK', () => {
    expect(normalizeSlackUserGroupMentions('Hey <@S0BRZ82M9EY> and @S0C22UJFAUA.'))
      .toBe('Hey <!subteam^S0BRZ82M9EY> and @S0C22UJFAUA.')
  })

  it('leaves user, channel, special and correct user-group mentions unchanged', () => {
    const text = 'Hi <@U0BMTJ9UF0F>, @U0BMTJ9UF0F, <@W012ABCDEF>, <!subteam^S0C22UJFAUA>, ' +
      '&lt;<!subteam^S0BRZ82M9EY>, <!subteam^S0BRZ82M9EY|@harness>, <#C0ADMQPC9BP>, <!here>, <!channel>, <!everyone>.'
    expect(normalizeSlackUserGroupMentions(text)).toBe(text)
  })

  it('is idempotent', () => {
    const once = normalizeSlackUserGroupMentions('Hey <@S0BRZ82M9EY> and &lt;<@S0C22UJFAUA>&gt;')
    expect(once).toBe('Hey <!subteam^S0BRZ82M9EY> and &lt;<!subteam^S0C22UJFAUA>&gt;')
    expect(normalizeSlackUserGroupMentions(once)).toBe(once)
  })
})
