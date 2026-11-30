import { describe, expect, it } from 'bun:test'
import { normalizeSlackUserGroupMentions, SlackMentionFilter } from '../src/slack-mentions'

function streamed(text: string, split: (text: string) => string[]): string {
  const filter = new SlackMentionFilter()
  return split(text).map(part => filter.append(part)).join('') + filter.finish()
}

const characters = (text: string) => [...text]

describe('Slack user-group mentions', () => {
  it('rewrites a user group written with user-mention syntax', () => {
    expect(normalizeSlackUserGroupMentions('Hey <@S0BRZ82M9EY>, could someone take a look?'))
      .toBe('Hey <!subteam^S0BRZ82M9EY>, could someone take a look?')
  })

  it('keeps a label on a rewritten user group', () => {
    expect(normalizeSlackUserGroupMentions('<@S0BRZ82M9EY|harness>'))
      .toBe('<!subteam^S0BRZ82M9EY|harness>')
  })

  it('rewrites a bare user-group ID', () => {
    expect(normalizeSlackUserGroupMentions('Hey @S0BRZ82M9EY, please review.'))
      .toBe('Hey <!subteam^S0BRZ82M9EY>, please review.')
    expect(normalizeSlackUserGroupMentions('@S0C22UJFAUA')).toBe('<!subteam^S0C22UJFAUA>')
    expect(normalizeSlackUserGroupMentions('(@S0C22UJFAUA)')).toBe('(<!subteam^S0C22UJFAUA>)')
  })

  it('leaves user mentions unchanged', () => {
    const text = 'Hi <@U0BMTJ9UF0F>, <@W012ABCDEF>, <@U0BN06Y0C7M|thomas.young> and @U0BMTJ9UF0F'
    expect(normalizeSlackUserGroupMentions(text)).toBe(text)
  })

  it('leaves correct user-group mentions unchanged', () => {
    const text = 'Hi <!subteam^S0C22UJFAUA>, and <!subteam^S0BRZ82M9EY|@harness>.'
    expect(normalizeSlackUserGroupMentions(text)).toBe(text)
  })

  it('leaves channel and special mentions unchanged', () => {
    const text = 'See <#C0ADMQPC9BP>, <#C0ADMQPC9BP|composer-dev-team>, <!here>, <!channel>, <!everyone>.'
    expect(normalizeSlackUserGroupMentions(text)).toBe(text)
  })

  it('leaves words, emails, URLs and links alone', () => {
    const text = [
      '@SUPPORT and @Sam and @S12 stay as written.',
      'Mail team@S0BRZ82M9EY.example or visit https://example.com/@S0BRZ82M9EY',
      '<https://example.com/@S0BRZ82M9EY|link>',
      '@S0BRZ82M9EYabc is not an ID.'
    ].join('\n')
    expect(normalizeSlackUserGroupMentions(text)).toBe(text)
  })

  it('leaves code untouched', () => {
    const text = [
      'Use `<@S0BRZ82M9EY>` or ``@S0BRZ82M9EY`` literally.',
      '```',
      'post("<@S0BRZ82M9EY>")',
      '@S0BRZ82M9EY',
      '```',
      'After the fence <@S0BRZ82M9EY>.'
    ].join('\n')
    expect(normalizeSlackUserGroupMentions(text)).toBe(text.replace(
      'After the fence <@S0BRZ82M9EY>.',
      'After the fence <!subteam^S0BRZ82M9EY>.'
    ))
  })

  it('ends an unclosed inline code span at the end of its line', () => {
    expect(normalizeSlackUserGroupMentions('a stray ` tick\n<@S0BRZ82M9EY>'))
      .toBe('a stray ` tick\n<!subteam^S0BRZ82M9EY>')
  })

  it('handles every split of a streamed mention', () => {
    const cases: Array<[string, string]> = [
      ['Hey <@S0BRZ82M9EY|harness>, review?', 'Hey <!subteam^S0BRZ82M9EY|harness>, review?'],
      ['Hey @S0BRZ82M9EY, review?', 'Hey <!subteam^S0BRZ82M9EY>, review?'],
      ['Hi <@U0BMTJ9UF0F> and <!subteam^S0C22UJFAUA>', 'Hi <@U0BMTJ9UF0F> and <!subteam^S0C22UJFAUA>'],
      ['`<@S0BRZ82M9EY>` then <@S0BRZ82M9EY>', '`<@S0BRZ82M9EY>` then <!subteam^S0BRZ82M9EY>'],
      ['```\n<@S0BRZ82M9EY>\n```\n<@S0BRZ82M9EY>', '```\n<@S0BRZ82M9EY>\n```\n<!subteam^S0BRZ82M9EY>']
    ]
    for (const [input, expected] of cases) {
      for (let split = 1; split < input.length; split += 1) {
        expect(streamed(input, text => [text.slice(0, split), text.slice(split)])).toBe(expected)
      }
      expect(streamed(input, characters)).toBe(expected)
    }
  })

  it('emits text that cannot become a mention without waiting', () => {
    const filter = new SlackMentionFilter()
    expect(filter.append('Plain text, <b> and ')).toBe('Plain text, <b> and ')
    expect(filter.append('<@S0BR')).toBe('')
    expect(filter.append('Z82M9EY> ok')).toBe('<!subteam^S0BRZ82M9EY> ok')
    expect(filter.append(' tail <@')).toBe(' tail ')
    expect(filter.finish()).toBe('<@')
  })

  it('flushes a held fragment that never closes', () => {
    const filter = new SlackMentionFilter()
    expect(filter.append('Hey @S0BRZ82M9EY')).toBe('Hey ')
    expect(filter.finish()).toBe('<!subteam^S0BRZ82M9EY>')
    expect(normalizeSlackUserGroupMentions('broken <@S0BRZ82M9EY')).toBe('broken <@S0BRZ82M9EY')
  })
})
