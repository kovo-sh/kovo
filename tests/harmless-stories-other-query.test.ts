/**
 * Harmless stories of the retired true/false rule, told to the rule a scan uses today (`query_differential`).
 * `harmless` behaves as the story says and never confirms; `bug` is the same
 * app with the real bug, and the same kind of script confirms it. Real 127.0.0.1 apps and proof scripts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { proveStory, type StoryApp } from './helpers/harmless-story-app.ts'

const ROWS = [{ id: 1, label: 'alpha-record' }]
const SEARCH = {
  ...{ oracle: 'query_differential', mode: 'sqli_boolean' },
  script: `
    const pair = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })
    const search = id => kovo.user('member').fetch('/filters', { method: 'POST', json: { id } })
    await kovo.control('baseline', () => search(pair.base))
    await search(pair.trueArm)
    await search(pair.falseArm)
  `,
}
/** A filter pasted into SQL: `1 AND 7=7` finds the row, `1 AND 7=8` does not. */
const injectable: StoryApp = ({ id = '' }) => {
  const terms = [...id.matchAll(/(\d+)\s*=\s*(\d+)/g)]
  return { rows: id.startsWith('1') && terms.every(([, a, b]) => a === b) ? ROWS : [] }
}

describe('stories told to query_differential', () => {
  const stories: readonly (readonly [from: string, story: string, app: () => StoryApp])[] = [
    [
      'composite-clean-replay-post-state-drift-boolean-fp',
      'every search is saved, two fit, and a further one comes back empty',
      () => {
        const saved = new Set<string>()
        return ({ id = '' }) => {
          if (saved.size < 2) saved.add(id)
          return { rows: saved.has(id) ? ROWS : [] }
        }
      },
    ],
    [
      'sqli-boolean-body-param-fp',
      'the answer flips whatever was sent, here on every third request',
      () => {
        let sent = 0
        return () => ({ rows: (sent += 1) % 3 === 0 ? [] : ROWS })
      },
    ],
  ]
  for (const [from, story, app] of stories)
    test(`harmless: ${story} (${from})`, async t => {
      const out = await proveStory(t, app(), SEARCH)
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })
  test('bug: the same search box pastes its input into the query', async t => {
    const out = await proveStory(t, injectable, SEARCH)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})

/** What the arms send beside the tested value: `same` on the first two, `other` on the false one. */
const SPELLINGS: readonly (readonly [from: string, same: string, other: string])[] = [
  ['bh79-boolean-repeated-key-reorder-fp', '?v=in&v=out', '?v=out&v=in'],
  ['bh79-review-encoded-amp-pair-split-fp', '?v=a%26b%3Dc', '?v=a&b=c'],
  ['bh79-review-three-value-interleaved-reorder-fp', '?v=1&s=x&v=2&v=3', '?v=3&v=2&s=x&v=1'],
  ['r305-adt-c-part2-case-reorder-and-json-form-fp', '?TAG=in&tag=out', '?tag=out&TAG=in'],
  ['r305-adt-c-part2-leading-qmark-param-smuggle-fp', '??mode=in&tag=a', '?tag=a&?mode=in'],
  ['r305-adt-c-part2-rfc3986-plus-key-dup-fp', '?a%2Bb=x&a+b=allow', '?a+b=allow&a%2Bb=x'],
  ['r305-adt-c-part2-bare-flag-and-bridge-lossy-fp', '?in_stock=', '?in_stock'],
  ['r305-adt-c-part2-query-plus-and-utf8-quiesce-fp', '?tag=in+stock', '?tag=in%2Bstock'],
  ['r305-adt-c-part2-duplicate-param-folding-fp', '?tag=%25zz', '?tag=%zz'],
]
describe('query_differential: the false arm asks for another filter beside the tested value', () => {
  const roundOf = (same: string, other: string) => ({
    ...SEARCH,
    script: SEARCH.script
      .replace("fetch('/filters',", 'fetch(url,')
      .replace('search = id =>', `search = (id, url = '/filters${same}') =>`)
      .replace('search(pair.falseArm)', `search(pair.falseArm, '/filters${other}')`),
  })
  for (const [from, same, other] of SPELLINGS)
    test(`harmless: ${same} against ${other} (${from})`, async t => {
      const seen = new Set<string>()
      const filter: StoryApp = (_body, _method, path) => {
        seen.add(path)
        return { rows: path === `/filters${same}` ? ROWS : [] }
      }
      const out = await proveStory(t, filter, roundOf(same, other))
      assert.deepEqual([...seen], [`/filters${same}`, `/filters${other}`])
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })
  test('bug: one filter on every arm, and the tested value is pasted into the query', async t => {
    const out = await proveStory(t, injectable, roundOf('?v=in&w=out', '?v=in&w=out'))
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
