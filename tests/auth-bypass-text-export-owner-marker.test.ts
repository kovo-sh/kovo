// @kernel
/**
 * recall-85362e3304: an exported text was read as single id-alphabet tokens, so an owner's phrase or e-mail address never
 * matched. A text now serves a value its owner (or the probe) wrote when it holds it verbatim, bounded on both sides.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  as,
  control,
  JSON_TYPE,
  judge,
  ownerRead,
  probe,
  seed,
  UNPROVEN,
  type Hop,
  type Over,
} from './helpers/auth-bypass-round.ts'

const CSV = { 'content-type': 'text/csv' }
const csv = (cell: string, over: Over = {}): Over => ({
  ...{ responseHeaders: CSV, responseBody: `id,title,state\n17,${cell},open\n`, ...over },
})
/** The owner wrote `value`; the owner's read and the probe are both served `own` and `leak`. */
const run = (value: string, own: Over, leak: Over = own): string =>
  judge([
    seed({ requestBody: JSON.stringify({ title: value }) }),
    ownerRead(own),
    control(),
    probe(leak),
  ])

describe('owner_read on a text export', () => {
  test('TP: a phrase, an e-mail address and a plain id the owner wrote', () => {
    for (const value of [
      'Renewal terms for acct-7f3a91',
      'qa-7f3a91@tenant-a.example',
      'rec-x-12a34',
    ])
      assert.equal(run(value, csv(value)), 'confirmed', value)
  })
  test('TP: the owner read JSON, the probe was served the same value as text', () => {
    const value = 'Renewal terms for acct-7f3a91'
    const json = { responseBody: JSON.stringify({ title: value }) }
    assert.equal(run(value, json, csv(value)), 'confirmed')
  })
  test('FP: a build id on both exports that no owner wrote', () => {
    const page = csv('web-4c81f0aa29d7')
    assert.equal(run('Renewal terms for acct-7f3a91', page), UNPROVEN)
  })
  test('FP: a longer id that starts or ends with the owner’s', () => {
    for (const cell of ['rec-x-12a3456', 'a-rec-x-12a34', 'rec-x-12a34.b', 'rec-x-12a34:7'])
      assert.equal(run('rec-x-12a34', csv(cell)), UNPROVEN, cell)
    assert.equal(
      run('rec-x-12a34', csv('rec-x-12a3456 rec-x-12a34')),
      'confirmed',
      'a later whole one counts',
    )
  })
  test('FP: a JSON leaf that only contains the value is another value', () => {
    const inside = { responseBody: JSON.stringify({ title: 'about rec-x-12a34 and more' }) }
    assert.equal(run('rec-x-12a34', inside), UNPROVEN)
  })
  test('FP: a cut text, or a JSON body that repeats a key, has no whole reading', () => {
    const value = 'Renewal terms for acct-7f3a91'
    const cut = csv(value, { responseHeaders: { ...CSV, 'x-kovo-truncated': '1' } })
    const twice = { responseBody: `{"title":"${value}","title":"${value}"}` }
    for (const unread of [cut, twice]) {
      assert.notEqual(run(value, unread, csv(value)), 'confirmed')
      assert.notEqual(run(value, csv(value), unread), 'confirmed')
    }
  })
})

describe('a public answer that spells the value with escapes still shows it', () => {
  const value = 'Términos "R&D" acct-7f3a91c2'
  const page = (responseBody: string): string => {
    const open: Hop = { exchangeId: 'open', pathAndQuery: '/fixture-a/about', responseBody }
    const json = { responseBody: JSON.stringify({ title: value }) }
    const wrote = seed({ requestBody: JSON.stringify({ title: value }) })
    return judge([wrote, ownerRead(json), open, control(), probe(json)])
  }
  test('FP: JSON escapes, HTML character references and CSV quotes', () => {
    for (const shown of [
      JSON.stringify({ title: value }),
      JSON.stringify({ title: value }).replace('é', '\\u00e9'),
      '<p>Términos &quot;R&amp;D&quot; acct-7f3a91c2</p>',
      'id,title\n17,"Términos ""R&D"" acct-7f3a91c2"\n',
    ])
      assert.equal(page(shown), UNPROVEN, shown)
  })
  test('TP twin: a public page with another value in the same spellings confirms', () => {
    assert.equal(page('{"title":"T\\u00e9rminos \\"R&D\\" acct-other"}'), 'confirmed')
  })
})

describe('state_delta on a plain-text readback', () => {
  const VALUE = 'Closed for audit 52c9d0e1'
  const TEXT = { 'content-type': 'text/plain' }
  const write = (over: Over): Over => ({
    ...{ method: 'POST', pathAndQuery: '/fixture-a/banner' },
    ...{ requestBody: JSON.stringify({ text: VALUE }), responseBody: '{"ok":true}', ...over },
  })
  const read = (exchangeId: string, shown: string, over: Over = {}): Hop => ({
    ...{ exchangeId, pathAndQuery: '/fixture-a/banner', ...as('owner-a') },
    ...{ responseHeaders: TEXT, responseBody: `Banner: ${shown}\n`, ...over },
  })
  const denied = control(
    write({ requestHeaders: JSON_TYPE, status: 401, responseBody: '{"error":"no"}' }),
  )
  const crossed = probe(
    write({ requestHeaders: { ...JSON_TYPE, 'x-forwarded-user': 'qa-reviewer' } }),
  )
  test('TP: absent before and verbatim after', () => {
    assert.equal(judge([read('r1', 'welcome'), denied, crossed, read('r2', VALUE)]), 'confirmed')
  })
  test('FP: already there, spelled with an escape in the first read alone', () => {
    const escaped = JSON.stringify({ text: VALUE }).replace('C', '\\u0043')
    const before = read('r1', '', { responseHeaders: JSON_TYPE, responseBody: escaped })
    assert.equal(judge([before, denied, crossed, read('r2', VALUE)]), UNPROVEN)
  })
  test('FP: already there, only a longer value, or a cut read on either side', () => {
    const cut = { responseHeaders: { ...TEXT, 'x-kovo-truncated': '1' } }
    for (const [before, after] of [
      [read('r1', VALUE), read('r2', VALUE)],
      [read('r1', 'welcome'), read('r2', `${VALUE}ff`)],
      [read('r1', 'welcome', cut), read('r2', VALUE)],
      [read('r1', 'welcome'), read('r2', VALUE, cut)],
    ] as const)
      assert.equal(judge([before, denied, crossed, after]), UNPROVEN)
  })
})
