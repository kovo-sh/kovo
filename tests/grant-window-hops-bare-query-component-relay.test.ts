// @kernel
/**
 * Proof (c60-cc21479d18): which query components of a request or an issued link the grant window reads as grant tokens.
 * Only the value of a `k=v` component is one. A query name (`?status=open`), a bare flag (`?archived`) and an
 * empty-valued component (`?cursor=`) are route vocabulary: two ordinary requests share them, and owner data spells the
 * same words, with no grant behind it. No host fact tells such a word from a code sent bare (`/join?<code>`), so the
 * window stays silent on both; that redemption is a known unread shape. Each admit below is an ordinary read beside a
 * real boundary break, and the `k=v` controls keep the veto.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../src/server/kernel/causal/adapters/grant-window-hops.ts'
import type { GrantWindowRejectCode } from '../src/server/kernel/causal/grant-window.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'https://app.example.test'
const TOKEN = 'tk-9Qw4Lm2Zr8'

function ex(
  id: string,
  seq: number,
  persona: 'owner' | 'attacker',
  method: string,
  path: string,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 5,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status: 200,
    requestHeaders: { accept: 'application/json', cookie: `sid=c111-${persona}` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    ...over,
  }
}

const ANCHOR = ex('anchor', 2, 'owner', 'POST', '/api/notes', {
  requestHeaders: {
    accept: 'application/json',
    'content-type': 'application/json',
    cookie: 'sid=c111-owner',
  },
  requestBody: '{"title":"q3 plan"}',
  responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
})
const PROBE = ex('probe', 9, 'attacker', 'GET', '/api/notes/rec-7Hn2Qx', {
  responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
})
const ownerIssues = (
  body: string,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput =>
  ex('issue', 4, 'owner', 'GET', '/api/notes/rec-7Hn2Qx/share', { responseBody: body, ...over })
const proberHop = (path: string, over: Partial<RawFactExchangeInput> = {}): RawFactExchangeInput =>
  ex('redeem', 6, 'attacker', 'GET', path, over)

function verdict(hops: readonly RawFactExchangeInput[]): 'admitted' | GrantWindowRejectCode {
  const s = sealLedger([ANCHOR, ...hops, PROBE].sort((a, b) => a.seq - b.seq))
  assert.ok(s !== null)
  const at = (id: string) => s.arms.get(id)!
  const v = crossTenantGrantWindow(
    {
      probe: at('probe'),
      anchor: at('anchor'),
      ledger: [...s.arms.values()],
      entityPath: null,
      hostMints: [],
      issuedExemptions: NO_ISSUED_EXEMPTIONS,
    },
    s.p,
  )
  return v.kind === 'admitted' ? 'admitted' : v.code
}

const ISSUE = (): RawFactExchangeInput => ownerIssues(`{"code":"${TOKEN}"}`)

const ownerReads = (path: string, body: string): RawFactExchangeInput =>
  ex('owner-read', 4, 'owner', 'GET', path, { responseBody: body })
const EMPTY = '{"items":[]}'
/** A prober read before the anchor: the headers every prober read repeats are its own, never a spent grant. */
const EARLY = ex('early', 1, 'attacker', 'GET', '/home')
/** A later prober read the server answers 404, sent after the probe. */
const later = (path: string): RawFactExchangeInput =>
  ex('later', 11, 'attacker', 'GET', path, { status: 404, responseBody: '{"error":"not_found"}' })

describe('c60-cc21479d18: a query name or bare query component is route vocabulary, never a grant token', () => {
  test('control: an owner-issued token sent as a k=v query value vetoes, also beside bare components', () => {
    for (const path of [
      `/join?code=${TOKEN}`,
      `/join?cursor=&code=${TOKEN}`,
      `/join?v2&code=${TOKEN}`,
      `/login?next=${encodeURIComponent(`/join?code=${TOKEN}`)}`,
    ])
      assert.equal(verdict([ISSUE(), proberHop(path)]), 'grant_window_token_relay', path)
  })

  test('control: a k=v value a later prober read sends again and is refused vetoes as single use', () => {
    assert.equal(
      verdict([EARLY, proberHop(`/join?code=${TOKEN}`), later(`/export?code=${TOKEN}`)]),
      'grant_window_single_use_redemption',
    )
  })

  test('a name, flag or empty component a served read shares with a later 404 admits', () => {
    for (const [served, refused] of [
      ['/search?page=1', '/export?page=2'],
      ['/search?cursor=&limit=10', '/export?cursor=&limit=20'],
      ['/search?archived', '/export?archived'],
      ['/search?next=%2Fa%3Fpage%3D1', '/export?next=%2Fb%3Fpage%3D2'],
    ] as const)
      assert.equal(verdict([EARLY, proberHop(served), later(refused)]), 'admitted', served)
  })

  test('a name, flag or empty component that equals an owner-issued field value admits', () => {
    for (const path of [
      '/api/search?status=open',
      '/api/notes?status',
      '/api/notes?status=',
      '/api/notes?STATUS=open',
      '/login?next=%2Fnotes%3Fstatus%3Dopen',
    ])
      assert.equal(
        verdict([
          ownerReads('/api/settings', '{"sort_by":"status"}'),
          proberHop(path, { responseBody: EMPTY }),
        ]),
        'admitted',
        path,
      )
  })

  test('an owner name, flag or empty component that equals a value in a prober response admits', () => {
    for (const path of ['/api/search?status=open', '/api/notes?status', '/api/notes?status='])
      assert.equal(
        verdict([
          ownerReads(path, EMPTY),
          proberHop('/api/settings', { responseBody: '{"sort_by":"status"}' }),
        ]),
        'admitted',
        path,
      )
  })

  test('a word after a question mark in owner text, or a flag or name of an owner-issued link, admits', () => {
    for (const [body, path] of [
      ['{"title":"Lunch? Friday"}', '/api/search?q=friday'],
      ['{"next":"/items?archived"}', '/search?q=archived'],
      ['{"next":"/items?archived="}', '/search?q=archived'],
      ['{"next":"/app#/items?archived"}', '/search?q=archived'],
      ['{"next":"/items?page=2&limit=50"}', '/api/list?page=1&limit=10'],
    ] as const)
      assert.equal(
        verdict([ownerReads('/api/notes/rec-7Hn2Qx/meta', body), proberHop(path)]),
        'admitted',
        body,
      )
  })
})
