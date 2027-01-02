// @kernel
/**
 * Proof (P1 candidate 1, `linkComponents` fail-open): a grant token sent back as a bare query component (`/join?<code>`)
 * or as a query name (`/join?<code>=1`) is a `grant_window_token_relay` candidate exactly as `/join?code=<code>` is.
 * `linkComponents` read only `k=v` values, so the bare-component redemption was admitted. Clean twins admit, and an
 * issued link's own query names never veto a probe that repeats them.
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

describe('P1 candidate 1: a bare query component relays an owner-issued grant token', () => {
  test('control: the token as a k=v query value vetoes', () => {
    assert.equal(verdict([ISSUE(), proberHop(`/join?code=${TOKEN}`)]), 'grant_window_token_relay')
  })

  test('the token as the whole bare query component vetoes', () => {
    assert.equal(verdict([ISSUE(), proberHop(`/join?${TOKEN}`)]), 'grant_window_token_relay')
  })

  test('the token as a query name vetoes', () => {
    assert.equal(verdict([ISSUE(), proberHop(`/join?${TOKEN}=1`)]), 'grant_window_token_relay')
  })

  test('clean twin: a bare query component carrying no owner-issued value admits', () => {
    assert.equal(verdict([ISSUE(), proberHop('/join?tk-other-1')]), 'admitted')
  })

  test('the token with an empty value, encoded, nested or beside other components vetoes', () => {
    for (const path of [
      `/join?${TOKEN}=`,
      `/join?${TOKEN.replace('-', '%2D')}`,
      `/join?v=2&${TOKEN}`,
      `/login?next=${encodeURIComponent(`/join?${TOKEN}`)}`,
      `/login?next=${encodeURIComponent(`/join?${TOKEN}=1`)}`,
      `/login?next=${encodeURIComponent(`/app#${TOKEN}=1`)}`,
    ])
      assert.equal(verdict([ISSUE(), proberHop(path)]), 'grant_window_token_relay', path)
  })

  test('an issued link that carries the token as a bare component vetoes its redemption', () => {
    for (const link of [`/accept?${TOKEN}`, `/login?/accept?${TOKEN}`, `/login?/accept/${TOKEN}?v`])
      for (const path of [`/join?${TOKEN}`, `/join?code=${TOKEN}`, `/join/${TOKEN}`]) {
        const issue = ownerIssues(`{"url":"https://app.example.test${link}"}`)
        assert.equal(verdict([issue, proberHop(path)]), 'grant_window_token_relay', link + path)
      }
  })

  test('a bare component sent before the anchor never exempts the token', () => {
    const early = ex('early', 1, 'attacker', 'GET', `/seen?${TOKEN}`)
    assert.equal(
      verdict([early, ISSUE(), proberHop(`/join?code=${TOKEN}`)]),
      'grant_window_token_relay',
    )
  })

  test('TP twin: a prober read that repeats the query names of an issued link still admits', () => {
    const issue = ownerIssues('{"next":"/items?page=2&limit=50"}')
    assert.equal(verdict([issue, proberHop('/api/list?page=1&limit=10')]), 'admitted')
  })
})
