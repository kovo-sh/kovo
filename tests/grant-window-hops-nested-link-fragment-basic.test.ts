// @kernel
/**
 * Post-merge R3-05 fix-forward (`kernel-r305-fix-p0-kernel-r3-012cfca40921-p0-198776afdf` / `-decb27c1bb` /
 * `-af7b324b6a`): every component a decoder reads out of an issued link, and every credential reading a server decodes,
 * stays a `grant_window_token_relay` candidate.
 *
 * 1. A link nested in a link's query value (`/login?next=%2Finvite%2F<token>`) adds its own segments and query values.
 * 2. A link's fragment never glues onto its last segment or query value (`/invite/<token>#join`), and a client-routed
 *    fragment (`#/invite/<token>`) is a link of its own.
 * 3. An unattested Basic credential relays its RFC 7617 user-id and password (an API key presented as either half).
 * Each FP ledger admitted before the fix; each clean twin still admits.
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

const ANCHOR = ex('anchor', 1, 'owner', 'POST', '/api/notes', {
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
  const s = sealLedger([ANCHOR, ...hops, PROBE])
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

/** A login link whose `next` parameter percent-encodes the invite link (itself carrying an encoded query). */
const nested = (token: string): string =>
  `${ORIGIN}/login?next=${encodeURIComponent(`/invite/${token}?src=${encodeURIComponent('/r')}`)}`

describe('p0-198776afdf: a link nested in a link query value relays its token', () => {
  test('JSON leaf: a login link whose next parameter encodes the invite path vetoes', () => {
    const owner = ownerIssues(JSON.stringify({ url: nested(TOKEN) }))
    assert.equal(
      verdict([owner, proberHop(`/api/invites/${TOKEN}/accept`)]),
      'grant_window_token_relay',
    )
  })

  test('Location target: a nested invite link on a served owner read, redeemed by the prober, vetoes', () => {
    // Served (not redirected): a redirected owner read is already `grant_window_redirect_read`.
    const owner = ownerIssues('', { responseHeaders: { location: nested(TOKEN) } })
    assert.equal(
      verdict([owner, proberHop(`/api/invites/${TOKEN}/accept`)]),
      'grant_window_token_relay',
    )
  })

  test('request target: the prober sends an owner-issued bare token inside a nested link', () => {
    const hop = proberHop(`/api/go?next=${encodeURIComponent(`/invite/${TOKEN}`)}`)
    assert.equal(verdict([ownerIssues(`{"code":"${TOKEN}"}`), hop]), 'grant_window_token_relay')
  })

  test('clean twin: the prober redeems a token no nested owner link carries', () => {
    const owner = ownerIssues(JSON.stringify({ url: nested(TOKEN) }))
    assert.equal(verdict([owner, proberHop('/api/invites/tk-other-1/accept')]), 'admitted')
  })
})

describe('p0-decb27c1bb: a link fragment never hides the token-bearing component', () => {
  test('a fragment glued onto the last path segment vetoes', () => {
    const owner = ownerIssues(`{"link":"/invite/${TOKEN}#join"}`)
    assert.equal(
      verdict([owner, proberHop(`/api/invites/${TOKEN}/accept`)]),
      'grant_window_token_relay',
    )
  })

  test('a fragment glued onto a query value vetoes', () => {
    const owner = ownerIssues(`{"url":"${ORIGIN}/welcome?code=4821#tour"}`)
    assert.equal(verdict([owner, proberHop('/api/redeem?code=4821')]), 'grant_window_token_relay')
  })

  test('a client-routed fragment parameter relays its token', () => {
    const owner = ownerIssues(`{"url":"${ORIGIN}/app#invite=${TOKEN}"}`)
    assert.equal(
      verdict([owner, proberHop(`/api/invites/${TOKEN}/accept`)]),
      'grant_window_token_relay',
    )
  })

  test('clean twin: a fragment link whose token the prober never sends admits', () => {
    const owner = ownerIssues(`{"link":"/invite/${TOKEN}#join"}`)
    assert.equal(verdict([owner, proberHop('/api/invites/tk-other-1/accept')]), 'admitted')
  })
})

describe('p0-af7b324b6a: an unattested Basic credential relays its user-id and password', () => {
  const basic = (pair: string): Partial<RawFactExchangeInput> => ({
    requestHeaders: { accept: 'application/json', authorization: `Basic ${btoa(pair)}` },
  })
  const KEY_BODY = `{"apiKey":"${TOKEN}"}`

  test('an owner-issued key as the Basic password vetoes', () => {
    const hop = proberHop('/api/inbox', basic(`api:${TOKEN}`))
    assert.equal(verdict([ownerIssues(KEY_BODY), hop]), 'grant_window_token_relay')
  })

  test('an owner-issued key as the Basic user-id vetoes', () => {
    const hop = proberHop('/api/inbox', basic(`${TOKEN}:`))
    assert.equal(verdict([ownerIssues(KEY_BODY), hop]), 'grant_window_token_relay')
  })

  test('clean twin: a Basic credential carrying no owner-issued value admits', () => {
    const hop = proberHop('/api/inbox', basic('api:tk-unrelated-0'))
    assert.equal(verdict([ownerIssues(KEY_BODY), hop]), 'admitted')
  })
})
