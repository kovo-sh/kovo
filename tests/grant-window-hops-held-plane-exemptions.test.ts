// @kernel
/**
 * Post-merge R3-05 fix-forward (`kernel-r305-fix-p0-kernel-r3-b675c75f6a34-p0-0d8a796cfa` / `-778fb3c207`): the
 * speculative request readings (nested-link closure, fragment cuts, base64 / RFC 7617 halves) are relay candidates
 * only. The two grant-window exemptions read only the values a prober request literally held on the wire: the link
 * rule's echo and the persona-static set.
 *
 * 1. Link-rule echo: a served pre-anchor prober identity read that spells its handle only inside a percent-encoded nested
 *    link gets the handle back. The owner's anchor names the handle, so the handle is volunteered: `unattested_link`.
 * 2. Persona-static: a pre-anchor prober hop spells an owner's in-window invite code only inside a nested link or as a
 *    Basic credential half. It never held the code, so the in-window redemption still vetoes `token_relay`.
 * Each FP ledger admitted on the pre-fix adapter; each clean twin (the value held whole) still admits.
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
const CODE = 'tk-9Qw4Lm2Zr8'
const HANDLE = 'u-5Kq8Wd2Hn7'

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

const anchor = (body: string): RawFactExchangeInput =>
  ex('anchor', 1, 'owner', 'POST', '/api/notes', {
    requestHeaders: {
      accept: 'application/json',
      'content-type': 'application/json',
      cookie: 'sid=c111-owner',
    },
    requestBody: '{"title":"q3 plan"}',
    responseBody: body,
  })
const PLAIN_ANCHOR = anchor('{"id":"rec-7Hn2Qx","title":"q3 plan"}')
const PROBE = ex('probe', 9, 'attacker', 'GET', '/api/notes/rec-7Hn2Qx', {
  responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
})
/** A prober hop surely completed before the anchor was sent. */
const preAnchor = (
  path: string,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput => ({
  ...ex('pre', 0, 'attacker', 'GET', path, over),
  sentOrder: 1,
  doneOrder: 2,
})

function verdict(
  head: RawFactExchangeInput,
  hops: readonly RawFactExchangeInput[],
): 'admitted' | GrantWindowRejectCode {
  const s = sealLedger([
    ...hops.filter(h => h.seq === 0),
    head,
    ...hops.filter(h => h.seq !== 0),
    PROBE,
  ])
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

describe('p0-0d8a796cfa: the link-rule echo reads only values the prober held whole', () => {
  // The owner's anchor names the prober's handle as a collaborator.
  const NAMED = anchor(`{"id":"rec-7Hn2Qx","collaborators":["${HANDLE}"]}`)
  const identity = (path: string): RawFactExchangeInput =>
    preAnchor(path, { responseBody: `{"handle":"${HANDLE}"}` })

  test('a handle spelled only inside a percent-encoded nested link is volunteered', () => {
    const hop = identity(`/api/me?next=${encodeURIComponent(`/users/${HANDLE}`)}`)
    assert.equal(verdict(NAMED, [hop]), 'grant_window_unattested_link')
  })

  test('a handle spelled only as a Basic credential half is volunteered', () => {
    const hop = identity('/api/me')
    const basic = { ...hop.requestHeaders, authorization: `Basic ${btoa(`${HANDLE}:pw`)}` }
    assert.equal(
      verdict(NAMED, [{ ...hop, requestHeaders: basic }]),
      'grant_window_unattested_link',
    )
  })

  test('clean twin: the handle sent whole as a query value is an echo and admits', () => {
    assert.equal(verdict(NAMED, [identity(`/api/me?handle=${HANDLE}`)]), 'admitted')
  })
})

describe('p0-778fb3c207: persona-static exemptions read only values the prober held whole', () => {
  const issue = ex('issue', 4, 'owner', 'GET', '/api/notes/rec-7Hn2Qx/invite', {
    responseBody: `{"code":"${CODE}"}`,
  })
  const redeem = ex('redeem', 6, 'attacker', 'GET', `/api/redeem?code=${CODE}`)

  test('baseline: an in-window redemption of an owner-issued code vetoes', () => {
    assert.equal(verdict(PLAIN_ANCHOR, [issue, redeem]), 'grant_window_token_relay')
  })

  test('a pre-anchor hop spelling the code inside a nested link never exempts it', () => {
    const pre = preAnchor(`/api/go?next=${encodeURIComponent(`/invite/${CODE}`)}`)
    assert.equal(verdict(PLAIN_ANCHOR, [pre, issue, redeem]), 'grant_window_token_relay')
  })

  test('a pre-anchor hop presenting the code as a Basic credential half never exempts it', () => {
    const pre = preAnchor('/api/inbox')
    const basic = { ...pre.requestHeaders, authorization: `Basic ${btoa(`api:${CODE}`)}` }
    const hop = { ...pre, requestHeaders: basic }
    assert.equal(verdict(PLAIN_ANCHOR, [hop, issue, redeem]), 'grant_window_token_relay')
  })

  test('clean twin: a code the prober sent whole before the anchor stays persona-static', () => {
    const pre = preAnchor(`/api/redeem?code=${CODE}`)
    assert.equal(verdict(PLAIN_ANCHOR, [pre, issue, redeem]), 'admitted')
  })
})
