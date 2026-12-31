/**
 * @kernel recall-257ed3ef5b: a cut setup page refuses only a probe that adds a value the page may have issued. The owner's
 * value is a host mint drawn after that page, so the cut page cannot have shown it; a value the owner chose has no such
 * proof (`auth-bypass-unread-page-and-uncited-grant.test.ts`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  settleAuthBypassLedger,
  type AuthBypassCausalReject,
  type AuthBypassCausalVerdict,
} from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'https://app-a.example.test'
const ROUTE = '/fixture-a/admin'
const JSON_TYPE = { 'content-type': 'application/json' }
const ACCEPT = { accept: 'application/json' }
const SEED = 'ledger-7f3a91c2'

type Hop = Partial<RawFactExchangeInput> & { readonly exchangeId: string }
/** One recorded anonymous exchange; its place in the ledger is its host order. */
const seat = (hop: Hop, i: number): RawFactExchangeInput => ({
  seq: i + 1,
  sentOrder: i * 2 + 1,
  doneOrder: i * 2 + 2,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: ROUTE,
  status: 200,
  actorPersona: 'anonymous',
  requestHeaders: ACCEPT,
  responseHeaders: JSON_TYPE,
  requestBody: '',
  responseBody: `{"records":[{"id":"rec-7f3a91","title":"${SEED}"}]}`,
  ...hop,
})
const DENIED: Hop = {
  exchangeId: 'ctl',
  status: 401,
  responseBody: '{"error":"authentication required"}',
}
const OWNER = {
  actorPersona: 'owner-a',
  attestedAuthHeaders: ['authorization'],
  requestHeaders: { ...ACCEPT, authorization: 'Bearer owner-a-token-0001' },
}
/** An owner plants the mint every whole answer of the app shows and reads it back, right before the denied control. */
const withOwner = (hops: readonly Hop[]): readonly Hop[] =>
  hops.flatMap((hop): Hop[] =>
    hop.exchangeId === 'ctl'
      ? [
          {
            ...{ exchangeId: 'seed', method: 'POST', pathAndQuery: '/fixture-a/records' },
            ...{ requestBody: `{"title":"${SEED}"}`, responseBody: '{"saved":true}', ...OWNER },
          },
          { exchangeId: 'own', ...OWNER },
          hop,
        ]
      : [hop],
  )
const MINT = { value: SEED, persona: 'owner-a', mintExchangeId: 'seed' }
const judge = (...hops: readonly Hop[]): AuthBypassCausalVerdict => judgeWith([MINT], ...hops)
const judgeWith = (
  canaries: readonly (typeof MINT)[],
  ...hops: readonly Hop[]
): AuthBypassCausalVerdict =>
  settleAuthBypassLedger({
    targetOrigin: ORIGIN,
    priorRun: [],
    keptAnswers: new Map(),
    keptRequests: new Map(),
    universes: new Map(),
    canaries,
    mintedReach: [],
    ledger: withOwner(hops).map(seat),
    controls: ['ctl'],
    probes: ['prb'],
  })
const codeOf = (v: AuthBypassCausalVerdict): AuthBypassCausalReject | 'confirmed' =>
  v.confirmed ? 'confirmed' : v.rejectedBy

const CUT = { ...JSON_TYPE, 'x-kovo-truncated': '1' }
const page: Hop = {
  exchangeId: 'page',
  pathAndQuery: '/fixture-a/session',
  responseBody: '{"session":"none","links":[]}',
  responseHeaders: CUT,
}
const forwarded = (user: string): Hop => ({
  exchangeId: 'prb',
  requestHeaders: { ...ACCEPT, 'x-forwarded-user': user },
})
const flagged: Hop = { exchangeId: 'prb', pathAndQuery: `${ROUTE}?debug=1` }
const keyed: Hop = { exchangeId: 'prb', pathAndQuery: `${ROUTE}?key=k-4f81c2d9e7` }
const ISSUABLE = forwarded('svc-account-7f3a91')
const cutRedirect: Hop = {
  ...page,
  status: 302,
  responseHeaders: { ...CUT, location: '/fixture-a/home' },
}

describe('@kernel auth_bypass: a cut answer refuses only what it may have issued', () => {
  test('TP: a short flag or a plain name beside a cut setup page confirms', () => {
    assert.equal(codeOf(judge(page, DENIED, flagged)), 'confirmed')
    assert.equal(codeOf(judge(page, DENIED, forwarded('qa-reviewer'))), 'confirmed')
    assert.equal(codeOf(judge(cutRedirect, DENIED, flagged)), 'confirmed')
  })
  test('FP: beside the same cut page, a value the owner chose may have been public all along', () => {
    for (const cut of [page, cutRedirect, { ...page, status: 403 }])
      assert.equal(codeOf(judgeWith([], cut, DENIED, flagged)), 'auth_bypass_content_unproven')
    const whole = { ...page, responseHeaders: JSON_TYPE }
    assert.equal(codeOf(judgeWith([], whole, DENIED, flagged)), 'confirmed')
  })
  for (const [name, probe] of [
    ['query', keyed],
    ['header', ISSUABLE],
  ] as const) {
    test(`FP: an id-grade ${name} value after a cut 2xx or 3xx answer is unsealed`, () => {
      for (const cut of [page, cutRedirect])
        assert.equal(codeOf(judge(cut, DENIED, probe)), 'auth_bypass_ledger_unsealed')
    })
    test(`TP twin: the ${name} value confirms beside a whole page, a cut denial or a later cut page`, () => {
      const whole = { ...page, responseHeaders: JSON_TYPE }
      assert.equal(codeOf(judge(whole, DENIED, probe)), 'confirmed')
      assert.equal(codeOf(judge({ ...page, status: 403 }, DENIED, probe)), 'confirmed')
      // The later cut page is the owner's own: an anonymous one might show the mint.
      assert.equal(codeOf(judge(DENIED, probe, { ...page, ...OWNER })), 'confirmed')
      assert.equal(codeOf(judge(DENIED, probe, page)), 'auth_bypass_content_unproven')
    })
  }
  test('FP: an unread request body still refuses the round, whatever the probe adds', () => {
    const lossy: Hop = {
      exchangeId: 'lossy',
      method: 'POST',
      pathAndQuery: '/fixture-a/profile',
      requestBody: null,
      requestJson: { a: 1 },
    }
    assert.equal(codeOf(judge(lossy, DENIED, flagged)), 'auth_bypass_request_unread')
  })
  test('FP: a cut bare read of the same operation still shows it is open', () => {
    const bare: Hop = { exchangeId: 'bare', responseHeaders: CUT }
    assert.equal(
      codeOf(judge(bare, DENIED, forwarded('qa-reviewer'))),
      'auth_bypass_control_illegitimate',
    )
  })
  test('FP: a cut probe body never confirms', () => {
    assert.equal(
      codeOf(judge(DENIED, { ...flagged, responseHeaders: CUT })),
      'auth_bypass_body_unread',
    )
  })
})
