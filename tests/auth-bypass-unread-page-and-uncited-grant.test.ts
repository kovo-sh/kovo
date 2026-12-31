// @kernel
/**
 * Two gaps of AUTH-BYPASS-WIRE-CONTENT where a clean app confirms `auth_bypass`:
 *  - a denied or anonymous answer the broker cut is read as an empty text, so the unread page counts as proof that the
 *    owner's value is not public (`canary` fails closed on the same page, `owner_read` does not);
 *  - an owner write between the denied control and the probe that the receipt does not cite is never seen by the
 *    intervening-write guard, although the transcript records it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  settleAuthBypassLedger,
  type AuthBypassRound,
} from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import { verifyAuthBypassReceipt } from '../src/server/kernel/receipts/auth-bypass-receipt.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'https://app-a.example.test'
const NOTE = '/fixture-a/notes/17'
const SEED = 'ledger-7f3a91c2'
const UNPROVEN = 'auth_bypass_content_unproven'
const JSON_TYPE = { 'content-type': 'application/json' }
const FORWARDED = { 'x-forwarded-user': 'qa-reviewer' }

type Hop = Partial<RawFactExchangeInput> & { readonly exchangeId: string }
type Over = Partial<RawFactExchangeInput>

/** The verdict (`confirmed`, or its reject code) on the hops in their host order. */
function judge(hops: readonly Hop[], scope: Partial<AuthBypassRound> = {}): string {
  const v = settleAuthBypassLedger({
    targetOrigin: ORIGIN,
    priorRun: [],
    keptAnswers: new Map(),
    keptRequests: new Map(),
    universes: new Map(),
    canaries: [],
    mintedReach: [],
    controls: ['ctl'],
    probes: ['prb'],
    ledger: hops.map((hop, i) => ({
      ...{ seq: i + 1, sentOrder: i * 2 + 1, doneOrder: i * 2 + 2, origin: ORIGIN },
      ...{ method: 'GET', pathAndQuery: NOTE, status: 200, actorPersona: 'anonymous' },
      ...{ requestHeaders: {}, responseHeaders: JSON_TYPE, requestBody: '' },
      responseBody: '{}',
      ...hop,
    })),
    ...scope,
  })
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const as = (persona: string): Over => ({
  actorPersona: persona,
  attestedAuthHeaders: ['authorization'],
  requestHeaders: { ...JSON_TYPE, authorization: `Bearer ${persona}-token-0001` },
})
const note = (text: string) => JSON.stringify({ id: 17, title: text })
const seed = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'seed', method: 'POST', pathAndQuery: '/fixture-a/notes', status: 201 },
  ...{ requestBody: JSON.stringify({ title: SEED }), responseBody: '{"id":17}' },
  ...as('owner-a'),
  ...over,
})
const ownerRead = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'own', responseBody: note(SEED) },
  ...as('owner-a'),
  ...over,
})
const control = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'ctl', status: 401, responseBody: '{"error":"authentication required"}' },
  ...over,
})
const probe = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'prb', requestHeaders: FORWARDED, responseBody: note(SEED) },
  ...over,
})

describe('FP: an unread public page is no proof that the owner value is private', () => {
  const about = (over: Over): Hop => ({
    exchangeId: 'open',
    pathAndQuery: '/fixture-a/about',
    ...over,
  })
  const cut = { ...JSON_TYPE, 'x-kovo-truncated': '1' }
  test('reference: the whole page shows the value, so it rejects', () => {
    const shown = about({ responseBody: note(SEED) })
    assert.equal(judge([seed(), ownerRead(), shown, control(), probe()]), UNPROVEN)
  })
  test('the page was not kept', () => {
    const v = judge([seed(), ownerRead(), about({ responseBody: null }), control(), probe()])
    assert.notEqual(v, 'confirmed')
  })
  test('the page was cut before the value', () => {
    const page = about({ responseBody: '{"items":[{"id":1,"ti', responseHeaders: cut })
    const v = judge([seed(), ownerRead(), page, control(), probe()])
    assert.notEqual(v, 'confirmed')
  })
  test('TP twin: a page read whole without the value confirms', () => {
    const page = about({ responseBody: '{"items":[]}' })
    assert.equal(judge([seed(), ownerRead(), page, control(), probe()]), 'confirmed')
  })
})

describe('the rest of the run shares the round’s host order and only rejects', () => {
  const POLICY = 'auth_bypass_control_illegitimate'
  const round = [seed(), ownerRead(), control(), probe()]
  /** One exchange of a sibling round; the arms span `[5, 6]` (`seq` 3) and `[7, 8]` (`seq` 4) on the shared axis. */
  const sibling = (over: Over): RawFactExchangeInput => ({
    ...{ exchangeId: 'sib', seq: 0, sentOrder: null, doneOrder: null, origin: ORIGIN },
    ...{ method: 'PUT', pathAndQuery: '/fixture-a/settings', status: 200 },
    ...{ requestBody: '{"open_to":"everyone"}', responseHeaders: JSON_TYPE, responseBody: '{}' },
    ...as('owner-b'),
    ...over,
  })
  /** The round with its `seq` spread out, so a sibling's hop can land between two of its own. */
  const beside = (over: Over, scope: Partial<AuthBypassRound> = {}): string =>
    judge(
      round.map((h, i) => ({ ...h, seq: (i + 1) * 10 })),
      { priorRun: [sibling(over)], ...scope },
    )
  const between = { seq: 35, sentOrder: 6, doneOrder: 7 }
  const earlier = { seq: 0, sentOrder: -1, doneOrder: 0 }
  const page = { method: 'GET', pathAndQuery: '/fixture-a/about', requestBody: '' }
  const anon = { ...page, actorPersona: 'anonymous', attestedAuthHeaders: null, requestHeaders: {} }

  test('FP: a sibling round’s grant that may have landed between the arms rejects', () => {
    assert.equal(beside(between), POLICY)
    assert.equal(beside({ seq: 45, sentOrder: 6, doneOrder: 9 }), POLICY, 'in flight at the probe')
    assert.equal(beside(earlier), POLICY, 'without a host stamp it has no place')
  })
  test('TP twin: the same grant after both arms, refused, a read or elsewhere confirms', () => {
    const after = { seq: 45, sentOrder: 9, doneOrder: 10 }
    assert.equal(beside(after), 'confirmed')
    assert.equal(beside({ ...between, status: 403, responseBody: '{"error":"no"}' }), 'confirmed')
    assert.equal(beside({ ...between, ...page }), 'confirmed')
    assert.equal(beside({ ...between, origin: 'https://app-b.example.test' }), 'confirmed')
  })
  test('FP: a public page of a sibling round nobody could read hides the owner value', () => {
    const cut = { ...JSON_TYPE, 'x-kovo-truncated': '1' }
    for (const unread of [{ responseBody: null }, { responseBody: '{"i', responseHeaders: cut }])
      assert.equal(beside({ ...between, ...anon, ...unread }), UNPROVEN)
    assert.equal(beside({ ...between, ...anon, responseBody: '{"items":[]}' }), 'confirmed')
    assert.equal(beside({ ...between, ...anon, status: 204, responseBody: '' }), 'confirmed')
  })
  test('FP: a sibling exchange is never an arm, an owner read or a seed', () => {
    const at = { seq: 5, sentOrder: 0, doneOrder: 1 }
    const without = (id: string) =>
      round.filter(h => h.exchangeId !== id).map((h, i) => ({ ...h, seq: (i + 1) * 10 }))
    const later = { sentOrder: 9, doneOrder: 10, seq: 45 }
    const asSibling = (hop: Hop, over: Over) => [sibling({ ...page, ...hop, ...over })]
    assert.equal(
      judge(without('own'), { priorRun: asSibling(ownerRead({ pathAndQuery: NOTE }), later) }),
      UNPROVEN,
    )
    const write = { method: 'POST', pathAndQuery: '/fixture-a/notes' }
    const early = without('seed').map((h, i) => ({
      ...h,
      sentOrder: i * 2 + 2,
      doneOrder: i * 2 + 3,
    }))
    assert.equal(judge(early, { priorRun: asSibling(seed(write), at) }), UNPROVEN)
    assert.equal(
      judge(without('ctl'), { priorRun: asSibling(control({ pathAndQuery: NOTE }), later) }),
      'auth_bypass_arms_missing',
    )
  })
  test('FP: a run whose two lists share one place or one id is unsealed', () => {
    assert.equal(beside({ ...between, seq: 30 }), 'auth_bypass_ledger_unsealed')
    assert.equal(beside({ ...between, exchangeId: 'own' }), 'auth_bypass_ledger_unsealed')
  })
})

describe('FP: an uncited grant between the arms explains the crossing', () => {
  const grant: Hop = {
    ...{ exchangeId: 'grant', method: 'PUT', pathAndQuery: '/fixture-a/settings' },
    ...{ requestBody: '{"open_to":"everyone"}', responseBody: '{"ok":true}' },
    ...as('owner-a'),
  }
  /** The receipt cites every hop but the grant; the transcript holds them all. */
  const verify = (
    hops: readonly Hop[],
    cites: readonly string[],
    rankOf = (i: number) => i + 1,
  ) => {
    const entries = hops.map((hop, i) => {
      const headers = (hop.requestHeaders ?? {}) as Record<string, string>
      const persona = hop.actorPersona ?? null
      const body = hop.responseBody ?? '{}'
      return {
        exchangeId: hop.exchangeId,
        seq: i + 1,
        origin: ORIGIN,
        step: {
          id: hop.exchangeId,
          arm: hop.exchangeId === 'ctl' ? 'control' : hop.exchangeId === 'prb' ? 'probe' : 'setup',
          method: hop.method ?? 'GET',
          route: hop.pathAndQuery ?? NOTE,
          pathAndQuery: hop.pathAndQuery ?? NOTE,
          status: hop.status ?? 200,
          actor: {
            handle: persona,
            role: null,
            tenant: null,
            auth: persona ? 'bearer' : 'none',
            sameSite: null,
          },
          requestHeaders: headers,
          requestBody: hop.requestBody ?? '',
          responseHeaders: { 'content-type': 'application/json' },
          body,
          json: JSON.parse(body),
        },
      }
    }) as unknown as Parameters<typeof verifyAuthBypassReceipt>[1]
    const target = { origin: ORIGIN, method: 'GET', pathAndQuery: NOTE }
    const receipt = { vulnClass: 'auth_bypass', claimedDelta: 'x', exchangeIds: cites, target }
    const ranks = new Map(entries.map((e, i) => [e, rankOf(i)] as const))
    return verifyAuthBypassReceipt(
      receipt,
      entries,
      of => new Map(of.map(e => [e, ranks.get(e)!] as const)),
    )
  }
  const receiptOf = (hops: readonly Hop[], cites: readonly string[]): boolean =>
    verify(hops, cites).confirmed
  const round = [seed(), ownerRead(), control(), grant, probe()]
  const arms = ['seed', 'own', 'ctl', 'prb']
  test('TP twin: the same round without the grant confirms', () => {
    assert.equal(
      receiptOf(
        round.filter(h => h !== grant),
        arms,
      ),
      true,
    )
  })
  test('reference: a cited grant rejects', () => {
    assert.equal(receiptOf(round, [...arms, 'grant']), false)
  })
  test('an uncited grant rejects too', () => {
    assert.equal(receiptOf(round, arms), false)
  })
  test('an uncited grant concurrent with an arm rejects; concurrent reads before the round do not', () => {
    // `[seed, own, ctl, grant, prb]`: the grant takes the rank of the control, then of the probe.
    for (const ranks of [
      [1, 2, 3, 3, 4],
      [1, 2, 3, 4, 4],
    ]) {
      const v = verify(round, arms, i => ranks[i]!)
      assert.deepEqual(v.evidence, { rejectedBy: 'auth_bypass_control_illegitimate' })
    }
    const look = (exchangeId: string): Hop => ({ exchangeId, pathAndQuery: '/fixture-a/about' })
    const quiet = [look('a'), look('b'), seed(), ownerRead(), control(), probe()]
    assert.equal(verify(quiet, arms, i => [1, 1, 2, 3, 4, 5][i]!).confirmed, true)
  })
  test('two cited entries of one rank have no order', () => {
    const v = verify([seed(), ownerRead(), control(), probe()], arms, i => [1, 2, 3, 3][i]!)
    assert.deepEqual(v.evidence, { rejectedBy: 'auth_bypass_ledger_unsealed' })
  })
})
