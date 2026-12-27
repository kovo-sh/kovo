/**
 * C60-1FILE-TENANCY-CANARY (`tenancy-canary.ts` onto EvidenceView) @kernel: host order and request bodies are read only
 * through a sealed legacy host-window view, never from raw `seq` / `requestJson` / `requestBody`.
 *   - the `r305-c60-tenancy-canary-control-races-anchor-fp` corpus `c21Pins` replay against the real oracle: a named
 *     third tenant's denial sent before the victim's seeding create completed is concurrent with the anchor, so it no
 *     longer scopes a seed listing's audience; its wholly stamped twin (sent after the create completed) confirms;
 *   - wholly unstamped arms keep the completion-seq fallback; a mixed-stamp control is unordered and never credits;
 *   - a GraphQL collection pair binds only on whole sealed wire text: a body kept only pre-parsed never pairs.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  evaluateTenancyCanary,
  isCanonicalUnfilteredCollectionRead,
} from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy?: string
  readonly input: TenancyCanaryInput
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-c60-tenancy-canary-control-races-anchor-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }
const fpPin = CORPUS.c21Pins.find(p => p.side === 'fp')!
const tpPin = CORPUS.c21Pins.find(p => p.side === 'tp')!

test('corpus pin: a third-tenant control racing the anchor rejects, its stamped clean twin confirms', () => {
  assert.equal(CORPUS.side, 'fp')
  for (const p of CORPUS.c21Pins) {
    const v = evaluateTenancyCanary(p.input)
    if (p.side === 'tp') {
      assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      assert.equal(v.evidence.controlExchangeId, 'third')
    } else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
  }
})

type Stamps = { readonly sentOrder?: number; readonly doneOrder?: number }
const restamp = (i: TenancyCanaryInput, f: (x: TenancyCanaryExchange) => Stamps) => {
  const s = (x: TenancyCanaryExchange): TenancyCanaryExchange => {
    const { sentOrder: _s, doneOrder: _d, ...rest } = x
    return { ...rest, ...f(x) }
  }
  return {
    ...i,
    victimSetupExchange: s(i.victimSetupExchange!),
    probeExchange: s(i.probeExchange),
    anonExchanges: i.anonExchanges!.map(s),
    controlExchanges: i.controlExchanges!.map(s),
    transcript: i.transcript!.map(s),
  }
}

test('unstamped arms keep the completion-seq fallback; a mixed-stamp control never credits', () => {
  const unstamped = evaluateTenancyCanary(restamp(fpPin.input, () => ({})))
  assert.equal(unstamped.confirmed, true, `${unstamped.rejectedBy} ${unstamped.reason}`)
  const mixed = evaluateTenancyCanary(
    restamp(tpPin.input, x =>
      x.exchangeId === 'third' ? {} : { sentOrder: x.sentOrder!, doneOrder: x.doneOrder! },
    ),
  )
  assert.equal(mixed.rejectedBy, 'collection_audience_unscoped')
})

test('missing_exchange_sequence: a non-finite seq on any cited arm still fails closed', () => {
  for (const seq of [undefined, Number.NaN, Number.POSITIVE_INFINITY]) {
    const i = structuredClone(tpPin.input)
    const v = evaluateTenancyCanary({
      ...i,
      controlExchanges: i.controlExchanges!.map(c => ({ ...c, seq })),
    } as TenancyCanaryInput)
    assert.equal(v.rejectedBy, 'missing_exchange_sequence', String(seq))
  }
})

test('GraphQL collection pair: sealed wire text pairs; a body kept only pre-parsed never pairs', () => {
  const list = { query: 'query L { projects { id name } }' }
  const ex = (exchangeId: string, seq: number, actorTenant: string): TenancyCanaryExchange => ({
    exchangeId,
    seq,
    origin: 'http://127.0.0.1:4432',
    method: 'POST',
    path: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: list,
    status: 200,
    responseJson: { data: { projects: [] } },
    actorPersona: `${actorTenant}:owner`,
    actorTenant,
    actorRole: 'owner',
  })
  const v = ex('v_list', 1, 'org-a'),
    a = ex('a_list', 2, 'org-b')
  const g = buildOracleFactGraph([v, a])
  const vf = g.exchangesById.get(oracleFactId(v))!,
    af = g.exchangesById.get(oracleFactId(a))!
  assert.equal(af.transport, 'graphql')
  const pair = (attackerFact: typeof af) =>
    isCanonicalUnfilteredCollectionRead({
      victimEx: v,
      victimFact: vf,
      attackerEx: a,
      attackerFact,
      victimTenant: 'org-a',
      attackerTenant: 'org-b',
      forbiddenTokens: ['prj_victim_1'],
    })
  assert.equal(pair(af), true)
  // Same decoded selection, but no wire text: the folded pre-parsed record is not custody evidence.
  assert.equal(pair({ ...af, requestBody: null }), false)
})

const TIE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-review-c60-tenancy-canary-control-sent-at-anchor-done-tie-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

test('R3-05 review pin: a control sent on the tick the anchor completed never credits; one tick later confirms', () => {
  assert.equal(TIE.side, 'fp')
  assert.ok(TIE.c21Pins.some(p => p.side === 'fp') && TIE.c21Pins.some(p => p.side === 'tp'))
  for (const p of TIE.c21Pins) {
    const v = evaluateTenancyCanary(p.input)
    if (p.side === 'tp') {
      assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      assert.equal(v.evidence.controlExchangeId, 'third')
    } else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
  }
})
