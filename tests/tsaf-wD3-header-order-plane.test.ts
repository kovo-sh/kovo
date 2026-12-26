/**
 * An unrecorded request header plane is never an empty one, and a malformed host-order stamp is never an unstamped
 * arm, from the fact-graph builder through the seal to a kernel verdict. Corpus cases `r305-tsafd3-*` replay their
 * `headerOrderPins` through the `app_stated_limits` oracle, which binds the principal by broker custody and so reaches
 * the header and window checks on scrubbed planes.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  buildOracleFactGraphWith,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateAppStatedLimits,
  type AppStatedLimitsInput,
} from '../src/server/kernel/oracles/app-stated-limits.ts'

interface PinCase {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly headerOrderPins?: readonly {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly expectedRejectedBy: string | null
    readonly input: AppStatedLimitsInput
  }[]
}
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const cases = readdirSync(CORPUS)
  .filter(f => f.startsWith('r305-tsafd3-'))
  .map(f => JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as PinCase)
  .filter(c => c.headerOrderPins !== undefined)

describe('r305-tsafd3 corpus pins', () => {
  test('both a rejecting and a confirming case are discovered', () =>
    assert.deepEqual([...new Set(cases.map(c => c.side))].sort(), ['fp', 'tp']))
  for (const c of cases)
    for (const p of c.headerOrderPins ?? [])
      test(`${c.id}: ${p.id}`, () => {
        const v = evaluateAppStatedLimits(p.input)
        assert.equal(v.confirmed, p.side === 'tp', v.reason)
        assert.equal(v.rejectedBy, p.expectedRejectedBy)
      })
})

const raw = (exchangeId: string, seq: number, over: Partial<RawFactExchangeInput> = {}) => ({
  exchangeId,
  seq,
  origin: 'http://127.0.0.1:4410',
  method: 'GET',
  pathAndQuery: '/api/items',
  status: 200,
  responseBody: '{"ok":true}',
  ...over,
})
const factsOf = (...exchanges: RawFactExchangeInput[]): readonly FactExchange[] =>
  buildEvidenceFactGraph({ exchanges }).exchanges

describe('request header custody', () => {
  const [omitted, nulled, empty] = factsOf(
    raw('omitted', 1),
    raw('nulled', 2, { requestHeaders: null }),
    raw('empty', 3, { requestHeaders: {} }),
  ) as [FactExchange, FactExchange, FactExchange]
  const view = sealLiveEvidenceView({
    kind: 'fact_exchanges',
    epoch: { id: 'run' },
    custody: 'legacy_host_window',
    exchanges: [omitted, nulled, empty],
  })
  const refOf = (f: FactExchange) => {
    const ref = view.ref(f.exchangeId)
    assert.ok(!('kind' in ref))
    return ref
  }

  test('an omitted or null plane seals unobserved; a recorded empty one seals as no header', () => {
    for (const f of [omitted, nulled]) {
      assert.equal(f.hasRecordedRequestPlane, false)
      assert.deepEqual(view.wireHeaders(refOf(f), 'request', 'authorization'), {
        kind: 'unobserved',
        suffix: 'headers_unrecorded',
      })
      const op = view.decodedOperation(refOf(f))
      assert.equal(op.ok ? null : op.reason, 'headers_unrecorded')
    }
    assert.equal(empty.hasRecordedRequestPlane, true)
    assert.deepEqual(view.wireHeaders(refOf(empty), 'request', 'authorization'), [])
    assert.equal(view.decodedOperation(refOf(empty)).ok, true)
  })

  test('the oracle adapter carries an unrecorded plane through, a replayed JSON null included', () => {
    const ex = (over: object): OracleExchangeLike => ({
      exchangeId: 'x',
      seq: 1,
      origin: 'http://127.0.0.1:4410',
      method: 'GET',
      path: '/api/items',
      status: 200,
      actorPersona: 'mia',
      actorTenant: 'org-a',
      attestedAuthHeaders: ['cookie'],
      ...over,
    })
    const custodyOf = (over: object) =>
      buildOracleFactGraphWith([ex(over)], { isAnon: () => false, headerKey: h => h ?? null })
        .exchanges[0]?.hasRecordedRequestPlane
    assert.deepEqual([{}, { requestHeaders: null }, { requestHeaders: {} }].map(custodyOf), [
      false,
      false,
      true,
    ])
  })

  test('the custody view records no request whose headers were never recorded', () => {
    const cv = sealFactCustodyView([omitted, empty])
    assert.ok(cv)
    assert.equal(cv.recordedRequest(omitted), null)
    assert.deepEqual(cv.recordedRequest(empty)?.requestHeaders, {})
  })
})

test('a malformed stamp is unordered and may lie in any window; an unstamped arm keeps its seq', () => {
  const facts = factsOf(
    raw('open', 1),
    raw('close', 2),
    raw('late', 3),
    raw('half', 4, { sentOrder: 7 }),
  )
  const [open, close, late, half] = facts as [
    FactExchange,
    FactExchange,
    FactExchange,
    FactExchange,
  ]
  const cv = sealFactCustodyView(facts)
  assert.ok(cv)
  assert.equal(half.hostOrderStamp, 'malformed')
  assert.deepEqual([cv.before(close, late), cv.before(close, half)], [true, false])
  assert.deepEqual(
    [cv.mayLieIn(late, open, close, []), cv.mayLieIn(half, open, close, [])],
    [false, true],
  )
})
