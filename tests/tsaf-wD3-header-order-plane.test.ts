/**
 * An unrecorded request header plane is never an empty one, and a malformed host-order stamp is never an unstamped
 * arm, from the fact-graph builder through the seal to a kernel verdict. Corpus cases `r305-tsafd3-*` replay their
 * `headerOrderPins` through the `app_stated_limits` oracle, which binds the principal by broker custody and so reaches
 * the header and window checks on scrubbed planes.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import {
  createRepoContext,
  runInvariants,
  type FixtureFiles,
} from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-absence-collapse.mts'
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
  readonly headerOrderPins: readonly {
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

describe('r305-tsafd3 corpus pins', () => {
  test('both a rejecting and a confirming case are discovered', () =>
    assert.deepEqual([...new Set(cases.map(c => c.side))].sort(), ['fp', 'tp']))
  for (const c of cases)
    for (const p of c.headerOrderPins)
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
      assert.equal(f.requestHeaderCustody, 'unrecorded')
      assert.deepEqual(view.wireHeaders(refOf(f), 'request', 'authorization'), {
        kind: 'unobserved',
        suffix: 'headers_unrecorded',
      })
      const op = view.decodedOperation(refOf(f))
      assert.equal(op.ok ? null : op.reason, 'headers_unrecorded')
    }
    assert.equal(empty.requestHeaderCustody, 'recorded')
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
        .exchanges[0]?.requestHeaderCustody
    assert.deepEqual([{}, { requestHeaders: null }, { requestHeaders: {} }].map(custodyOf), [
      'unrecorded',
      'unrecorded',
      'recorded',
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

test('wholly zero-width arms order strictly as host instants; beside a span one orders nothing', () => {
  const at = (id: string, seq: number, n: number) => raw(id, seq, { sentOrder: n, doneOrder: n })
  const facts = factsOf(
    at('open', 1, 3),
    at('close', 2, 5),
    at('inside', 3, 4),
    at('after', 4, 6),
    at('tied', 5, 5),
    raw('inverted', 6, { sentOrder: 9, doneOrder: 8 }),
    raw('span', 7, { sentOrder: 7, doneOrder: 8 }),
  )
  const [open, close, inside, after, tied, inverted, span] = facts as [
    FactExchange,
    FactExchange,
    FactExchange,
    FactExchange,
    FactExchange,
    FactExchange,
    FactExchange,
  ]
  const cv = sealFactCustodyView(facts)
  assert.ok(cv)
  assert.deepEqual(
    [open.hostOrder, open.hostOrderStamp, open.hostInstant, inverted.hostInstant],
    [null, 'malformed', 3, null],
  )
  assert.deepEqual(
    [inside, after, tied, inverted, span].map(x => cv.before(close, x)),
    [false, true, false, false, false],
  )
  assert.deepEqual(
    [inside, after, tied, inverted, span].map(x => cv.mayLieIn(x, open, close, [])),
    [true, false, true, true, true],
  )
})

describe('no-absence-collapse', () => {
  const shapesOf = (files: FixtureFiles): readonly string[] => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-absence-'))
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true })
        writeFileSync(join(root, rel), text)
      }
      const { violations } = runInvariants([invariant], createRepoContext(root)).rules[0]!
      return violations.map(v => /^\S+ ([a-z-]+): /.exec(v)?.[1] ?? v)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
  test('every banned shape has a violating control', () =>
    assert.deepEqual([...new Set(shapesOf(invariant.fixtures.violating))].sort(), [
      'absent-from-unobserved',
      'arity-one-to-null',
      'decode-error-as-wire-failure',
      'header-plane-coalesce',
      'host-order-stamp-dropped',
      'unguarded-header-spread',
    ]))
  const guarded: readonly (readonly [string, number])[] = [
    ['r => (hasRecordedRequestPlane(r) ? { ...r.requestHeaders } : null)', 0],
    ['r => (hasRecordedRequestPlane(r) ? null : { ...r.requestHeaders })', 1],
    ['r => (!hasRecordedRequestPlane(r) || r.x ? null : { ...r.requestHeaders })', 0],
    ['r => (hasRecordedRequestPlane(r) || r.x ? { ...r.requestHeaders } : null)', 1],
    ['r => hasRecordedRequestPlane(r) && { ...r.requestHeaders }', 0],
  ]
  for (const [fn, hits] of guarded)
    test(`header spread guard: ${fn}`, () =>
      assert.equal(
        shapesOf({ 'src/server/kernel/fact-graph/a.ts': `const f = ${fn}\n` }).length,
        hits,
      ))
})
