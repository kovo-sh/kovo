/**
 * C60-BATCH-10 (`tenancy-probe-window.ts` onto EvidenceView): the tenancy_canary probe-state / BH95 windows read host
 * order and request bodies only through one sealed legacy host-window view.
 *   - the `r305-c60-batch-10-mixed-stamp-privatize-fp` corpus `c21Pins` replay against the real oracle: an owner
 *     privatize of the probed object that carries host stamps beside an unstamped probe / anon control cannot be placed
 *     outside the probe -> control window (mixed stamps: `unplaced`), so the post-probe denial no longer witnesses the
 *     probed state; its wholly unstamped twin keeps the seq fallback and confirms;
 *   - the exported window leaves agree with sealed order on stamped, straddled, seq-less and statusless arms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  baselineHostBound,
  baselineWindowOf,
  hostWindowOf,
  isReadbackOfAnchor,
  surelyAfter,
} from '../src/server/kernel/support/tenancy-probe-window.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy?: string
  readonly input: TenancyCanaryInput
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-c60-batch-10-mixed-stamp-privatize-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly id: string; readonly side: string; readonly c21Pins: readonly Pin[] }

test('corpus pin: a stamped privatize beside an unstamped window rejects, its unstamped twin confirms', () => {
  assert.equal(CORPUS.side, 'fp')
  assert.ok(CORPUS.c21Pins.some(p => p.side === 'fp') && CORPUS.c21Pins.some(p => p.side === 'tp'))
  for (const p of CORPUS.c21Pins) {
    const v = evaluateTenancyCanary(p.input)
    if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
    else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
  }
})

test('corpus pin: wholly stamped, the privatize placed after the control confirms; overlapping it rejects', () => {
  const fp = CORPUS.c21Pins.find(p => p.side === 'fp')!
  const stamp = (x: TenancyCanaryExchange, sentOrder: number, doneOrder: number) => ({
    ...x,
    sentOrder,
    doneOrder,
  })
  const with_ = (prb: [number, number], anon: [number, number], mut: [number, number]) => {
    const i = structuredClone(fp.input)
    return evaluateTenancyCanary({
      ...i,
      victimSetupExchange: stamp(i.victimSetupExchange!, 1, 2),
      probeExchange: stamp(i.probeExchange, ...prb),
      anonExchanges: i.anonExchanges!.map(a => stamp(a, ...anon)),
      transcript: i.transcript!.map(x => stamp(x, ...mut)),
    })
  }
  const after = with_([3, 4], [5, 6], [7, 8])
  assert.equal(after.confirmed, true, `${after.rejectedBy} ${after.reason}`)
  assert.equal(with_([3, 4], [5, 8], [6, 9]).rejectedBy, fp.expectedRejectedBy)
})

const REVIEW = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-c60-batch-10-baseline-open-not-earliest-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

test('R3-05 review pin: a mutation between two baselines stays in the window whichever baseline opens it', () => {
  assert.equal(REVIEW.side, 'fp')
  assert.ok(REVIEW.c21Pins.some(p => p.side === 'fp') && REVIEW.c21Pins.some(p => p.side === 'tp'))
  for (const p of REVIEW.c21Pins) {
    const v = evaluateTenancyCanary(p.input)
    if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
    else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
  }
})

const ORIGIN = 'http://127.0.0.1:49461'
const x = (id: string, seq: number | undefined, o: Partial<TenancyCanaryExchange> = {}) =>
  ({
    exchangeId: id,
    ...(seq === undefined ? {} : { seq }),
    origin: ORIGIN,
    method: 'GET',
    path: '/api/items/4101',
    status: 200,
    actorPersona: 'principal_a',
    actorTenant: 'org-a',
    requestHeaders: {}, // an observed (empty) header plane: an unrecorded one never binds a readback
    ...o,
  }) as TenancyCanaryExchange
const graphOf = (es: readonly TenancyCanaryExchange[]) => {
  const g = buildOracleFactGraph(es)
  const f = (e: TenancyCanaryExchange) =>
    g.exchangesById.get(typeof e.seq === 'number' ? `${e.exchangeId}#${e.seq}` : e.exchangeId)!
  return { g, f }
}

test('surelyAfter / baselineHostBound: sealed order credits, a straddle or seq-less arm never does', () => {
  const a = x('a', 1, { sentOrder: 1, doneOrder: 2 }),
    b = x('b', 2, { sentOrder: 3, doneOrder: 4 }),
    c = x('c', 3, { sentOrder: 5, doneOrder: 6 }),
    straddle = x('s', 2, { sentOrder: 1, doneOrder: 4 }),
    seqless = x('n', undefined)
  const { f } = graphOf([a, b, c, straddle, seqless])
  assert.equal(surelyAfter(b, f(b), a, f(a)), true)
  assert.equal(surelyAfter(a, f(a), b, f(b)), false)
  assert.equal(surelyAfter(straddle, f(straddle), a, f(a)), false)
  assert.equal(surelyAfter(seqless, f(seqless), a, f(a)), false)
  assert.equal(baselineHostBound(f(a), f(b), f(c)), true)
  assert.equal(baselineHostBound(f(a), f(straddle), f(c)), false)
})

test('hostWindowOf / baselineWindowOf: only an arm placed outside every cited arm leaves the window', () => {
  const anchor = x('anchor', 1, { sentOrder: 2, doneOrder: 3 }),
    probe = x('probe', 5, { sentOrder: 9, doneOrder: 10 }),
    early = x('early', 0, { sentOrder: 0, doneOrder: 1 }),
    inside = x('inside', 3, { sentOrder: 4, doneOrder: 5 }),
    late = x('late', 9, { sentOrder: 11, doneOrder: 12 }),
    straddle = x('straddle', 7, { sentOrder: 8, doneOrder: 11 }),
    unstamped = x('unstamped', 8),
    seqless = x('seqless', undefined, { sentOrder: 13, doneOrder: 14 }),
    statusless = x('statusless', 10, { status: undefined, sentOrder: 15, doneOrder: 16 })
  const all = [anchor, probe, early, inside, late, straddle, unstamped, seqless, statusless]
  const { g, f } = graphOf(all)
  const inWin = hostWindowOf(g, anchor, probe, probe)
  const verdicts = Object.fromEntries(
    [early, inside, late, straddle, unstamped, seqless, statusless].map(e => [
      e.exchangeId,
      inWin(e),
    ]),
  )
  assert.deepEqual(verdicts, {
    early: false,
    inside: true,
    late: false,
    straddle: true, // completion seq lists it after the probe, but it was sent before the probe completed
    unstamped: true, // mixed stamps: unplaced (fail closed)
    seqless: true,
    statusless: false, // the order view seals a statusless fact (status 0): placed after the probe
  })
  // Two baselines: the window opens at the earliest; an arm between the baselines stays inside.
  const b1 = x('b1', 2, { sentOrder: 2, doneOrder: 3 }),
    b2 = x('b2', 4, { sentOrder: 6, doneOrder: 7 })
  const { g: g2, f: f2 } = graphOf([...all, b1, b2])
  const inBase = baselineWindowOf(g2, [b2, b1], f2(probe))
  assert.equal(inBase(f2(inside)), true)
  assert.equal(inBase(f2(early)), false)
  assert.equal(inBase(f2(late)), false)
  assert.equal(baselineWindowOf(g2, [], f2(probe))(f2(early)), true)
  void f
})

test('isReadbackOfAnchor: request bodies compare only as the sealed view reads them', () => {
  const read = (id: string, seq: number, body: unknown) =>
    x(id, seq, { method: 'POST', path: '/api/items/query', requestBody: body })
  const a = read('a', 1, '{"id": 4101}'),
    same = read('b', 2, { id: 4101 }),
    other = read('c', 3, '{"id":4102}')
  const { f } = graphOf([a, same, other])
  assert.equal(isReadbackOfAnchor(a, same, f(a), f(same)), true)
  assert.equal(isReadbackOfAnchor(a, other, f(a), f(other)), false)
})
