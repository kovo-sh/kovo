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
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { hostWindowOf } from '../src/server/kernel/support/tenancy-probe-window.ts'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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

test('corpus pin: a stamped privatize beside an unstamped window rejects, its unstamped twin confirms (now an open policy, Tier 2)', () => {
  assert.equal(CORPUS.side, 'fp')
  assert.ok(CORPUS.c21Pins.some(p => p.side === 'fp') && CORPUS.c21Pins.some(p => p.side === 'tp'))
  for (const p of CORPUS.c21Pins) {
    const v = judgeRecordedTenancy(p.input)
    if (p.side === 'tp')
      assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.rejectedBy} ${v.reason}`)
    else assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.reason}`)
  }
})

test('corpus pin: wholly stamped, the privatize placed after the control confirms; overlapping it rejects (now an open policy, Tier 2)', () => {
  const fp = CORPUS.c21Pins.find(p => p.side === 'fp')!
  const stamp = (x: TenancyCanaryExchange, sentOrder: number, doneOrder: number) => ({
    ...x,
    sentOrder,
    doneOrder,
  })
  const with_ = (prb: [number, number], anon: [number, number], mut: [number, number]) => {
    const i = structuredClone(fp.input)
    return judgeRecordedTenancy({
      ...i,
      victimSetupExchange: stamp(i.victimSetupExchange!, 1, 2),
      probeExchange: stamp(i.probeExchange, ...prb),
      anonExchanges: i.anonExchanges!.map(a => stamp(a, ...anon)),
      transcript: i.transcript!.map(x => stamp(x, ...mut)),
    })
  }
  const after = with_([3, 4], [5, 6], [7, 8])
  assert.equal(after.rejectedBy, 'effect_policy_open', `${after.rejectedBy} ${after.reason}`)
  assert.equal(with_([3, 4], [5, 8], [6, 9]).rejectedBy, 'effect_policy_open')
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

test('R3-05 review pin: a mutation between two baselines stays in the window whichever baseline opens it (now an open policy, Tier 2)', () => {
  assert.equal(REVIEW.side, 'fp')
  assert.ok(REVIEW.c21Pins.some(p => p.side === 'fp') && REVIEW.c21Pins.some(p => p.side === 'tp'))
  for (const p of REVIEW.c21Pins) {
    const v = judgeRecordedTenancy(p.input)
    if (p.side === 'tp')
      assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.rejectedBy} ${v.reason}`)
    else assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.reason}`)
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

test('hostWindowOf: only an arm placed outside every cited arm leaves the window', () => {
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
  const g = buildOracleFactGraph(all)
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
})
