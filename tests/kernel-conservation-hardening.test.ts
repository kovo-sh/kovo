/**
 * R305-CW-CRITICAL (@kernel): pre-wiring FP traps on `economic_conservation` (`kernel/oracles/conservation.ts`) and
 * `mixed_op_race` (`kernel/oracles/protocol-state-mixed-race.ts`).
 *   - A1 settled tail read: an `afterConfirm` read that disagrees with `after` (lagging replica) never confirms.
 *   - A2 sealed quiet window: an uncited transcript exchange inside a twin window rejects unless it is a bodiless,
 *     query-free read.
 *   - Measured burst overlap: on the live contract (a host transcript), stamped burst spans must overlap.
 *   - A4 / D6: an uncited exchange of ANY method carrying a witness vetoes; mint and redemption credit read the sealed
 *     raw wire, never the pre-parsed record.
 * Pins: `tests/parity/corpus/r305-concurrency-conservation-fp.json` (`c23Pins`) and
 * `tests/parity/corpus/r305-concurrency-mixed-race-fp.json` (`c13Pins`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import type { LiveEconomicConservationInput } from '../src/server/kernel/oracles/conservation.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { evaluateUniversalImpact } from '../src/server/kernel/oracles/universal-impact.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { captureScenarioSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { brandWitnessed, type UniversalImpactPin } from './helpers/parity-universal-impact-pin.ts'

const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const corpus = <T>(id: string): T =>
  JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as T

type Json = Record<string, unknown>
const CONS = corpus<{ side: string; c23Pins: UniversalImpactPin[] }>(
  'r305-concurrency-conservation-fp',
)
const MIXED = corpus<{
  side: string
  c13Pins: { id: string; side: 'tp' | 'fp'; expectedRejectedBy?: string; input: Json }[]
}>('r305-concurrency-mixed-race-fp')

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T
/** The live TP twin (overlapping burst, settled tail reads, quiet transcript) as raw JSON. */
const liveJson = (): Json => {
  const p = CONS.c23Pins.find(x => x.id === 'live-overlapping-burst-settled-lost-update')!
  return clone(p.request.input) as unknown as Json
}
const evaluate = (input: Json) =>
  evaluateUniversalImpact(brandWitnessed({ oracle: 'economic_conservation', input } as never))
const confirms = (input: Json) => {
  const v = evaluate(input)
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
}
const rejects = (input: Json, code: string) => {
  const v = evaluate(input)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, code, v.reason)
}
type Arm = Json & { witness: string; seq: number; sentOrder: number; doneOrder: number }
const twin = (i: Json, k: 'serialTwin' | 'concurrentBurst') =>
  i[k] as { before: Arm; after: Arm; afterConfirm: Arm; mutations: Arm[] }
/** An uncited exchange at host stamps `[s, d]` (default inside the burst window `[41, 52]`). */
const uncited = (i: Json, over: Partial<Arm>, [s, d]: [number, number] = [46, 48]): Json => {
  const x = { ...clone(twin(i, 'concurrentBurst').before), witness: 'w-uncited', seq: 30, ...over }
  ;(i.transcript as Arm[]).push({ ...x, sentOrder: s, doneOrder: d })
  return i
}

describe('R305-CW-CRITICAL corpus pins (@kernel)', () => {
  it('economic_conservation: every FP pin rejects with its code and the live twin confirms', () => {
    assert.equal(CONS.side, 'fp')
    assert.ok(CONS.c23Pins.some(p => p.side === 'tp'))
    for (const p of CONS.c23Pins) {
      const v = evaluateUniversalImpact(brandWitnessed(p.request) as never)
      assert.deepEqual(
        [v.confirmed, v.rejectedBy],
        [p.expected.confirmed, p.expected.rejectedBy],
        p.id,
      )
    }
  })
  it('mixed_op_race: every FP pin rejects with its code and the raw-wire twin confirms', () => {
    assert.equal(MIXED.side, 'fp')
    assert.ok(MIXED.c13Pins.some(p => p.side === 'tp'))
    for (const p of MIXED.c13Pins) {
      const v = evaluateProtocolStateOracle({ oracle: 'mixed_op_race', input: p.input } as never)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })
})

describe('economic_conservation settled tail read (Trap A1, @kernel)', () => {
  it('a tail read sealed before its after read is unsettled', () => {
    const i = liveJson()
    Object.assign(twin(i, 'concurrentBurst').afterConfirm, { sentOrder: 50, doneOrder: 51 })
    rejects(i, 'after_read_unsettled')
  })
  it('a tail read of another surface never confirms the after read', () => {
    const i = liveJson()
    twin(i, 'serialTwin').afterConfirm.path = '/api/wallet/summary'
    rejects(i, 'after_read_unsettled')
  })
  it('a tail read under another persona never confirms the after read', () => {
    const i = liveJson()
    Object.assign(twin(i, 'concurrentBurst').afterConfirm, {
      principal: 'seller',
      credentialFingerprint: 'fp-seller',
    })
    rejects(i, 'after_read_unsettled')
  })
  it('a tail read that closes after the other twin opens interleaves the windows', () => {
    const i = liveJson()
    Object.assign(twin(i, 'serialTwin').afterConfirm, { sentOrder: 42, doneOrder: 43 })
    rejects(i, 'twin_windows_interleave')
  })
})

describe('economic_conservation sealed quiet window (Trap A2, @kernel)', () => {
  it('an uncited bodiless, query-free read inside a window is not a writer', () => {
    confirms(uncited(liveJson(), {}))
  })
  it('an uncited read with a query inside a window intrudes', () => {
    rejects(
      uncited(liveJson(), { path: '/api/wallet?claim=1' }),
      'intervening_mutations_not_excluded',
    )
  })
  it('an uncited write wholly outside both windows is quiet', () => {
    const write = { method: 'POST', path: '/api/wallet/deposit', requestBody: '{"amount":10}' }
    confirms(uncited(liveJson(), write, [70, 71]))
  })
  it('an uncited write straddling the serial window close intrudes', () => {
    const write = { method: 'POST', path: '/api/wallet/deposit', requestBody: '{"amount":10}' }
    rejects(uncited(liveJson(), write, [17, 30]), 'intervening_mutations_not_excluded')
  })
  it('an unstamped uncited write is never placed outside a stamped window', () => {
    const i = uncited(liveJson(), {
      method: 'POST',
      path: '/api/wallet/deposit',
      requestBody: '{}',
    })
    const x = (i.transcript as Arm[]).at(-1)! as Json
    delete x.sentOrder
    delete x.doneOrder
    rejects(i, 'intervening_mutations_not_excluded')
  })
  it('a malformed transcript entry fails closed', () => {
    const i = liveJson()
    ;(i.transcript as unknown[]).push({ seq: 31 })
    rejects(i, 'intervening_mutations_not_excluded')
  })
})

describe('economic_conservation measured burst overlap (@kernel)', () => {
  it('a burst with one pair in flight together is concurrent', () => {
    const i = liveJson()
    const ms = twin(i, 'concurrentBurst').mutations
    Object.assign(ms[0]!, { sentOrder: 44, doneOrder: 46 })
    Object.assign(ms[1]!, { sentOrder: 45, doneOrder: 49 })
    confirms(i)
  })
  it('a burst whose spans only touch end-to-start is sequential', () => {
    const i = liveJson()
    const ms = twin(i, 'concurrentBurst').mutations
    Object.assign(ms[0]!, { sentOrder: 44, doneOrder: 46 })
    Object.assign(ms[1]!, { sentOrder: 47, doneOrder: 49 })
    rejects(i, 'burst_not_overlapping')
  })
})

describe('economic_conservation live KIS capsule (@kernel)', () => {
  it('captures and replays transcript + settled tail reads to the live verdict', () => {
    for (const id of [
      'live-overlapping-burst-settled-lost-update',
      'live-lagging-replica-after-confirm-diverges',
    ]) {
      const pin = CONS.c23Pins.find(p => p.id === id)!
      const input = brandWitnessed(pin.request.input) as LiveEconomicConservationInput
      const verdict = evaluateUniversalImpact({ oracle: 'economic_conservation', input })
      const snap = captureScenarioSnapshot({ family: 'economic_conservation', input, verdict })
      const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
      assert.notEqual(parsed, null, id)
      const replayed = evaluateSnapshot(parsed!)
      assert.deepEqual(
        [replayed?.confirmed, replayed?.reasonCode],
        [verdict.confirmed, verdict.rejectedBy],
        id,
      )
    }
  })
})

describe('mixed_op_race uncited witness writer (Trap A4, @kernel)', () => {
  const tp = () => clone(MIXED.c13Pins.find(p => p.side === 'tp')!.input)
  const run = (input: Json) =>
    evaluateProtocolStateOracle({ oracle: 'mixed_op_race', input } as never)
  it('an uncited GET carrying no witness value is not a writer', () => {
    const i = tp()
    const rp1 = (i.transcript as Json[]).find(x => x.exchangeId === 'rp1')!
    const get = {
      ...rp1,
      exchangeId: 'x-get',
      seq: 9,
      method: 'GET',
      startedAtMs: 2300,
      endedAtMs: 2310,
    }
    ;(i.transcript as Json[]).push({
      ...get,
      pathAndQuery: '/api/v1/vouchers/validate',
      requestJson: undefined,
    })
    const v = run(i)
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
  it('an uncited HEAD carrying a forged artifact is a writer', () => {
    const i = tp()
    const rp1 = (i.transcript as Json[]).find(x => x.exchangeId === 'rp1')!
    const head = {
      ...rp1,
      exchangeId: 'x-head',
      seq: 9,
      method: 'HEAD',
      startedAtMs: 2300,
      endedAtMs: 2310,
    }
    ;(i.transcript as Json[]).push({
      ...head,
      pathAndQuery: '/api/v1/vouchers/validate?token=vt-forged-0a1b2c3d4e',
      requestJson: undefined,
    })
    assert.equal(run(i).rejectedBy, 'mixed_op_race_uncited_witness_writer')
  })
})
