// @kernel
/**
 * C60-BATCH-6-ECON-CONSERVATION: `economic_conservation` (`kernel/oracles/conservation.ts`) and its v8 readback
 * binding (`kernel/support/econ-binding.ts`) read host custody only through a sealed `EvidenceView`.
 *   - conservation: one `legacy_host_window` view per evaluation. Twin windows are `view.placeIn` / `view.order`, so a
 *     malformed stamp (one side only, `sent >= done`) is a stamp: a twin whose arms all carry one is unplaced, never
 *     ordered by completion seq. Request identity bodies are `view.rawBodyText`.
 *   - econ-binding: host order is `hostBefore` over a sealed transcript view (completion seq and a host clock that
 *     never inverts it), request bodies are `reqPlane` (raw wire text first; a repeated JSON key binds nothing).
 * The rejecting corpus case `r305-c60-batch-6-econ-conservation-straddle-fp` carries the malformed-stamp variants
 * and the confirming clean twins; this file is its `c23Pins` runner.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import { ctlBound, ranBetweenReads, rbPair } from '../src/server/kernel/support/econ-binding.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const CASE_ID = 'r305-c60-batch-6-econ-conservation-straddle-fp'
const REVIEW_CASE_ID = 'r305-c60-batch-6-review-conservation-mixed-custody-unsealed-arm-fp'
const CORPUS = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
  `${CASE_ID}.json`,
)

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

/** Replace every JSON `witness` handle with a host-sealed witnessed exchange (the c23 corpus convention). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

const pinCase = JSON.parse(readFileSync(CORPUS, 'utf8')) as PinCase
const tpInput = (id: string): EconomicConservationInput =>
  brand(pinCase.c23Pins.find(p => p.id === id)!.request).input as EconomicConservationInput

describe('C60 economic_conservation EvidenceView host order (@kernel)', () => {
  it('the corpus case is a rejecting FP case with malformed-stamp variants and confirming clean twins', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes('src/server/kernel/oracles/conservation.ts'))
    assert.ok(pinCase.covers.files.includes('src/server/kernel/support/econ-binding.ts'))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 4)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateEconomicConservation(req.input as EconomicConservationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false, `${p.id}: unbranded JSON`)
    })
  }
  // Independent R3-05 review pin: mixed custody planes, an unsealed arm, a stamped straddle and witness reuse.
  const review = JSON.parse(
    readFileSync(CORPUS.replace(CASE_ID, REVIEW_CASE_ID), 'utf8'),
  ) as PinCase
  it('the review case is a rejecting FP case with mixed-custody and unsealed-arm variants', () => {
    assert.equal(review.id, REVIEW_CASE_ID)
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.covers.files.includes('src/server/kernel/oracles/conservation.ts'))
    assert.ok(review.c23Pins.filter(p => p.side === 'fp').length >= 5)
    assert.ok(review.c23Pins.filter(p => p.side === 'tp').length >= 1)
  })
  for (const p of review.c23Pins) {
    it(`review ${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateUniversalImpact(brand(p.request))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
    })
  }
  it('a confirmed verdict cites host witness ids for its windows, never raw completion seq', () => {
    const v = evaluateEconomicConservation(tpInput('clean-twin-host-stamped-lost-update'))
    assert.equal(v.confirmed, true, v.reason)
    assert.deepEqual(v.evidence.serialWindow, ['w-s-before', 'w-s-after'])
    assert.deepEqual(v.evidence.burstWindow, ['w-b-before', 'w-b-after'])
  })
  it('an unsealed read (no response status) bounds no window: fails closed before any credit', () => {
    const input = tpInput('clean-twin-unstamped-seq-lost-update')
    const before = sealWitnessedWireExchange({ ...input.serialTwin.before, status: null })
    const v = evaluateEconomicConservation({
      ...input,
      serialTwin: { ...input.serialTwin, before },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'serial_reads_not_monotonic')
  })
  it('body-less identical mutations keep one request identity (absent body reads as empty, not unobserved)', () => {
    const input = tpInput('clean-twin-unstamped-seq-lost-update')
    const strip = (m: WitnessedWireExchange): WitnessedWireExchange => {
      const { requestBody: _drop, ...rest } = m
      return sealWitnessedWireExchange(rest)
    }
    const v = evaluateEconomicConservation({
      ...input,
      serialTwin: { ...input.serialTwin, mutations: input.serialTwin.mutations.map(strip) },
      concurrentBurst: {
        ...input.concurrentBurst,
        mutations: input.concurrentBurst.mutations.map(strip),
      },
    })
    assert.equal(v.confirmed, true, v.reason)
  })
})

const SIG = 'host-sig-0123456789abcdef'
const entry = (
  id: string,
  seq: number,
  ts: number,
  method: string,
  pq: string,
  o: { requestJson?: unknown; requestBody?: string } = {},
): HydratableEntry => ({
  exchangeId: id,
  seq,
  timestampMs: ts,
  origin: 'https://app.target.test',
  hostSignature: SIG,
  step: {
    arm: 'probe',
    method,
    pathAndQuery: pq,
    route: pq.split('?')[0],
    status: method === 'GET' ? 200 : 201,
    json: { ok: true },
    actor: { handle: 'buyer', role: 'member', tenant: 'org_a' },
    ...(o.requestJson === undefined
      ? { requestHeaders: {} }
      : { requestJson: o.requestJson, requestHeaders: { 'content-type': 'application/json' } }),
    ...(o.requestBody === undefined ? {} : { requestBody: o.requestBody }),
  } as HydratableEntry['step'],
})
const readbacks = (es: readonly HydratableEntry[]) => ({
  baseRec: { id: 'base' },
  finRec: { id: 'fin' },
  idx: { entriesById: new Map(es.map(e => [e.exchangeId, e])) },
})
const base = entry('base', 2, 2000, 'GET', '/api/orders/1001')
const fin = entry('fin', 6, 6000, 'GET', '/api/orders/1001')

describe('C60 econ-binding EvidenceView host order and request plane (@kernel)', () => {
  it('TP: readbacks with only exchanges wholly outside their window pair', () => {
    const early = entry('early', 1, 1000, 'POST', '/api/other', { requestJson: { x: true } })
    assert.equal(rbPair(readbacks([early, base, fin])), true)
  })
  it('FP: an exchange whose clock precedes the window but whose completion seq lies inside it is never excused', () => {
    // Before C60 a strictly earlier timestamp alone excused it; the view orders by completion seq under a host
    // clock that never inverts it, so a straddling exchange is inside the window and must bind (it does not).
    const straddle = entry('straddle', 4, 1000, 'POST', '/api/other', {
      requestJson: { x: true },
    })
    assert.equal(rbPair(readbacks([straddle, base, fin])), false)
  })
  it('FP: an exchange with no sequence number never orders against sealed readbacks', () => {
    const { seq: _drop, ...unsequenced } = entry('unseq', 1, 1000, 'POST', '/api/other', {
      requestJson: { x: true },
    })
    assert.equal(rbPair(readbacks([unsequenced, base, fin])), false)
  })

  const refund = (o: { requestJson?: unknown; requestBody?: string }) => {
    const action = entry('refund', 4, 4000, 'POST', '/api/orders/1001/refund', o)
    const c = readbacks([base, action, fin])
    return rbPair(c) && ranBetweenReads(c, { id: 'refund' })
  }
  it('TP: a refund body carrying only its amount (pre-parsed record or raw wire text) binds the window', () => {
    assert.equal(refund({ requestJson: { amount: 5 } }), true)
    assert.equal(refund({ requestJson: { amount: 5 }, requestBody: '{"amount":5}' }), true)
  })
  it('FP: raw wire text wins over the folded record, and a repeated JSON key binds nothing', () => {
    // The folded record shows one number; the wire carried a selector the record dropped.
    assert.equal(
      refund({ requestJson: { amount: 5 }, requestBody: '{"amount":5,"orderId":"o9"}' }),
      false,
    )
    assert.equal(
      refund({ requestJson: { amount: 5 }, requestBody: '{"amount":5,"amount":5}' }),
      false,
    )
  })
  it('FP: a pre-parsed record with no exact wire text (unsafe integer) is unreadable, never "no body"', () => {
    assert.equal(refund({ requestJson: { amount: 5, ref: 2 ** 60 } }), false)
  })
  it('a refund ran between the reads only in strict host order', () => {
    const ran = (seq: number, ts: number): boolean => {
      const action = entry('refund', seq, ts, 'POST', '/api/orders/1001/refund')
      return ranBetweenReads(readbacks([base, action, fin]), { id: 'refund' })
    }
    assert.equal(ran(4, 4000), true)
    assert.equal(ran(1, 1000), false, 'before the baseline read')
    assert.equal(ran(7, 7000), false, 'after the final read')
    assert.equal(ran(4, 1000), false, 'a clock before the window, a completion inside it')
    assert.equal(ranBetweenReads(readbacks([base, fin]), { id: 'refund' }), false, 'no entry')
  })
})

describe('C60 econ-binding ctlBound: excused only past every exact read (R3-05 review, @kernel)', () => {
  const at = (id: string, seq: number, ts: number, method: string, pq: string, arm = 'probe') => {
    const e = entry(id, seq, ts, method, pq)
    return { ...e, step: { ...e.step, arm } } as HydratableEntry
  }
  const bals: Readonly<Record<string, number>> = { before: 100, after: 110, r1: 110, r2: 500 }
  const verify = (rest: readonly HydratableEntry[]): boolean => {
    const before = at('before', 2, 2000, 'GET', '/api/wallets/w1'),
      ctrl = at('ctrl', 3, 3000, 'POST', '/api/wallets/w1/deposit', 'control'),
      after = at('after', 4, 4000, 'GET', '/api/wallets/w1')
    const es = [before, ctrl, after, ...rest]
    return ctlBound(
      [before, after],
      ctrl,
      es,
      e => bals[e.exchangeId] ?? null,
      1e-6,
      () => 10,
      new Set(),
    )
  }
  it('FP: a later exact read straddling an earlier one never stops the window short of it', () => {
    // r2 is sent after r1 but completes first, so neither orders against the other. A reduce-picked "last" read
    // stayed at r1 and excused the unlisted switch that the host clock places before r2.
    const r1 = at('r1', 7, 5000, 'GET', '/api/wallets/w1'),
      r2 = at('r2', 6, 7000, 'GET', '/api/wallets/w1'),
      sw = at('sw', 8, 6000, 'POST', '/api/session/switch')
    assert.equal(verify([r1, r2, sw]), false)
  })
  it('TP: an exchange after every exact read stays excused', () => {
    const r1 = at('r1', 7, 5000, 'GET', '/api/wallets/w1'),
      r2 = at('r2', 6, 7000, 'GET', '/api/wallets/w1'),
      sw = at('sw', 8, 8000, 'POST', '/api/session/switch')
    assert.equal(verify([r1, r2, sw]), true)
  })
})
