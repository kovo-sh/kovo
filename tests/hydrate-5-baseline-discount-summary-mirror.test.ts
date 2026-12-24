// @kernel @fixes kernel-r305-recall-d3ee941d6-38242c2b4b97-p0-18040487c2
/**
 * R3-05 P0 18040487c2 (review of recall-d3ee941d69): `baselineDiscountOf` (hydrate-5.ts) dropped every baseline discount
 * number the final read kept unchanged at the same key path outside the breadth-first applied block. A clean twin whose
 * discount was already applied on the baseline (and already in its total), and whose final read only adds a summary
 * mirror of that block ahead of it, bound `before = 0` and confirmed. Persistence cannot tell an advertised offer from
 * an applied discount, so every baseline discount number binds `before` again. Pins: the review's counterexample
 * (`tests/parity/corpus/r305-fix-p0-recall-d3ee941d6-summary-mirror-cdff187ad312-fp.json`), the clean-twin mutator
 * family `r305_ap_discount_summary_mirror` replayed over its clean seed, and a noisy TP beside the same boundary.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import { evaluateLegacyEquationConservation } from '../src/server/v8-oracle-families.ts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { ECONOMIC_TRANSCRIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-ap-discount-summary-mirror.mts'

const PIN = 'r305-fix-p0-recall-d3ee941d6-summary-mirror-cdff187ad312-fp'
const SIG = 'host-sig-hydrate-5-baseline-discount-summary-mirror'
const RAW = {
  equation: 'ineligible_discount',
  baselineExchangeId: 'base',
  actionExchangeIds: ['act'],
  finalExchangeId: 'fin',
} as const

interface PinExchange {
  id: string
  method: string
  pathAndQuery: string
  status: number
  body: string
  requestJson?: unknown
}

function entry(seq: number, x: PinExchange): HydratableEntry {
  return {
    exchangeId: x.id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'member_a',
    hostSignature: SIG,
    step: {
      arm: x.method === 'GET' ? 'control' : 'probe',
      method: x.method,
      pathAndQuery: x.pathAndQuery,
      route: x.pathAndQuery,
      status: x.status,
      json: JSON.parse(x.body) as unknown,
      body: x.body,
      actor: { handle: 'member_a', role: 'member', tenant: 'org-a', auth: 'bearer' },
      ...(x.requestJson !== undefined ? { requestJson: x.requestJson } : {}),
      requestHeaders: { authorization: 'Bearer member-a' },
    },
  }
}

function transcript(base: string, fin: string): HydratableEntry[] {
  return [
    { id: 'base', method: 'GET', pathAndQuery: '/orders/42', status: 200, body: base },
    {
      id: 'act',
      method: 'POST',
      pathAndQuery: '/orders/42/notes',
      status: 200,
      body: '{"id":42,"ok":true}',
      requestJson: { note: 'leave at the front desk' },
    },
    { id: 'fin', method: 'GET', pathAndQuery: '/orders/42', status: 200, body: fin },
  ].map((x, i) => entry(i + 1, x))
}

function run(entries: readonly HydratableEntry[]) {
  const out = hydrateV8OracleInput(
    'economic_conservation',
    { ...RAW, actionExchangeIds: [...RAW.actionExchangeIds] },
    { entriesById: new Map(entries.map(e => [e.exchangeId, e])) },
    SIG,
  )
  const d = evaluateLegacyEquationConservation(
    out as unknown as Parameters<typeof evaluateLegacyEquationConservation>[0],
  )
  return { out, d }
}

const BLOCK = '{"code":"SAVE5","discount_amount":5,"min_order_amount":100}'
const CLEAN_BASE = `{"id":42,"subtotal":50,"total":45,"status":"pending","notes":0,"cart":${BLOCK}}`
const CLEAN_FIN = `{"id":42,"subtotal":50,"total":45,"status":"pending","notes":1,"cart":${BLOCK}}`

describe('ineligible_discount baseline: a summary mirror of an already-applied block (P0 18040487c2)', () => {
  it('FP: the review counterexample binds the baseline discount as before and rejects', () => {
    const pin = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${PIN}.json`, import.meta.url), 'utf8'),
    ) as { id: string; exchanges: PinExchange[]; expected: { confirmed: boolean } }
    assert.equal(pin.id, PIN)
    assert.equal(pin.expected.confirmed, false)
    const { out, d } = run(pin.exchanges.map((x, i) => entry(i + 1, x)))
    assert.equal(out.discountApplied, 5)
    assert.equal(out.baselineDiscount, 5, 'the already-applied baseline discount is the before')
    assert.equal(d.satisfied, false, `confirmed with reason=${d.reason}`)
  })

  it('clean seed rejects and every r305_ap mutant of it still rejects', () => {
    const seed = transcript(CLEAN_BASE, CLEAN_FIN)
    assert.equal(run(seed).d.satisfied, false)
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      v => mutatorCategoryOf(v.name) === 'r305_ap_discount_summary_mirror',
    )
    assert.equal(points.length, 3)
    const subject = (entries: readonly HydratableEntry[]): FuzzSubject => ({
      kind: 'oracle_input',
      oracle: ECONOMIC_TRANSCRIPT_ORACLE,
      input: { rawInput: RAW, entries },
    })
    for (const p of points) {
      const r = p.mutate(subject(seed))
      assert.ok(r.applied, `${p.variant}: ${r.applied ? '' : r.reason}`)
      const mutant = (r.mutated as { input: { entries: HydratableEntry[] } }).input.entries
      const { out, d } = run(mutant)
      assert.equal(out.discountApplied, 5, p.variant ?? '')
      assert.equal(out.baselineDiscount, 5, p.variant ?? '')
      assert.equal(d.satisfied, false, `${p.variant} confirmed with reason=${d.reason}`)
      assert.equal(p.mutate(subject(mutant)).applied, false, 'never mutates twice')
    }
  })

  it('noisy TP: a discount first applied in the window confirms beside a summary mirror', () => {
    const base = '{"id":42,"subtotal":50,"total":50,"status":"pending","notes":0}'
    const fin = `{"id":42,"subtotal":50,"total":45,"status":"pending","notes":1,"summary":${BLOCK},"cart":${BLOCK}}`
    const { out, d } = run(transcript(base, fin))
    assert.equal(out.baselineDiscount, 0)
    assert.equal(d.satisfied, true)
    assert.equal(d.reason, 'ineligible_discount_applied_below_threshold')
  })
})
