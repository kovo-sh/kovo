// @kernel
/**
 * QA-00A3229A9-N12 independent R3-05 review pin: `temporal_revocation` `share_revoke` binds a retained leaf to the
 * revoked target only when the served body and both refusal bodies were observed whole. A partially observed served
 * body whose decoded prefix carries the retained leaf stays a non-confirming gap; the observed clean twin confirms.
 * Runner for `r305-qa-00a3229a9-n12-review-share-revoke-partial-target-fp` (`c23Pins`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const CASE_ID = 'r305-qa-00a3229a9-n12-review-share-revoke-partial-target-fp'
const pinCase = JSON.parse(
  readFileSync(
    join(
      resolve(dirname(fileURLToPath(import.meta.url)), '..'),
      'tests',
      'parity',
      'corpus',
      `${CASE_ID}.json`,
    ),
    'utf8',
  ),
) as { id: string; side: string; expected: { confirmed: boolean }; c23Pins: readonly Pin[] }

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

describe('temporal_revocation share_revoke partial target body review pins (@kernel)', () => {
  it('the corpus case is a rejecting FP case with a confirming clean twin', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 6)
    assert.ok(pinCase.c23Pins.some(p => p.side === 'tp'))
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateUniversalImpact(brand(p.request))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      if (p.expected.rejectedBy === 'grant_witness_leaves_truncated')
        assert.notEqual(classifyKernelRejectCode(v.rejectedBy!), 'refuted')
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false, `${p.id}: unbranded JSON`)
    })
  }
})
