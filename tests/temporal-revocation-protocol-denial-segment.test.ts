// @kernel
/**
 * R3-05 review of FIX-P0-PMR-D19FFDA24976: a grammar OAuth2 / SAML challenge whose target is not a positional auth
 * page still never confirms the temporal_revocation cookie-auth refusal arm when any path segment is a shared-table
 * denial / step-up / error / callback / session segment (read per segment through the shared `authSinkPathKind` table in core/http/next-flight.ts).
 * Replays `r305-pmr-d19-review-protocol-denial-segment-fp` through the universal and direct oracle entry points.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  settleLegacyTemporalPin,
  TEMPORAL_CAUSAL_ADAPTER,
  type LegacyTemporalArm as WitnessedWireExchange,
  type LegacyTemporalInput as TemporalRevocationInput,
} from './helpers/temporal-legacy-causal.ts'

const CASE_ID = 'r305-pmr-d19-review-protocol-denial-segment-fp'
const settle = (i: TemporalRevocationInput) => settleLegacyTemporalPin(CASE_ID, i)
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: { readonly oracle: string; readonly input: TemporalRevocationInput }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

const pinCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as PinCase

describe('temporal_revocation: protocol challenge on a denial / step-up auth segment never witnesses revocation (@kernel)', () => {
  it('corpus case is a rejecting FP case covering both reviewed files', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(TEMPORAL_CAUSAL_ADAPTER))
    assert.ok(pinCase.covers.files.includes('src/server/core/http/next-flight.ts'))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 5)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 3)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = p.request
      const v = settle(req.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
    })
  }
})
