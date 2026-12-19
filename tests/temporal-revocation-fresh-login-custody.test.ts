/**
 * GEN10 sign-off P0 `temporal_revocation` `fresh_login_denied` mint binding (@kernel): on a vault-scrubbed request
 * plane the redacted cookie text can never prove the login minted the baseline credential, so the control reads the
 * broker's run-scoped HMAC custody instead (the login's minted `Set-Cookie` atom vs. the baseline's cookie atom).
 * Pins the corpus case `gen10-signoff-fresh-login-custody-fp`: scrubbed password-reset / account-disable twins confirm,
 * and every missing, one-sided, malformed, mismatched, cleared, duplicated or cross-carrier custody rejects.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'gen10-signoff-fresh-login-custody-fp'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const pinCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly Pin[]
}

/** JSON `witness` strings -> host witness brand + seal (deserialized JSON never carries either). */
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
const inputOf = (p: Pin): TemporalRevocationInput =>
  brand(p.request).input as unknown as TemporalRevocationInput
const pin = (id: string): Pin => pinCase.c23Pins.find(p => p.id === id)!

describe('temporal_revocation fresh-login mint custody corpus pins (@kernel)', () => {
  it('corpus case is a rejecting FP case covering the oracle and its mint-binding module', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    for (const f of [
      'src/server/kernel/oracles/temporal-revocation.ts',
      'src/server/kernel/support/fresh-login-mint.ts',
    ])
      assert.ok(pinCase.covers.files.includes(f), f)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 3)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 8)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
      assert.equal(
        evaluateUniversalImpact(p.request).confirmed,
        false,
        'unbranded JSON never confirms',
      )
    })
  }

  it('each scrubbed TP rejects once its custody is dropped (custody is the only binding witness)', () => {
    for (const p of pinCase.c23Pins.filter(x => x.side === 'tp')) {
      const input = inputOf(p)
      const unprojected = { kind: 'unprojected', reason: 'broker_unprojected' } as const
      const v = evaluateTemporalRevocation({
        ...input,
        freshLoginDenied: {
          ...input.freshLoginDenied!,
          custody: { granted: unprojected, baseline: unprojected },
        },
      })
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.rejectedBy, 'fresh_login_granted_not_minting', p.id)
    }
  })

  it('a custody confirmation cites arms by id and never an HMAC or credential value', () => {
    const v = evaluateTemporalRevocation(inputOf(pin('scrubbed-plane-custody-minted-reset')))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence['freshLoginGrantedId'], 'w-g10w2-login-granted')
    assert.doesNotMatch(JSON.stringify(v), /a1a1a1a1|gen10-member-session|fixture-pre-reset-secret/)
  })
})
