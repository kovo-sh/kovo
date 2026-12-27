/**
 * R3-05 review of c60-e6da52db78: `inRunMintedCanaries` drops values the ledger also registers under a pre-existing
 * purpose. Causal grant provenance folds `hostMinted` case, so a case-variant `grant_seed` spelling of the same planted
 * marker must still exclude the `victim_seed` copy (fail closed). Replays the corpus `c21Pins` against the real oracle.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: TenancyCanaryInput
  readonly expectedRejectedBy?: string
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-c60-e6da52db78-review-case-variant-grant-seed-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

test('case-variant planted grant_seed spelling vetoes; in-run-only victim_seed clean twin confirms', () => {
  assert.equal(CORPUS.side, 'fp')
  assert.ok(CORPUS.c21Pins.some(p => p.side === 'fp') && CORPUS.c21Pins.some(p => p.side === 'tp'))
  for (const p of CORPUS.c21Pins) {
    const v = judgeRecordedTenancy(p.input)
    if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
    else {
      assert.equal(v.confirmed, false, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      assert.match(v.reason, /causal grant provenance unattested_cross_tenant_link shared#1/)
    }
  }
})
