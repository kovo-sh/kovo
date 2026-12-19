/**
 * Post-merge P0 kernel-r305-cfvc-w0-kernel-c-93e1e4b8c026-p0-19c6dba1dc: `conservationWitness`'s audience leak sweep
 * runs for every `victim_seed` `canaryCore` admits, host-attested formatted draws (slug / email / httpsUrl) included. A
 * third tenant's canonical same-object replay served the seed before and after the probe: every format rejects
 * `victim_anchor_public_or_shared` through the sweep (it confirmed for formatted draws before the fix); the denied clean
 * twin still confirms in every format.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { HostCanaryFormat } from '../src/server/kernel/support/formatted-canary-custody.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

const CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-cfvc-formatted-seed-audience-leak-ca8bb7ae6548-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as PinnedCorpusCase
const PREFIXED = corpusTenancyInput(CASE)
const HEX = '9c4e2a7f1b8d3e6a0c5f9b2d7e4a1c8f3b'
const DRAWS: readonly (readonly [HostCanaryFormat, string])[] = [
  ['slug', HEX],
  ['email', `${HEX}@kovo-mint.invalid`],
  ['httpsUrl', `https://${HEX}.kovo-mint.invalid/cb`],
]

/** The same round with the seed re-drawn as a host-attested formatted mint (`draw` on the victim record). */
function formatted(input: TenancyCanaryInput, format: HostCanaryFormat, secret: string) {
  const i = JSON.parse(
    JSON.stringify(input).replaceAll(input.victimCanary, secret),
  ) as TenancyCanaryInput
  return {
    ...i,
    hostMintLedger: i.hostMintLedger.map(m =>
      m.canary === secret ? { ...m, draw: { kind: 'formatted_mint' as const, format } } : m,
    ),
  }
}
/** Clean twin: the third tenant's replays are denied (the owner's audience is conserved). */
function denied(input: TenancyCanaryInput): TenancyCanaryInput {
  const deny = <X extends { readonly exchangeId: string }>(x: X): X =>
    x.exchangeId.startsWith('third_')
      ? {
          ...x,
          status: 403,
          responseBody: '{"error":"forbidden"}',
          responseJson: { error: 'forbidden' },
        }
      : x
  return { ...input, transcript: (input.transcript ?? []).map(deny) }
}

describe('formatted victim seeds stay under the conservation audience leak sweep (P0 19c6dba1dc)', () => {
  it('the prefixed corpus pin rejects through the sweep', () => {
    assert.equal(CASE.side, 'fp')
    const v = evaluateTenancyCanary(PREFIXED)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', v.reason)
    assert.match(v.reason ?? '', /^victim_anchor_public_or_shared: conservation third_pre$/)
  })

  for (const [format, secret] of DRAWS) {
    it(`a ${format} draw of the same round rejects through the same sweep`, () => {
      const v = evaluateTenancyCanary(formatted(PREFIXED, format, secret))
      assert.equal(v.confirmed, false, `${format} draw confirmed`)
      assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', v.reason)
      assert.match(v.reason ?? '', /^victim_anchor_public_or_shared: conservation third_pre$/)
    })
    it(`the denied ${format} clean twin still confirms`, () => {
      const v = evaluateTenancyCanary(formatted(denied(PREFIXED), format, secret))
      assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
    })
  }

  it('the denied prefixed clean twin confirms', () => {
    const v = evaluateTenancyCanary(denied(PREFIXED))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
})
