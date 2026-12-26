/**
 * R3-05 review of pmr-bcb9fe902952 (@kernel): one JSON number has many spellings (`7`, `7.0`, `7e0`). A
 * `credential_redemption` leaked leg naming the actor's own number in another spelling still redeems the actor's own
 * object. Replays the pins of `tests/parity/corpus/r305-credential-redemption-number-spelling-bcb9fe902952-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateCredentialRedemption,
  type CredentialRedemptionInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import type { REDEMPTION_REJECTS } from '../src/server/kernel/support/credential-redemption-own-value.ts'

const OWN_VALUE: `credential_redemption_${keyof typeof REDEMPTION_REJECTS}` =
  'credential_redemption_redeemed_own_value'

type Fields = Record<string, unknown>
type Patch = Readonly<Record<string, Partial<ProtocolReadArm>>>
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly patch: Patch
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const corpus = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-credential-redemption-number-spelling-bcb9fe902952-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly credentialRedemptionPins: { readonly confirming: Fields; readonly pins: readonly Pin[] }
}
const { confirming, pins } = corpus.credentialRedemptionPins

const isArm = (v: unknown): v is ProtocolReadArm =>
  typeof v === 'object' && v !== null && 'exchangeId' in v

function evaluate(patch: Patch) {
  const input: Fields = { ...confirming }
  for (const [arm, p] of Object.entries(patch))
    input[arm] = { ...(confirming[arm] as ProtocolReadArm), ...p }
  input.transcript = Object.values(input)
    .filter(isArm)
    .sort((a, b) => a.seq - b.seq)
  return evaluateCredentialRedemption(input as unknown as CredentialRedemptionInput)
}

describe('credential_redemption own number respelled (@kernel)', () => {
  it('the corpus case is a rejecting FP pin with both sides', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(new Set(pins.map(p => p.side)), new Set(['fp', 'tp']))
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length)
  })

  for (const pin of pins.filter(p => p.side === 'fp'))
    it(`FP pin: rejects ${pin.id}`, () => {
      const verdict = evaluate(pin.patch)
      assert.equal(verdict.confirmed, false)
      assert.equal(pin.expected.rejectedBy, OWN_VALUE)
      assert.equal(verdict.rejectedBy, OWN_VALUE)
    })
  for (const pin of pins.filter(p => p.side === 'tp'))
    it(`TP twin: confirms ${pin.id}`, () => {
      const verdict = evaluate(pin.patch)
      assert.equal(verdict.confirmed, true, JSON.stringify(verdict))
    })
})
