/**
 * c60-35db53de21 (@kernel): `credential_redemption` never confirms a leaked leg that redeems the actor's OWN object,
 * whether the actor named it by path segment, query value or JSON number. Replays the pins of
 * `tests/parity/corpus/r305-c60cred-own-object-outside-body-strings-fp.json` on the real kernel; the confirming noisy
 * twins (shared container, route word, digits inside a longer id) sit beside the same boundary.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateCredentialRedemption,
  type CredentialRedemptionInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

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
      './parity/corpus/r305-c60cred-own-object-outside-body-strings-fp.json',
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

describe('credential_redemption own object outside body strings (@kernel)', () => {
  it('the corpus case is a rejecting FP pin with both sides', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(new Set(pins.map(p => p.side)), new Set(['fp', 'tp']))
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length)
  })

  for (const pin of pins)
    it(`${pin.side === 'fp' ? 'rejects' : 'confirms'} ${pin.id}`, () => {
      const verdict = evaluate(pin.patch)
      assert.equal(verdict.confirmed, pin.expected.confirmed, JSON.stringify(verdict))
      if (pin.side === 'fp') assert.equal(verdict.rejectedBy, pin.expected.rejectedBy)
    })
})
