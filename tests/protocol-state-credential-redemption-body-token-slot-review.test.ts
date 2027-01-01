/**
 * R3-05 review of c60-ff122bee44 (@kernel): a `credential_redemption` round whose credential rides the request body
 * (RFC 6750 §2.2) differs from its denied controls at that one slot and still confirms; any other body difference
 * rejects. Replays the pins of `tests/parity/corpus/r305-v007-redemption-body-token-slot-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateCredentialRedemption,
  type CredentialRedemptionInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly patch: Readonly<Record<string, Partial<ProtocolReadArm>>>
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const { credentialRedemptionPins: corpus } = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-v007-redemption-body-token-slot-fp.json', import.meta.url),
    'utf8',
  ),
) as {
  readonly credentialRedemptionPins: {
    readonly confirming: Readonly<Record<string, unknown>>
    readonly pins: readonly Pin[]
  }
}

const isArm = (v: unknown): v is ProtocolReadArm =>
  typeof v === 'object' && v !== null && 'exchangeId' in v

function evaluate(patch: Pin['patch']) {
  const input: Record<string, unknown> = { ...corpus.confirming }
  for (const [arm, p] of Object.entries(patch))
    input[arm] = { ...(input[arm] as ProtocolReadArm), ...p }
  const transcript = Object.values(input).filter(isArm)
  return evaluateCredentialRedemption({
    ...input,
    transcript,
  } as unknown as CredentialRedemptionInput)
}

describe('credential_redemption body credential slot (@kernel)', () => {
  for (const pin of corpus.pins)
    it(`${pin.side} pin: ${pin.id}`, () => {
      const verdict = evaluate(pin.patch)
      assert.equal(pin.expected.confirmed, pin.side === 'tp')
      assert.equal(verdict.confirmed, pin.expected.confirmed, JSON.stringify(verdict))
      assert.equal(verdict.rejectedBy ?? null, pin.expected.rejectedBy)
    })
})
