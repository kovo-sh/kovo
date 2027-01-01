/**
 * c60-ff122bee44 (@kernel): a `credential_redemption` denied control (`actorBaselineDenied`, `anonControl`, `ownProbe`)
 * must send the probe's own body: a refusal on another project says nothing about the probe's. The redemption twins
 * still differ in the client and secret leaves the oracle binds itself. Replays the pins of
 * `tests/parity/corpus/v007-fp-reauth-control-body-binding-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateCredentialRedemption,
  type CrCode,
  type CredentialRedemptionInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

const rejectCode = (code: CrCode) => `credential_redemption_${code}`

type Fields = Readonly<Record<string, unknown>>
type Patch = Readonly<Record<string, Partial<ProtocolReadArm>>>
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly patch: Patch
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/v007-fp-reauth-control-body-binding-fp.json', import.meta.url),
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
  const input: Record<string, unknown> = { ...confirming }
  for (const [arm, p] of Object.entries(patch))
    input[arm] = { ...(confirming[arm] as ProtocolReadArm), ...p }
  input.transcript = Object.values(input)
    .filter(isArm)
    .sort((a, b) => a.seq - b.seq)
  return evaluateCredentialRedemption(input as unknown as CredentialRedemptionInput)
}

describe('credential_redemption denied-control body binding (@kernel)', () => {
  it('the corpus case is a rejecting FP pin covering each denied control alone, with TP twins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    const lone = pins
      .filter(p => p.side === 'fp' && Object.keys(p.patch).length === 1)
      .flatMap(p => Object.keys(p.patch))
    assert.deepEqual(new Set(lone), new Set(['actorBaselineDenied', 'anonControl', 'ownProbe']))
    assert.ok(pins.some(p => p.side === 'tp'))
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length)
  })

  for (const pin of pins.filter(p => p.side === 'fp'))
    it(`FP pin: rejects ${pin.id}`, () => {
      const verdict = evaluate(pin.patch)
      assert.equal(pin.expected.confirmed, false)
      assert.equal(pin.expected.rejectedBy, rejectCode('target_mismatch'))
      assert.equal(verdict.confirmed, false)
      assert.equal(verdict.rejectedBy, pin.expected.rejectedBy)
    })
  for (const pin of pins.filter(p => p.side === 'tp'))
    it(`TP twin: confirms ${pin.id}`, () => {
      const verdict = evaluate(pin.patch)
      assert.equal(pin.expected.confirmed, true)
      assert.equal(verdict.confirmed, true, JSON.stringify(verdict))
    })

  it('a wrong-secret twin with another body shape than its redemption still rejects', () => {
    const wrong = confirming.wrongSecretControl as ProtocolReadArm
    const verdict = evaluate({
      wrongSecretControl: { requestBody: `${String(wrong.requestBody)}&extra=1` },
    })
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, rejectCode('wrong_secret_twin_mismatch'))
  })
})
