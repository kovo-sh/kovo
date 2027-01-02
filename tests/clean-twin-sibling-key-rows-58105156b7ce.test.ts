/**
 * R3-05 P0 kernel-r305-recall-8f7623ef0-6b6b8272c4f0-p0-23f8b2833f (@kernel): two keys of the actor's own numbered client
 * served as sibling rows are the actor's own object, whether the rows repeat the number or omit it. Replays the pins of
 * `tests/parity/corpus/r305-credential-redemption-sibling-key-rows-58105156b7ce-fp.json` and the sibling-row mutators
 * of Family BO over that case's confirming base.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { credentialRedemptionSeedsOf } from '../scripts/lib/clean-twin-corpus-credential-redemption-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, fuzzCleanTwins } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BO_SIBLING_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-bo-sibling-key-rows-58105156b7ce.mts'
import type { REDEMPTION_REJECTS } from '../src/server/kernel/support/credential-redemption-own-value.ts'

const OWN_VALUE: `credential_redemption_${keyof typeof REDEMPTION_REJECTS}` =
  'credential_redemption_redeemed_own_value'
const FILE = 'r305-credential-redemption-sibling-key-rows-58105156b7ce-fp.json'

type Fields = Readonly<Record<string, unknown>>
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly patch: Readonly<Record<string, Fields>>
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${FILE}`, import.meta.url), 'utf8'),
) as {
  readonly credentialRedemptionPins: {
    readonly confirming: Readonly<Record<string, Fields>>
    readonly pins: readonly Pin[]
  }
}
const { confirming, pins } = corpus.credentialRedemptionPins

function evaluate(patch: Pin['patch']) {
  const input: Record<string, unknown> = { ...confirming }
  for (const [arm, p] of Object.entries(patch)) input[arm] = { ...confirming[arm], ...p }
  input.transcript = Object.values(input)
    .filter((x): x is { seq: number } => typeof x === 'object' && x !== null && 'seq' in x)
    .sort((a, b) => a.seq - b.seq)
  return evaluateFuzzSubject({ kind: 'oracle_input', oracle: 'credential_redemption', input })
}

describe('credential_redemption sibling key rows of an own numbered client (@kernel)', () => {
  it('pins both sides of the boundary', () => {
    assert.deepEqual(new Set(pins.map(p => p.side)), new Set(['fp', 'tp']))
  })
  for (const pin of pins)
    it(`${pin.side === 'fp' ? 'FP pin: rejects' : 'TP twin: confirms'} ${pin.id}`, () => {
      assert.deepEqual(pin.expected, {
        confirmed: pin.side === 'tp',
        rejectedBy: pin.side === 'tp' ? null : OWN_VALUE,
      })
      const { confirmed, rejectedBy } = evaluate(pin.patch)
      assert.deepEqual({ confirmed, rejectedBy }, pin.expected)
    })
  it('Family BO sibling rows: every variant applies to the confirming base and rejects', () => {
    const seeds = credentialRedemptionSeedsOf(FILE, corpus)
    assert.equal(seeds.length, 1)
    const family = CLEAN_TWIN_MUTATORS.filter(m => Object.hasOwn(R305_BO_SIBLING_VARIANTS, m.name))
    const report = fuzzCleanTwins(seeds, evaluateFuzzSubject, family)
    assert.equal(report.appliedCount, Object.values(R305_BO_SIBLING_VARIANTS).flat().length)
    assert.deepEqual(report.counterexamples, [])
    assert.deepEqual(new Set(report.applied.map(a => a.rejectedBy)), new Set([OWN_VALUE]))
  })
})
