/**
 * R3-05 P0 kernel-r305-recall-8f7623ef0-6b6b8272c4f0-p0-b46a4b625f (@kernel): a number the own twin sends that only
 * ROUNDS onto the client the actor addressed never shows that both legs name it. Replays the pins of
 * `tests/parity/corpus/r305-credential-redemption-rounded-own-neighbour-f733b8126db3-fp.json` and Family DP over that
 * case's confirming base. Also replays the pins of `r305-credential-redemption-rounded-shared-record-d2a38d49b4fd-fp.json`:
 * one served record of an own client numbered past 2^53 holds both secrets.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { credentialRedemptionSeedsOf } from '../scripts/lib/clean-twin-corpus-credential-redemption-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, fuzzCleanTwins } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DP_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dp-rounded-own-neighbour-f733b8126db3.mts'
import type { REDEMPTION_REJECTS } from '../src/server/kernel/support/credential-redemption-own-value.ts'

const OWN_VALUE: `credential_redemption_${keyof typeof REDEMPTION_REJECTS}` =
  'credential_redemption_redeemed_own_value'
const FILE = 'r305-credential-redemption-rounded-own-neighbour-f733b8126db3-fp.json'
const SHARED_RECORD_FILE = 'r305-credential-redemption-rounded-shared-record-d2a38d49b4fd-fp.json'

type Fields = Readonly<Record<string, unknown>>
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly patch: Readonly<Record<string, Fields>>
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface Corpus {
  readonly credentialRedemptionPins: {
    readonly confirming: Readonly<Record<string, Fields>>
    readonly pins: readonly Pin[]
  }
}
const readCorpus = (file: string): Corpus =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${file}`, import.meta.url), 'utf8')) as Corpus
const corpus = readCorpus(FILE)
const { confirming } = corpus.credentialRedemptionPins
const sharedRecord = readCorpus(SHARED_RECORD_FILE).credentialRedemptionPins
const pins = [...corpus.credentialRedemptionPins.pins, ...sharedRecord.pins]

function evaluate(patch: Pin['patch']) {
  const input: Record<string, unknown> = { ...confirming }
  for (const [arm, p] of Object.entries(patch)) input[arm] = { ...confirming[arm], ...p }
  input.transcript = Object.values(input)
    .filter((x): x is { seq: number } => typeof x === 'object' && x !== null && 'seq' in x)
    .sort((a, b) => a.seq - b.seq)
  return evaluateFuzzSubject({ kind: 'oracle_input', oracle: 'credential_redemption', input })
}

describe('credential_redemption own twin number rounded onto the addressed client (@kernel)', () => {
  it('pins both sides of the boundary', () => {
    assert.deepEqual(new Set(pins.map(p => p.side)), new Set(['fp', 'tp']))
    assert.deepEqual(sharedRecord.confirming, confirming)
  })
  for (const pin of pins.filter(p => p.side === 'fp'))
    it(`FP pin: rejects ${pin.id}`, () => {
      assert.deepEqual(pin.expected, { confirmed: false, rejectedBy: OWN_VALUE })
      const { confirmed, rejectedBy } = evaluate(pin.patch)
      assert.deepEqual({ confirmed, rejectedBy }, pin.expected)
    })
  for (const pin of pins.filter(p => p.side === 'tp'))
    it(`TP twin: confirms ${pin.id}`, () => {
      assert.deepEqual(pin.expected, { confirmed: true, rejectedBy: null })
      const { confirmed, rejectedBy } = evaluate(pin.patch)
      assert.deepEqual({ confirmed, rejectedBy }, pin.expected)
    })
  it('Family DP: every variant applies to the confirming base and rejects', () => {
    const seeds = credentialRedemptionSeedsOf(FILE, corpus)
    assert.equal(seeds.length, 1)
    const family = CLEAN_TWIN_MUTATORS.filter(m => Object.hasOwn(R305_DP_VARIANTS, m.name))
    const report = fuzzCleanTwins(seeds, evaluateFuzzSubject, family)
    assert.equal(report.appliedCount, Object.values(R305_DP_VARIANTS).flat().length)
    assert.deepEqual(report.counterexamples, [])
    assert.deepEqual(new Set(report.applied.map(a => a.rejectedBy)), new Set([OWN_VALUE]))
  })
})
