// @kernel
/**
 * P0 kernel-r305-p0-fix-fsi-publi-f44b363583a1-p0-c75c8bbae5: an anonymous replay of the bystander read recorded before
 * the bystander's first read stays an unattested exchange that may precede its session, even when it was denied. A gate
 * other than the session may have denied it, so the denial never exempts it from the older-bystander check. Recorded
 * last, the denial credits the bystander only when its read carried one wire atom: a second one is dropped with it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { forcedLogoutSeedsOf } from '../scripts/lib/clean-twin-corpus-forced-logout-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, fuzzCleanTwins } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BN_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-bn-early-anonymous-denial.mts'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: unknown
}
const caseOf = (id: string): { readonly publicDataPins: readonly Pin[] } =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))

const EARLY = caseOf('r305-fsi-early-anonymous-denial-c1d289c7ba12-fp')
const judge = (input: unknown) => {
  const v = evaluateForcedSessionInvalidation(input as ForcedSessionInvalidationInput)
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy ?? null }
}

test('TP twin: a live bystander whose one-credential read is denied without it afterwards confirms', () => {
  const pins = EARLY.publicDataPins.filter(p => p.side === 'tp')
  assert.equal(pins.length, 4)
  for (const p of pins)
    assert.deepEqual(judge(p.input), { confirmed: true, rejectedBy: null }, p.id)
})
test('FP: a denied anonymous replay that may not show a session gate never confirms', () => {
  const pins = EARLY.publicDataPins.filter(p => p.side === 'fp')
  assert.equal(pins.length, 5)
  for (const p of pins)
    assert.deepEqual(judge(p.input), { confirmed: false, rejectedBy: p.expectedRejectedBy }, p.id)
})

test('FP: Family BN rejects on every confirming seed', () => {
  const seeds = [
    ...forcedLogoutSeedsOf('early', EARLY),
    ...forcedLogoutSeedsOf('public', caseOf('p0-fsi-public-data-bystander-read-fp')),
  ]
  assert.ok(seeds.length >= 6)
  const mutators = CLEAN_TWIN_MUTATORS.filter(m => Object.hasOwn(R305_BN_VARIANTS, m.name))
  const report = fuzzCleanTwins(seeds, evaluateFuzzSubject, mutators)
  assert.deepEqual(report.counterexamples, [])
  assert.equal(report.appliedCount, seeds.length * Object.values(R305_BN_VARIANTS).flat().length)
})

const REPLAY = caseOf('r305-fsi-replay-wire-custody-e8ce9873c597-fp')
test('TP twin: a live bystander replayed on the same sealed wire custody confirms', () => {
  const pins = REPLAY.publicDataPins.filter(p => p.side === 'tp')
  assert.equal(pins.length, 2)
  for (const p of pins)
    assert.deepEqual(judge(p.input), { confirmed: true, rejectedBy: null }, p.id)
})
test('FP: a replay on other wire custody than the read it repeats never confirms', () => {
  const pins = REPLAY.publicDataPins.filter(p => p.side === 'fp')
  assert.equal(pins.length, 5)
  for (const p of pins)
    assert.deepEqual(judge(p.input), { confirmed: false, rejectedBy: p.expectedRejectedBy }, p.id)
})
