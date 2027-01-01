/**
 * The benign-noise lane (`must_preserve` polarity) on the untouched kernel: every noise mutator is realized on the
 * recorded corpus with no clean twin confirming, the lane reports each way it can prove nothing, and a baselined TP cell
 * whose seed no longer confirms (or reaches no verdict) is lost, never dropped or rewritten away.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'

import { NOISE_PRESERVE_MUTATORS } from '../scripts/lib/clean-twin-mutator.mts'
import {
  kisSeedsOf,
  mergeNoiseLanes,
  type NoiseSeed,
  runNoiseLane,
} from '../scripts/lib/clean-twin-noise-lane.mts'
import {
  observeCapsule,
  observeCausalProof,
  type Observation,
} from '../scripts/lib/clean-twin-obligation.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import {
  BASELINE_SCHEMA,
  diffBaseline,
  GATE_SEED,
  nextBaseline,
  SAMPLER,
} from '../scripts/lib/tp-invariance-baseline.mts'
import { runFuzz } from '../scripts/lib/tp-invariance-engine.mts'
import { loadCorpus } from '../scripts/lib/tp-invariance-replay.mts'
import { NO_VERDICT, no, yes } from './helpers/clean-twin-observations.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const corpusSeeds = kisSeedsOf(loadCorpus(ROOT))
const tmp = mkdtempSync(join(tmpdir(), 'clean-twin-noise-lane-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
const gate = { exhaustive: false, seed: GATE_SEED }
/**
 * The gate's draw over one side of the recorded corpus. The lane draws per side and family, so the two sides are the full
 * lane split in half (`mergeNoiseLanes`) and the TP half alone names every TP capsule the CLI's lane draws.
 */
const gateLaneOf = (side: 'tp' | 'fp') =>
  runNoiseLane(
    corpusSeeds.filter(s => s.side === side),
    NOISE_PRESERVE_MUTATORS,
    observeCapsule,
    gate,
  )
const tpLane = gateLaneOf('tp')

// The CLI replays the corpus in its own process: the FP half of the lane runs here meanwhile.
describe('the gate draw over the recorded corpus', { concurrency: 2 }, () => {
  test('real process: a baselined TP capsule with no verdict fails the run and is never rewritten away', async t => {
    const gone = tpLane.unreadable[0]
    if (gone === undefined) return t.skip('every drawn corpus TP capsule reaches a verdict')
    const cell = `noise.${NOISE_PRESERVE_MUTATORS[0]!.name}::${gone.id}`
    const path = join(tmp, 'baseline.json')
    const forged = JSON.stringify({ schema: BASELINE_SCHEMA, sampler: SAMPLER, fn: [], ok: [cell] })
    writeFileSync(path, forged)
    const cli = join(ROOT, 'scripts/kernel-tp-invariance-fuzzer.mts')
    const args = [cli, '--no-combos', '--baseline', path, '--update-baseline']
    const res = await spawnAsync(t, process.execPath, args, { cwd: ROOT, timeout: 30_000 })
    assert.equal(res.status, 1, res.stderr)
    assert.ok(res.stderr.includes(`no verdict tp ${gone.id} (${gone.why})`), res.stderr)
    assert.ok(res.stderr.includes(JSON.stringify({ cell, reason: 'fixture_identity_lost' })))
    assert.match(res.stderr, /baseline not written: refusing to record 1 TP regression/)
    assert.equal(readFileSync(path, 'utf8'), forged)
  })

  test('noise lane: every mutator is realized on the corpus and no rejecting twin starts confirming', () => {
    const lane = mergeNoiseLanes([tpLane, gateLaneOf('fp')])
    assert.deepEqual(lane.idle, [])
    assert.deepEqual(lane.unjudged, [])
    assert.deepEqual(lane.identityMisses, [])
    for (const side of ['tp', 'fp'] as const)
      assert.ok(
        lane.cells.some(c => c.side === side && c.confirmed === (side === 'tp')),
        side,
      )
    assert.deepEqual(
      lane.cells.filter(c => c.side === 'fp' && c.confirmed),
      [],
    )
  })
})

test('noise lane: the verdict of the capture is the first observation of the capsule, for every recorded pin', () => {
  let compared = 0
  for (const s of corpusSeeds) {
    let captured
    try {
      captured = s.capture()
    } catch {
      continue // no capsule at all: the lane reports the pin `unreadable`, and nothing is reused
    }
    assert.deepEqual(captured.causalProof, observeCausalProof(captured.subject), s.id)
    compared++
  }
  assert.ok(compared > 0, 'no recorded pin captured')
})

test('noise lane: a broken kernel, a mislabelled seed and an unrealized mutator are each reported', () => {
  const subject = (tag: string): FuzzSubject => ({ kind: 'kis', snapshot: { tag } })
  const seed = (id: string, side: 'tp' | 'fp'): NoiseSeed => ({
    id,
    side,
    family: 'f',
    capture: () => ({ subject: subject(id), causalProof: null }),
  })
  const tagOf = (s: FuzzSubject) => (s as { snapshot: { tag: string } }).snapshot.tag
  const { name } = NOISE_PRESERVE_MUTATORS[0]!
  const hum = {
    name,
    over: 'any',
    mutate: () => ({ applied: true, mutated: subject('mutant') }) as const,
  } as const
  const run = (seeds: readonly NoiseSeed[], verdicts: Readonly<Record<string, Observation>>) =>
    runNoiseLane(seeds, [hum], s => [verdicts[tagOf(s)]!], gate)

  const falsePositive = run([seed('twin', 'fp')], { twin: no, mutant: yes })
  assert.deepEqual(
    falsePositive.cells.map(c => [c.side, c.confirmed]),
    [['fp', true]],
  )
  const lost = run([seed('tp', 'tp')], { tp: yes, mutant: no })
  assert.deepEqual(
    lost.cells.map(c => [c.side, c.confirmed, c.reason]),
    [['tp', false, 'guard_a']],
  )
  assert.equal(run([seed('tp', 'tp')], { tp: yes, mutant: NO_VERDICT[0]! }).unjudged.length, 1)
  const mislabelled = run([seed('twin', 'fp')], { twin: yes, mutant: yes })
  assert.deepEqual(
    mislabelled.identityMisses.map(m => [m.side, m.confirmed]),
    [['fp', true]],
  )
  assert.deepEqual(mislabelled.idle, [name])
  assert.equal(run([seed('tp', 'tp')], { tp: NO_VERDICT[2]!, mutant: yes }).unreadable.length, 1)
})

test('baseline: surviving cells of a fixture that no longer confirms are lost, never silently dropped', () => {
  const run = {
    ...runFuzz([], () => ({ confirmed: false, reason: '' }), { combos: false, ...gate }),
    identityMisses: [{ id: 'gone', side: 'tp', confirmed: false, reason: 'guard' }],
  } as const
  const diff = diffBaseline(run, {
    schema: BASELINE_SCHEMA,
    sampler: SAMPLER,
    fn: ['x::gone'],
    ok: ['y::gone', 'y::kept'],
  })
  assert.deepEqual(diff.lost, ['y::gone'])
  assert.throws(() => nextBaseline(run, diff), /refusing to record 1 TP regression/)
})

test('baseline: surviving noise cells of a TP seed that reaches no verdict are lost, whatever its sibling does', () => {
  const { name } = NOISE_PRESERVE_MUTATORS[0]!
  const mutant: FuzzSubject = { kind: 'kis', snapshot: { tag: 'mutant' } }
  const hum = {
    name,
    over: 'any',
    mutate: () => ({ applied: true, mutated: mutant }) as const,
  } as const
  const seed = (id: string, capture: NoiseSeed['capture']): NoiseSeed => ({
    id,
    side: 'tp',
    family: 'f',
    capture,
  })
  const gone: FuzzSubject = { kind: 'kis', snapshot: { tag: 'gone' } }
  const sibling = seed('sibling', () => ({
    subject: { kind: 'kis', snapshot: { tag: 'sibling' } },
    causalProof: null,
  }))
  const captureGone = () => ({ subject: gone, causalProof: null })
  const captureThrows = seed('gone', () => {
    throw new TypeError('unsealable')
  })
  const cases: readonly (readonly [NoiseSeed, readonly Observation[]])[] = [
    ...NO_VERDICT.map(o => [seed('gone', captureGone), [o]] as const),
    [seed('gone', captureGone), [yes, no]],
    [captureThrows, []],
  ]
  for (const [broken, observed] of cases) {
    // Exhaustive: the draw reaches both seeds whichever one ranks first.
    const lane = runNoiseLane([broken, sibling], [hum], s => (s === gone ? observed : [yes]), {
      ...gate,
      exhaustive: true,
    })
    assert.deepEqual(
      lane.cells.map(c => [c.fixtureId, c.confirmed]),
      [['sibling', true]],
    )
    const run = {
      ...runFuzz([], () => ({ confirmed: false, reason: '' }), { combos: false, ...gate }),
      ...lane,
    }
    const cell = `noise.${name}::gone`
    const ok = [cell, `noise.${name}::sibling`]
    const diff = diffBaseline(run, { schema: BASELINE_SCHEMA, sampler: SAMPLER, fn: [], ok })
    assert.deepEqual(diff.lost, [cell], lane.unreadable[0]?.why)
    assert.throws(() => nextBaseline(run, diff), /refusing to record 1 TP regression/)
  }
})
