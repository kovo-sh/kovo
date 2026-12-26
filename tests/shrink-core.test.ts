/**
 * The shared shrinking core and seeded PRNG (`scripts/lib/shrink-core.mts`, `scripts/lib/seeded-rng.mts`).
 *
 * The property sweep derives every case from one root seed. A failure prints its `--seed`; replay it with
 * `node tests/shrink-core.test.ts --seed <seed>`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseArgs } from 'node:util'
import { shrinkSynthFailure } from '../scripts/lib/synth-llm/shrink.ts'
import {
  createRng,
  formatPrngSeed,
  linkSeedsOf,
  mulberry32,
  parsePrngSeed,
  prngSeed32,
} from '../scripts/lib/seeded-rng.mts'
import {
  chunkRemovals,
  ddmin,
  ddminSync,
  fixpointShrink,
  ShrinkWitnessError,
} from '../scripts/lib/shrink-core.mts'
import { corpusCausalSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  applyChain,
  monotonicityPoints,
  shrinkCounterexample,
} from '../scripts/lib/clean-twin-monotonicity.mts'
import { dropExchanges, subjectRoot, withRoot } from '../scripts/lib/clean-twin-subject.mts'
import {
  shrinkQuirkCounterexample,
  type FailureSignature,
} from './helpers/quirk-kit/ratchet-and-shrink.ts'
import * as generators from './kernel-prop/generators.ts'
import * as sim from './sim/stateful-sim.ts'

const { values } = parseArgs({ options: { seed: { type: 'string' } }, strict: false })
const ROOT_SEED = parsePrngSeed(typeof values.seed === 'string' ? values.seed : '0x2f0a1505')

describe('ddmin', () => {
  it('returns a 1-minimal failing subset in item order, the same one sync and async', async () => {
    const root = createRng(ROOT_SEED)
    for (let i = 0; i < 300; i++) {
      const rng = root.fork(i)
      const items = Array.from({ length: rng.int(0, 24) }, (_, k) => k)
      // Fails when it holds every member of either culprit set: so there can be two different minima.
      const culprits = [rng.subset(items, 0, 5), rng.subset(items, 0, 5)]
      const fails = (xs: readonly number[]) => culprits.some(c => c.every(x => xs.includes(x)))
      const where = `case ${i} --seed ${formatPrngSeed(ROOT_SEED)}`
      const minimal = ddminSync(items, fails)
      assert.ok(fails(minimal), `${where}: the result does not fail`)
      for (const x of minimal)
        assert.ok(!fails(minimal.filter(y => y !== x)), `${where}: ${x} is removable`)
      assert.deepEqual(
        minimal,
        items.filter(x => minimal.includes(x)),
        where,
      )
      assert.deepEqual(await ddmin(items, async xs => fails(xs)), minimal, where)
    }
  })

  it('keeps duplicates apart and never judges an empty input', () => {
    assert.deepEqual(
      ddminSync(['a', 'b', 'a', 'b'], xs => xs.filter(x => x === 'a').length === 2),
      ['a', 'a'],
    )
    assert.deepEqual(
      ddminSync([], () => assert.fail('judged')),
      [],
    )
  })
})

describe('fixpointShrink', () => {
  const dropChunks = function* (xs: readonly number[]) {
    for (const { kept } of chunkRemovals(xs)) yield kept
  }
  it('repeats the passes until none applies, and takes only strictly smaller candidates', () => {
    const lower = function* (xs: readonly number[]) {
      for (const [i, x] of xs.entries()) yield xs.with(i, x - 1)
      yield [...xs] // equal size and tie-break: taking it would never terminate
    }
    const out = fixpointShrink<readonly number[]>([9, 4, 7, 6], {
      passes: [dropChunks, lower],
      measure: xs => [xs.length, xs.reduce((a, b) => a + b, 0)],
      tieBreak: xs => JSON.stringify(xs),
      holds: xs => xs.length >= 2 && xs.every(x => x >= 3),
    })
    assert.deepEqual(out, [3, 3])
  })
  it('chunkRemovals partitions the items at every chunk size down to one', () => {
    const all = [...chunkRemovals([1, 2, 3, 4, 5])]
    assert.deepEqual(
      all.map(c => c.removed),
      [[1, 2], [3, 4], [5], [1], [2], [3], [4], [5]],
    )
    for (const { kept, removed } of all)
      assert.deepEqual([...kept, ...removed].sort(), [1, 2, 3, 4, 5])
  })
})

describe('independent witness re-check', () => {
  it('a synth-LLM shrink whose minimal trace stops reproducing throws with its --seed command', async () => {
    const entry = {
      sessionKey: 's',
      turn: 0,
      attempt: 0,
      site: 'fault.kind',
      choice: 1,
      forced: false,
    }
    const replays: boolean[] = []
    const input = (reproduces: (replay: number) => boolean) => ({
      seed: '41',
      policy: 'chaos-fuzzer' as const,
      signature: 'I8:x',
      trace: [entry],
      reproduce: async (forced: Map<string, number>) => {
        const ok = forced.size === 1 && reproduces(replays.length)
        replays.push(ok)
        return ok ? 'I8:x' : ''
      },
    })
    await assert.rejects(
      shrinkSynthFailure(input(() => false)),
      (err: unknown) =>
        err instanceof ShrinkWitnessError &&
        /--seed 41\b.*synth-llm\.ts run --policy chaos-fuzzer --seed 41/.test(err.message),
    )
    assert.equal((await shrinkSynthFailure(input(() => true))).kept.length, 1)
  })

  it('a quirk shrink whose minimal stack drifts throws with its --seed line', async () => {
    const locked: FailureSignature = { confirmed: false, failedStage: null, reasonCode: 'locked' }
    let runs = 0
    // Reproduces while shrinking (original, then the empty stack), and drifts on the re-check.
    const run = () => (++runs <= 2 ? locked : { ...locked, reasonCode: 'drifted' })
    const repro = { kind: 'seeded', seed: '0x0000002a', command: 'node --test x' } as const
    await assert.rejects(
      shrinkQuirkCounterexample(
        { quirks: ['a', 'b'], knobs: {} },
        { run, knobFloors: {}, maxRuns: 9, repro },
      ),
      /minimal witness of locked does not reproduce; repro \(--seed 0x0000002a\): node --test x/,
    )
    assert.equal(runs, 3)
  })
})

describe('clean-twin skeletons keep the signal that makes them clean', () => {
  it('no mutator over any corpus true positive shrinks to an unmutated true positive', () => {
    const confirmsAll = () => ({ confirmed: true, rejectedBy: null })
    const points = monotonicityPoints()
    let shrunk = 0
    for (const { fixture, subject } of corpusCausalSeeds())
      for (const point of points) {
        if (!applyChain(subject, [point]).applied) continue
        const sk = shrinkCounterexample(fixture, subject, [point], confirmsAll)
        const where = `${fixture} ${sk.chain.join()}`
        const dropped = new Set(sk.droppedExchanges)
        const reduced = withRoot(subject, dropExchanges(subjectRoot(subject), dropped))
        assert.notDeepEqual(sk.subject, reduced, `${where}: the skeleton is the bare true positive`)
        assert.equal(sk.chain.length, 1, where)
        shrunk++
      }
    assert.ok(shrunk > 0, 'vacuous')
  })
})

describe('seeded PRNG', () => {
  it('pins the stream, and every re-export is the one definition', () => {
    const next = mulberry32(1)
    assert.deepEqual(
      [next(), next(), next()].map(x => Math.floor(x * 2 ** 32)),
      [2693262067, 11749833, 2265367787],
    )
    assert.equal(generators.mulberry32, mulberry32)
    assert.equal(generators.createRng, createRng)
    assert.equal(sim.mulberry32, mulberry32)
  })
  it('round-trips seeds, zero included, and refuses malformed ones', () => {
    for (const n of [0, 1, 0x2f0a1505, 0xffff_ffff])
      assert.equal(parsePrngSeed(formatPrngSeed(n)), n)
    assert.equal(parsePrngSeed('42'), 42)
    for (const bad of ['', '-1', '1.5', '0x', 'abc', '4294967296'])
      assert.throws(() => parsePrngSeed(bad), RangeError, bad)
    assert.throws(() => prngSeed32(0.5), RangeError)
  })
  it('dropping a link never reseeds a retained one', () => {
    const seedsBy = (chain: readonly string[]) => {
      const seeds = linkSeedsOf(ROOT_SEED, 'oracle', chain)
      return chain.map((k, i) => [k, seeds[i]] as const)
    }
    const full = seedsBy(['a', 'b', 'c'])
    assert.deepEqual(seedsBy(['b', 'c']), full.slice(1))
    assert.deepEqual(seedsBy(['c']), full.slice(2))
    assert.equal(new Set(linkSeedsOf(ROOT_SEED, 'oracle', ['a', 'a', 'b'])).size, 3)
    assert.notDeepEqual(
      linkSeedsOf(ROOT_SEED, 'other', ['a']),
      linkSeedsOf(ROOT_SEED, 'oracle', ['a']),
    )
  })
})
