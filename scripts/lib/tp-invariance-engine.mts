/**
 * TP-invariance + mirror-decoy fuzz engine (pure over injected fixtures + evaluator; the CLI is
 * `scripts/kernel-tp-invariance-fuzzer.mts`).
 *
 * Fixtures: every replayable parity corpus TP (`side: tp`, identity replay confirms) and every mirror decoy: a rejecting
 * `side: fp` clean twin sharing an `archetype` with a TP case (identity replay rejects). Auto-discovered from the corpus.
 *
 * Sampler (deterministic): a composite replay costs ~3 ms in the kernel, so the exhaustive
 * fixtures x transforms x pairs matrix (> 15k replays) cannot run on the merge train. Each single transform instead runs on
 * the first {@link SAMPLER}.perTransformTp TPs and perTransformFp decoys it applies to, ranked by a stable hash of
 * `transformId|fixtureId` (rendezvous ranking: adding a corpus case never reshuffles the others), and each of the
 * {@link SAMPLER}.combos hash-ranked cross-axis pairs runs on the first fixture both transforms rewrite, and each top-10
 * empirical stack (`tp-invariance-stacks.mts`) runs on the first perStackTp / perStackFp fixtures it applies to.
 * `exhaustive` (off the merge train) runs every single transform and stack on every fixture it applies to.
 * `--seed` redraws the sampled fixtures; `GATE_SEED` is the draw the shrink-only baseline (`tp-invariance-baseline.mts`)
 * is keyed to.
 * Every transformed case passes the wire-conservation invariants (`tp-invariance-conservation.mts`).
 *
 * The benign-noise lane over recorded capsules is `clean-twin-noise-lane.mts`; its cells join the same baseline.
 */
import type { CleanTwinPool } from './clean-twin-worker-pool.mts'
import {
  type CellResult,
  type FixtureSide,
  type IdentityMiss,
  rankBy,
  SAMPLER,
  type UnreadableSeed,
} from './tp-invariance-baseline.mts'
import {
  replayCase,
  replayRoute,
  oracleFamilyOf,
  type CorpusCase,
  type ReplayVerdict,
} from './tp-invariance-replay.mts'
import { assertHostOrderKept, conserveContentLength } from './tp-invariance-conservation.mts'
import { STACK_MIN_EFFECTIVE, TOP_STACKS, type TransformStack } from './tp-invariance-stacks.mts'
import { pairwiseCombos, WIRE_TRANSFORMS, type WireTransform } from './tp-invariance-transforms.mts'

export interface Fixture {
  readonly id: string
  readonly side: FixtureSide
  readonly family: string
  readonly json: string
  readonly source: CorpusCase
}
export type Evaluate = (c: CorpusCase) => ReplayVerdict

/**
 * Discovers TP fixtures + mirror decoys (no replay). {@link runFuzz} runs the identity gate (the untransformed replay
 * must reproduce the corpus label) over every one of them first.
 */
export function discoverFixtures(cases: readonly CorpusCase[]): Fixture[] {
  const replayable = cases.filter(c => replayRoute(c) !== null)
  const tpArchetypes = new Set(
    replayable.filter(c => c.side === 'tp' && c.expected.confirmed).map(c => c.archetype),
  )
  const fixtures: Fixture[] = []
  for (const c of replayable) {
    const side: FixtureSide | null =
      c.side === 'tp' && c.expected.confirmed
        ? 'tp'
        : c.side === 'fp' && !c.expected.confirmed && tpArchetypes.has(c.archetype)
          ? 'fp'
          : null
    if (side !== null)
      fixtures.push({
        id: c.id,
        side,
        family: oracleFamilyOf(c),
        json: JSON.stringify(c),
        source: c,
      })
  }
  return fixtures
}

/** Re-applies the wire-conservation invariants of a transformed case against its untransformed source. */
function conserve(f: Fixture, out: CorpusCase): CorpusCase {
  assertHostOrderKept(f.source, out)
  conserveContentLength(f.source, out)
  return out
}

/** Applies `transforms` in order to a fresh copy; `null` when any transform rewrote nothing (not applicable). */
export function applyToFixture(
  f: Fixture,
  transforms: readonly WireTransform[],
): CorpusCase | null {
  let before = f.json
  let current = JSON.parse(before) as CorpusCase
  for (const tr of transforms) {
    tr.rewrite(current)
    const after = JSON.stringify(current)
    if (after === before) return null
    before = after
    current = JSON.parse(after) as CorpusCase // drop `undefined` members exactly as a serialized corpus case would
  }
  return conserve(f, current)
}

/** Applies a stack leniently (a layer with nothing to rewrite is a no-op); `null` below {@link STACK_MIN_EFFECTIVE}. */
export function applyStack(f: Fixture, s: TransformStack): CorpusCase | null {
  let before = f.json
  let current = JSON.parse(before) as CorpusCase
  let effective = 0
  for (const tr of s.steps) {
    tr.rewrite(current)
    const after = JSON.stringify(current)
    if (after !== before) effective++
    before = after
    current = JSON.parse(after) as CorpusCase
  }
  return effective < STACK_MIN_EFFECTIVE ? null : conserve(f, current)
}

export interface FuzzRun {
  readonly fixtures: { readonly tp: number; readonly fp: number }
  readonly transforms: number
  readonly comboPairs: number
  readonly stacks: number
  readonly cells: readonly CellResult[]
  /** Combo pairs no sampled fixture accepts (every candidate left one transform with nothing to rewrite). */
  readonly inapplicablePairs: readonly string[]
  /** Fixtures whose untransformed replay disagrees with the label (never fuzzed); an `fp` one is a false positive. */
  readonly identityMisses: readonly IdentityMiss[]
  /** Noise seeds that reached no verdict (never fuzzed); a `tp` one loses its surviving baseline cells. */
  readonly unreadable: readonly UnreadableSeed[]
}

export interface FuzzOptions {
  readonly combos: boolean
  readonly exhaustive: boolean
  readonly seed: number
}

/** Runs every single transform, the deterministic pairwise matrix and the top-10 stacks over the fixtures. */
export function runFuzz(
  fixtures: readonly Fixture[],
  evaluate: Evaluate,
  opts: FuzzOptions,
): FuzzRun {
  // The identity gate covers every fixture up front: gating only unexpected transformed verdicts would hide a confirming
  // clean twin whose transformed replays all reject, or that the sampler never draws.
  const identityMisses: IdentityMiss[] = []
  const pools: Record<FixtureSide, Fixture[]> = { tp: [], fp: [] }
  for (const f of fixtures) {
    const v = evaluate(f.source)
    if (v.confirmed === (f.side === 'tp')) pools[f.side].push(f)
    else identityMisses.push({ id: f.id, side: f.side, confirmed: v.confirmed, reason: v.reason })
  }
  const applicable = new Map<string, boolean>() // `${transformId}|${fixtureId}` -> single transform rewrites the fixture
  const cells: CellResult[] = []
  const record = (
    kind: CellResult['kind'],
    transformKey: string,
    f: Fixture,
    c: CorpusCase,
  ): void => {
    const v = evaluate(c)
    cells.push({
      cell: `${transformKey}::${f.id}`,
      kind,
      transformKey,
      fixtureId: f.id,
      side: f.side,
      family: f.family,
      confirmed: v.confirmed,
      reason: v.reason,
    })
  }
  for (const tr of WIRE_TRANSFORMS) {
    for (const side of ['tp', 'fp'] as const) {
      const want = opts.exhaustive
        ? Number.POSITIVE_INFINITY
        : side === 'tp'
          ? SAMPLER.perTransformTp
          : SAMPLER.perTransformFp
      let taken = 0
      for (const f of rankBy(tr.id, pools[side], opts.seed)) {
        if (taken >= want) break
        const out = applyToFixture(f, [tr])
        applicable.set(`${tr.id}|${f.id}`, out !== null)
        if (out === null) continue
        record('single', tr.id, f, out)
        taken++
      }
    }
  }
  const pairs = opts.combos ? pairwiseCombos(WIRE_TRANSFORMS, SAMPLER.combos) : []
  const inapplicablePairs: string[] = []
  const knownInapplicable = (tr: WireTransform, f: Fixture): boolean =>
    applicable.get(`${tr.id}|${f.id}`) === false
  for (const [rank, pair] of pairs.entries()) {
    const side: FixtureSide = rank % SAMPLER.comboFpEvery === SAMPLER.comboFpEvery - 1 ? 'fp' : 'tp'
    const [a, b] = pair.transforms
    const hit = rankBy(pair.id, pools[side], opts.seed).find(f => {
      if (knownInapplicable(a, f) || knownInapplicable(b, f)) return false
      const out = applyToFixture(f, pair.transforms)
      if (out === null) return false
      record('combo', pair.id, f, out)
      return true
    })
    if (hit === undefined) inapplicablePairs.push(`${side}:${pair.id}`)
  }
  for (const st of TOP_STACKS)
    for (const side of ['tp', 'fp'] as const) {
      const want = opts.exhaustive
        ? Number.POSITIVE_INFINITY
        : side === 'tp'
          ? SAMPLER.perStackTp
          : SAMPLER.perStackFp
      let taken = 0
      for (const f of rankBy(st.id, pools[side], opts.seed)) {
        if (taken >= want) break
        const out = applyStack(f, st)
        if (out === null) continue
        record('stack', st.id, f, out)
        taken++
      }
    }
  return {
    fixtures: {
      tp: fixtures.filter(f => f.side === 'tp').length,
      fp: fixtures.filter(f => f.side === 'fp').length,
    },
    transforms: WIRE_TRANSFORMS.length,
    comboPairs: pairs.length,
    stacks: TOP_STACKS.length,
    cells,
    inapplicablePairs,
    identityMisses,
    unreadable: [], // a wire replay always settles; only the noise lane's capsules can go unread
  }
}

/**
 * {@link runFuzz} through the untouched kernel on `pool`, one job per side: a side draws only from its own fixtures, so the
 * two runs are the whole run split in half. Each half also reports the other side's pairs as inapplicable (it holds none
 * of their fixtures), so only its own are kept.
 */
export async function runFuzzOnPool(
  pool: CleanTwinPool,
  fixtures: readonly Fixture[],
  opts: FuzzOptions,
): Promise<FuzzRun> {
  const half = async (side: FixtureSide): Promise<FuzzRun> => {
    const own = fixtures.filter(f => f.side === side)
    const run = await pool.submit({ kind: 'tp_invariance', fixtures: own, opts })
    const inapplicablePairs = run.inapplicablePairs.filter(p => p.startsWith(`${side}:`))
    return { ...run, inapplicablePairs }
  }
  const [tp, fp] = await Promise.all([half('tp'), half('fp')])
  return {
    ...tp,
    fixtures: { tp: tp.fixtures.tp, fp: fp.fixtures.fp },
    cells: [...tp.cells, ...fp.cells],
    inapplicablePairs: [...tp.inapplicablePairs, ...fp.inapplicablePairs],
    identityMisses: [...tp.identityMisses, ...fp.identityMisses],
    unreadable: [...tp.unreadable, ...fp.unreadable],
  }
}

/** The production evaluator: the untouched kernel through the parity-pin replay paths. */
export const kernelEvaluate: Evaluate = replayCase
