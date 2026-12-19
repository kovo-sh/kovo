/**
 * TP-invariance + mirror-decoy fuzz engine (pure over injected fixtures + evaluator; the CLI is
 * `scripts/kernel-tp-invariance-fuzzer.mts`).
 *
 * Fixtures: every replayable parity corpus TP (`side: tp`, identity replay confirms) and every mirror decoy: a rejecting
 * `side: fp` clean twin sharing an `archetype` with a TP case (identity replay rejects). Auto-discovered from the corpus.
 *
 * Sampler (deterministic, `<5s`): a composite replay costs ~3 ms in the kernel, so the exhaustive
 * fixtures x transforms x pairs matrix (> 15k replays) cannot run on the merge train. Each single transform instead runs on
 * the first {@link SAMPLER}.perTransformTp TPs and perTransformFp decoys it applies to, ranked by a stable hash of
 * `transformId|fixtureId` (rendezvous ranking: adding a corpus case never reshuffles the others), and each of the
 * {@link SAMPLER}.combos hash-ranked cross-axis pairs runs on the first fixture both transforms rewrite, and each top-10
 * empirical stack (`tp-invariance-stacks.mts`) runs on the first perStackTp / perStackFp fixtures it applies to.
 * `exhaustive` (off the merge train) runs every single transform and stack on every fixture it applies to.
 * Every transformed case passes the wire-conservation invariants (`tp-invariance-conservation.mts`).
 */
import {
  replayCase,
  replayRoute,
  oracleFamilyOf,
  type CorpusCase,
  type ReplayVerdict,
} from './tp-invariance-replay.mts'
import { assertHostOrderKept, conserveContentLength } from './tp-invariance-conservation.mts'
import { STACK_MIN_EFFECTIVE, TOP_STACKS, type TransformStack } from './tp-invariance-stacks.mts'
import {
  fnv1a,
  pairwiseCombos,
  WIRE_TRANSFORMS,
  type WireTransform,
} from './tp-invariance-transforms.mts'

export const SAMPLER = {
  perTransformTp: 5,
  perTransformFp: 3,
  combos: 400,
  comboFpEvery: 4,
  perStackTp: 5,
  perStackFp: 5,
} as const

export type FixtureSide = 'tp' | 'fp'
export interface Fixture {
  readonly id: string
  readonly side: FixtureSide
  readonly family: string
  readonly json: string
  readonly source: CorpusCase
}
export interface IdentityMiss {
  readonly id: string
  readonly side: FixtureSide
  readonly reason: string
}

/** One transformed replay. `cell` = `<transformKey>::<fixtureId>` (the baseline ratchet key). */
export interface CellResult {
  readonly cell: string
  readonly kind: 'single' | 'combo' | 'stack'
  readonly transformKey: string
  readonly fixtureId: string
  readonly side: FixtureSide
  readonly family: string
  readonly confirmed: boolean
  readonly reason: string
}

export type Evaluate = (c: CorpusCase) => ReplayVerdict

/**
 * Discovers TP fixtures + mirror decoys (no replay). The identity gate (the untransformed replay must reproduce the
 * corpus label) runs lazily in {@link runFuzz}, only when a transformed replay comes back unexpected.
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

const rankBy = (key: string, pool: readonly Fixture[]): Fixture[] =>
  pool
    .map(f => ({ f, r: fnv1a(`${key}|${f.id}`) }))
    .sort((a, b) => a.r - b.r || (a.f.id < b.f.id ? -1 : 1))
    .map(x => x.f)

export interface FuzzRun {
  readonly fixtures: { readonly tp: number; readonly fp: number }
  readonly transforms: number
  readonly comboPairs: number
  readonly stacks: number
  readonly cells: readonly CellResult[]
  /** Combo pairs no sampled fixture accepts (every candidate left one transform with nothing to rewrite). */
  readonly inapplicablePairs: readonly string[]
  /** Drawn fixtures whose untransformed replay disagrees with the corpus label (never fuzzed). */
  readonly identityMisses: readonly IdentityMiss[]
}

/** Runs every single transform, the deterministic pairwise matrix and the top-10 stacks over the fixtures. */
export function runFuzz(
  fixtures: readonly Fixture[],
  evaluate: Evaluate,
  opts: { readonly combos: boolean; readonly exhaustive: boolean },
): FuzzRun {
  const pools: Record<FixtureSide, Fixture[]> = {
    tp: fixtures.filter(f => f.side === 'tp'),
    fp: fixtures.filter(f => f.side === 'fp'),
  }
  const applicable = new Map<string, boolean>() // `${transformId}|${fixtureId}` -> single transform rewrites the fixture
  const cells: CellResult[] = []
  const identity = new Map<string, boolean>()
  const identityMisses: IdentityMiss[] = []
  const reproduces = (f: Fixture): boolean => {
    const known = identity.get(f.id)
    if (known !== undefined) return known
    const v = evaluate(f.source)
    const ok = v.confirmed === (f.side === 'tp')
    identity.set(f.id, ok)
    if (!ok) identityMisses.push({ id: f.id, side: f.side, reason: v.reason })
    return ok
  }
  /**
   * Replays a transformed fixture. Only an unexpected verdict (TP drop / decoy confirm) needs the identity gate: when the
   * untransformed replay already disagrees with the corpus label the cell is a harness miss, not recorded (`false`).
   */
  const record = (
    kind: CellResult['kind'],
    transformKey: string,
    f: Fixture,
    c: CorpusCase,
  ): boolean => {
    const v = evaluate(c)
    if (v.confirmed !== (f.side === 'tp') && !reproduces(f)) return false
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
    return true
  }
  for (const tr of WIRE_TRANSFORMS) {
    for (const side of ['tp', 'fp'] as const) {
      const want = opts.exhaustive
        ? Number.POSITIVE_INFINITY
        : side === 'tp'
          ? SAMPLER.perTransformTp
          : SAMPLER.perTransformFp
      let taken = 0
      for (const f of rankBy(tr.id, pools[side])) {
        if (taken >= want) break
        const out = applyToFixture(f, [tr])
        applicable.set(`${tr.id}|${f.id}`, out !== null)
        if (out !== null && record('single', tr.id, f, out)) taken++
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
    const hit = rankBy(pair.id, pools[side]).find(f => {
      if (knownInapplicable(a, f) || knownInapplicable(b, f)) return false
      const out = applyToFixture(f, pair.transforms)
      return out !== null && record('combo', pair.id, f, out)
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
      for (const f of rankBy(st.id, pools[side])) {
        if (taken >= want) break
        const out = applyStack(f, st)
        if (out !== null && record('stack', st.id, f, out)) taken++
      }
    }
  return {
    fixtures: { tp: pools.tp.length, fp: pools.fp.length },
    transforms: WIRE_TRANSFORMS.length,
    comboPairs: pairs.length,
    stacks: TOP_STACKS.length,
    cells,
    inapplicablePairs,
    identityMisses,
  }
}

/** The production evaluator: the untouched kernel through the parity-pin replay paths. */
export const kernelEvaluate: Evaluate = replayCase

// ---------------------------------------------------------------- shrink-only baseline ratchet
export const BASELINE_SCHEMA = 'kovo.tp-invariance-baseline/v2'

/**
 * Flat TP cell keys (`<transformKey>::<fixtureId>`) that drop (`fn`) and that survive (`ok`), one line per cell. Clean
 * twins are never baselined: any confirming transformed decoy fails the run outright.
 */
export interface TpInvarianceBaseline {
  readonly schema: typeof BASELINE_SCHEMA
  readonly sampler: typeof SAMPLER
  readonly fn: readonly string[]
  readonly ok: readonly string[]
}

export interface BaselineDiff {
  /** TP cells the baseline records as surviving that now drop: a recall regression (fails closed). */
  readonly regressions: readonly CellResult[]
  /** Baseline FN cells that now survive (shrink the baseline with `--update-baseline`). */
  readonly healed: readonly CellResult[]
  /** FN cells the baseline never evaluated (new fixture / transform / pair): reported, recorded on the next update. */
  readonly unbaselined: readonly CellResult[]
}

export function diffBaseline(run: FuzzRun, baseline: TpInvarianceBaseline | null): BaselineDiff {
  const fn = new Set(baseline?.fn ?? [])
  const ok = new Set(baseline?.ok ?? [])
  const regressions: CellResult[] = []
  const healed: CellResult[] = []
  const unbaselined: CellResult[] = []
  for (const c of run.cells) {
    if (c.side !== 'tp') continue
    if (!c.confirmed && ok.has(c.cell)) regressions.push(c)
    else if (!c.confirmed && !fn.has(c.cell)) unbaselined.push(c)
    else if (c.confirmed && fn.has(c.cell)) healed.push(c)
  }
  return { regressions, healed, unbaselined }
}

/** The regenerated baseline; refuses a regression (shrink-only: an `ok` cell never becomes `fn`). */
export function nextBaseline(run: FuzzRun, diff: BaselineDiff): TpInvarianceBaseline {
  if (diff.regressions.length > 0)
    throw new Error(
      `refusing to record ${diff.regressions.length} TP regression(s) into the shrink-only baseline`,
    )
  const tp = run.cells.filter(c => c.side === 'tp')
  const keys = (confirmed: boolean): string[] =>
    [...new Set(tp.filter(c => c.confirmed === confirmed).map(c => c.cell))].sort()
  return { schema: BASELINE_SCHEMA, sampler: SAMPLER, fn: keys(false), ok: keys(true) }
}

const isStringArray = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')

export function parseBaseline(raw: unknown): TpInvarianceBaseline {
  const r = raw as Partial<TpInvarianceBaseline> | null
  if (!r || r.schema !== BASELINE_SCHEMA)
    throw new Error(`baseline is not a ${BASELINE_SCHEMA} document`)
  if (!isStringArray(r.fn) || !isStringArray(r.ok))
    throw new Error('baseline must carry fn[] and ok[] cell keys')
  return r as TpInvarianceBaseline
}
