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
 * `--seed` redraws the sampled fixtures; {@link GATE_SEED} is the draw the baseline is keyed to.
 * Every transformed case passes the wire-conservation invariants (`tp-invariance-conservation.mts`).
 *
 * Benign-noise lane ({@link runNoiseLane}): every `must_preserve` mutator of the clean-twin registry over recorded capsules
 * (KIS-native corpus seeds or cassettes), settled by `judgeObligation`. Its cells join the same baseline and mirror-decoy
 * gate as the wire transforms.
 */
import type { NoisePreserveMutator } from './clean-twin-mutator.mts'
import { judgeObligation, jointVerdict, type Observation } from './clean-twin-obligation.mts'
import type { FuzzSubject } from './clean-twin-subject.mts'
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

/** The sampler seed the merge gate and the shrink-only baseline use. */
export const GATE_SEED = 0x2f0a1505
/** Capsules the gate draws per mutator, side and proof family (`exhaustive` runs them all). */
export const NOISE_PER_FAMILY = 1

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
  /** The untransformed verdict: a confirming `fp` fixture is a kernel or replay-harness false positive. */
  readonly confirmed: boolean
  readonly reason: string
}

/** A noise seed whose unmutated capsule got no kernel verdict: it threw, was refused as malformed or split the entrypoints. */
export interface UnreadableSeed {
  readonly id: string
  readonly side: FixtureSide
  readonly why: string
}

/** One transformed replay. `cell` = `<transformKey>::<fixtureId>` (the baseline ratchet key). */
export interface CellResult {
  readonly cell: string
  readonly kind: 'single' | 'combo' | 'stack' | 'noise'
  readonly transformKey: string
  readonly fixtureId: string
  readonly side: FixtureSide
  readonly family: string
  readonly confirmed: boolean
  readonly reason: string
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

/** Rendezvous ranking of `pool` for `key`; every seed but the gate's salts the hash, so it draws other fixtures. */
const rankBy = <F extends { readonly id: string }>(
  key: string,
  pool: readonly F[],
  seed: number,
): F[] =>
  pool
    .map(f => ({ f, r: fnv1a(`${seed === GATE_SEED ? '' : `${seed}|`}${key}|${f.id}`) }))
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
  /** Fixtures whose untransformed replay disagrees with the label (never fuzzed); an `fp` one is a false positive. */
  readonly identityMisses: readonly IdentityMiss[]
  /** Noise seeds that reached no verdict (never fuzzed); a `tp` one loses its surviving baseline cells. */
  readonly unreadable: readonly UnreadableSeed[]
}

/** Runs every single transform, the deterministic pairwise matrix and the top-10 stacks over the fixtures. */
export function runFuzz(
  fixtures: readonly Fixture[],
  evaluate: Evaluate,
  opts: { readonly combos: boolean; readonly exhaustive: boolean; readonly seed: number },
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

// ---------------------------------------------------------------- benign-noise lane
/** One recorded capsule, sealed on demand (a sampled run captures only the seeds it draws). */
export interface NoiseSeed {
  readonly id: string
  readonly side: FixtureSide
  readonly family: string
  readonly capture: () => FuzzSubject
}
export interface NoiseLane {
  readonly cells: readonly CellResult[]
  /** Seeds whose unmutated capsule the kernel judges against its label (an `fp` one is a false positive). */
  readonly identityMisses: readonly IdentityMiss[]
  /** Seeds with no kernel verdict of their own (unreadable or malformed as recorded): never fuzzed. */
  readonly unreadable: readonly UnreadableSeed[]
  /** Mutants the kernel reached no verdict on: the lane is incomplete. */
  readonly unjudged: readonly { readonly cell: string; readonly why: string }[]
  /** Mutators no seed realized: their silence proves nothing. */
  readonly idle: readonly string[]
}

interface ReadySeed {
  readonly subject: FuzzSubject
  readonly baseline: readonly Observation[]
}

/** Every noise mutator over the capsules it applies to, one draw per proof family and side unless `exhaustive`. */
export function runNoiseLane(
  seeds: readonly NoiseSeed[],
  mutators: readonly NoisePreserveMutator[],
  observeSubject: (s: FuzzSubject) => readonly Observation[],
  opts: { readonly exhaustive: boolean; readonly seed: number },
): NoiseLane {
  const identityMisses: IdentityMiss[] = []
  const unreadable: UnreadableSeed[] = []
  const unjudged: { cell: string; why: string }[] = []
  const cells: CellResult[] = []
  const ready = new Map<string, ReadySeed | null>()
  /** The seed's capsule and unmutated verdict, observed once; `null` when it cannot anchor a mutant. */
  const prepare = (s: NoiseSeed): ReadySeed | null => {
    const known = ready.get(s.id)
    if (known !== undefined) return known
    let out: ReadySeed | null = null
    try {
      const subject = s.capture()
      const baseline = observeSubject(subject)
      const v = jointVerdict(baseline)
      const falsePositive = s.side === 'fp' && baseline.some(o => o.kind === 'confirmed')
      if (falsePositive) identityMisses.push(missOf(s, true, 'confirmed'))
      else if (v.kind === 'none') unreadable.push({ id: s.id, side: s.side, why: v.why })
      else if (v.kind === 'rejected' && s.side === 'tp')
        identityMisses.push(missOf(s, false, v.guard))
      else out = { subject, baseline }
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err)
      unreadable.push({ id: s.id, side: s.side, why })
    }
    ready.set(s.id, out)
    return out
  }
  const pools = Map.groupBy(seeds, s => `${s.side}/${s.family}`)
  const idle: string[] = []
  for (const m of mutators) {
    const key = `noise.${m.name}`
    let realized = 0
    for (const pool of pools.values()) {
      if (pool[0]!.side === 'fp' && m.over === 'confirmed') continue
      let taken = 0
      for (const s of rankBy(key, pool, opts.seed)) {
        if (!opts.exhaustive && taken >= NOISE_PER_FAMILY) break
        const anchor = prepare(s)
        if (anchor === null) continue
        const mutant = m.mutate(anchor.subject)
        if (!mutant.applied) continue
        taken++
        realized++
        const cell = `${key}::${s.id}`
        const settled = judgeObligation(
          { kind: 'must_preserve', over: m.over },
          anchor.baseline,
          observeSubject(mutant.mutated),
        )
        if (settled.kind === 'unjudged') {
          unjudged.push({ cell, why: settled.why })
          continue
        }
        cells.push({
          cell,
          kind: 'noise',
          transformKey: key,
          fixtureId: s.id,
          side: s.side,
          family: s.family,
          confirmed: (settled.kind === 'held') === (s.side === 'tp'),
          reason: settled.reason,
        })
      }
    }
    if (realized === 0) idle.push(m.name)
  }
  return { cells, identityMisses, unreadable, unjudged, idle }
}

const missOf = (s: NoiseSeed, confirmed: boolean, reason: string): IdentityMiss => ({
  id: s.id,
  side: s.side,
  confirmed,
  reason,
})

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
  /**
   * Surviving cells of a TP fixture that no longer confirms UNtransformed (it drops, or reaches no verdict at all): the
   * fixture left the pool, and its cells with it.
   */
  readonly lost: readonly string[]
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
  const dropped = new Set(
    [...run.identityMisses, ...run.unreadable].filter(m => m.side === 'tp').map(m => m.id),
  )
  const lost = [...ok].filter(cell => dropped.has(cell.slice(cell.indexOf('::') + 2)))
  return { regressions, healed, unbaselined, lost }
}

/** The regenerated baseline; refuses a regression (shrink-only: an `ok` cell never becomes `fn`). */
export function nextBaseline(run: FuzzRun, diff: BaselineDiff): TpInvarianceBaseline {
  if (diff.regressions.length + diff.lost.length > 0)
    throw new Error(
      `refusing to record ${diff.regressions.length + diff.lost.length} TP regression(s) into the shrink-only baseline`,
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
