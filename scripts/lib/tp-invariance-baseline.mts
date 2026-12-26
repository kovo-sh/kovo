/**
 * The cells the kernel fuzzers settle, their deterministic draw and the shrink-only recall ratchet over them (pure).
 *
 * Shared by the TP-invariance engine (`tp-invariance-engine.mts`) and the clean-twin fuzzer's benign-noise lane
 * (`clean-twin-noise-lane.mts`), which key their cells into the one baseline `scripts/tp-invariance-baseline.json`.
 */
import { fnv1a } from './seeded-rng.mts'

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
export type FixtureSide = 'tp' | 'fp'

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
  /** `split`: two entrypoints judged the unmutated capsule apart; `no_verdict`: unreadable or malformed as recorded. */
  readonly cause: 'split' | 'no_verdict'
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

/** Rendezvous ranking of `pool` for `key`; every seed but the gate's salts the hash, so it draws other fixtures. */
export const rankBy = <F extends { readonly id: string }>(
  key: string,
  pool: readonly F[],
  seed: number,
): F[] =>
  pool
    .map(f => ({ f, r: fnv1a(`${seed === GATE_SEED ? '' : `${seed}|`}${key}|${f.id}`) }))
    .sort((a, b) => a.r - b.r || (a.f.id < b.f.id ? -1 : 1))
    .map(x => x.f)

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

/** What the ratchet reads of a run. */
export interface RatchetRun {
  readonly cells: readonly CellResult[]
  readonly identityMisses: readonly IdentityMiss[]
  /** Noise seeds that reached no verdict (never fuzzed); a `tp` one loses its surviving baseline cells. */
  readonly unreadable: readonly UnreadableSeed[]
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

export function diffBaseline(run: RatchetRun, baseline: TpInvarianceBaseline | null): BaselineDiff {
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
export function nextBaseline(run: RatchetRun, diff: BaselineDiff): TpInvarianceBaseline {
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
