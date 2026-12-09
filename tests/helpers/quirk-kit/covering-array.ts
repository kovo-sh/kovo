/**
 * Quirk-kit covering arrays (zero-LLM matrix v2, Wave 0): a deterministic, constrained, mixed-strength IPOG generator
 * plus an INDEPENDENT coverage certificate checker that treats the generator as untrusted.
 *
 * Strength model: `t = 2` over every pair of axes PLUS `t = 3` over every triple drawn from `coreAxes` (e.g.
 * `{handler, denial, codec, identity}`).
 *
 * Constraint model: `valid(partial)` judges PARTIAL assignments (absent axes are unassigned) and must be closed —
 * it rejects a partial assignment iff no completion of it is valid. A required t-tuple is one that `valid` admits.
 *
 * Applicability projection: an axis may list `NOT_APPLICABLE` as a value (e.g. `codec` for a handler that never decodes
 * a body). Tuples containing `NOT_APPLICABLE` are never required (an inapplicable axis has no interaction to cover),
 * and `projectApplicable(row)` drops those axes before a matrix cell consumes the row.
 *
 * Determinism: all tie-breaking flows from the canonical seeded PRNG in `tests/kernel-prop/generators.ts`.
 */
import { createRng } from '../../kernel-prop/generators.ts'
import type { Rng } from '../../kernel-prop/generators.ts'

export const NOT_APPLICABLE = 'n/a'

export type PartialRow = Readonly<Record<string, string>>
export type CoveringRow = Readonly<Record<string, string>>

export interface CoveringSpec {
  /** Axis name -> ordered value domain (may include `NOT_APPLICABLE`). Insertion order is the row key order. */
  readonly axes: Readonly<Record<string, readonly string[]>>
  /** Axes whose every triple must be covered (`t = 3`); fewer than 3 core axes means pure pairwise. */
  readonly coreAxes: readonly string[]
  /** Closed constraint over partial assignments. */
  readonly valid: (partial: PartialRow) => boolean
  readonly seed: number
}

export interface CoverageCertificate {
  readonly ok: boolean
  readonly requiredTuples: number
  readonly uncovered: readonly PartialRow[]
  /** Indexes of rows that are incomplete, use an undeclared value, or violate `valid`. */
  readonly invalidRows: readonly number[]
}

type Tuple = ReadonlyArray<readonly [axis: string, value: string]>

/** Drop inapplicable axes so a cell only sees the knobs that matter for its row. */
export function projectApplicable(row: CoveringRow): PartialRow {
  return Object.fromEntries(Object.entries(row).filter(([, v]) => v !== NOT_APPLICABLE))
}

function assertSpec(spec: CoveringSpec): string[] {
  const names = Object.keys(spec.axes)
  if (names.length < 2) throw new Error('covering-array: need at least 2 axes')
  for (const [axis, values] of Object.entries(spec.axes)) {
    if (new Set(values).size !== values.length)
      throw new Error(`covering-array: duplicate value on axis ${axis}`)
    if (!values.some(v => v !== NOT_APPLICABLE))
      throw new Error(`covering-array: axis ${axis} has no applicable value`)
  }
  for (const c of spec.coreAxes)
    if (!names.includes(c)) throw new Error(`covering-array: core axis ${c} is not an axis`)
  if (new Set(spec.coreAxes).size !== spec.coreAxes.length)
    throw new Error('covering-array: duplicate core axis')
  return names
}

const covers = (row: PartialRow, tuple: Tuple): boolean => tuple.every(([a, v]) => row[a] === v)
const tupleKey = (tuple: Tuple): string => tuple.map(([a, v]) => `${a}=${v}`).join('|')
const asPartial = (tuple: Tuple): PartialRow => Object.fromEntries(tuple)

/** Required tuples whose LAST axis is `axis` and whose other axes all precede it in `order`. */
function requiredEndingAt(spec: CoveringSpec, order: readonly string[], k: number): Tuple[] {
  const axis = order[k]!
  const core = new Set(spec.coreAxes)
  const groups: string[][] = order.slice(0, k).map(a => [a, axis])
  if (core.has(axis)) {
    const prior = order.slice(0, k).filter(a => core.has(a))
    for (let i = 0; i < prior.length; i++)
      for (let j = i + 1; j < prior.length; j++) groups.push([prior[i]!, prior[j]!, axis])
  }
  const out: Tuple[] = []
  for (const group of groups) {
    let partials: Array<Array<readonly [string, string]>> = [[]]
    for (const a of group) {
      const vals = spec.axes[a]!.filter(v => v !== NOT_APPLICABLE)
      partials = partials.flatMap(p => vals.map(v => [...p, [a, v] as const]))
    }
    for (const t of partials) if (spec.valid(asPartial(t))) out.push(t)
  }
  return out
}

/** Depth-first completion of the unassigned axes, honoring `valid` at every step. */
function complete(
  spec: CoveringSpec,
  order: readonly string[],
  row: Record<string, string>,
  rng: Rng,
): boolean {
  const idx = order.findIndex(a => row[a] === undefined)
  if (idx < 0) return true
  const axis = order[idx]!
  for (const v of rng.shuffle(spec.axes[axis]!)) {
    row[axis] = v
    if (spec.valid(row) && complete(spec, order, row, rng)) return true
  }
  delete row[axis]
  return false
}

/**
 * IPOG (in-parameter-order) growth: seed with the required tuples of the leading axes, then for each further axis do
 * horizontal growth (pick the value per row that covers the most outstanding tuples) and vertical growth (merge each
 * leftover tuple into a compatible don't-care row, else append a new row); finally complete don't-cares under `valid`.
 */
export function generateCoveringArray(spec: CoveringSpec): CoveringRow[] {
  const names = assertSpec(spec)
  const rng = createRng(spec.seed)
  const core = new Set(spec.coreAxes)
  const bySize = (a: string, b: string): number =>
    spec.axes[b]!.length - spec.axes[a]!.length || names.indexOf(a) - names.indexOf(b)
  const order = [
    ...names.filter(a => core.has(a)).sort(bySize),
    ...names.filter(a => !core.has(a)).sort(bySize),
  ]

  const rows: Array<Record<string, string>> = []
  for (let k = 1; k < order.length; k++) {
    const axis = order[k]!
    // The leading block starts with no rows: vertical growth below seeds them from its required tuples.
    let pending = requiredEndingAt(spec, order, k)
    // Horizontal growth.
    for (const row of rows) {
      if (row[axis] !== undefined || pending.length === 0) continue
      let best: { value: string; gain: number } | null = null
      for (const v of rng.shuffle(spec.axes[axis]!)) {
        const trial = { ...row, [axis]: v }
        if (!spec.valid(trial)) continue
        const gain = pending.filter(t => covers(trial, t)).length
        if (gain > 0 && (best === null || gain > best.gain)) best = { value: v, gain }
      }
      if (best === null) continue
      row[axis] = best.value
      pending = pending.filter(t => !covers(row, t))
    }
    // Vertical growth.
    for (const t of pending) {
      if (rows.some(r => covers(r, t))) continue
      const host = rows.find(
        r =>
          t.every(([a, v]) => r[a] === undefined || r[a] === v) &&
          spec.valid({ ...r, ...asPartial(t) }),
      )
      if (host) Object.assign(host, asPartial(t))
      else rows.push({ ...asPartial(t) })
    }
  }
  for (const row of rows) {
    if (!complete(spec, order, row, rng))
      throw new Error(
        `covering-array: valid() is not closed; cannot complete ${tupleKey(Object.entries(row))}`,
      )
  }
  return rows.map(r => Object.fromEntries(names.map(a => [a, r[a]!])))
}

/** Untrusted-generator certificate: enumerate EVERY required t-tuple independently and demand coverage >= 1. */
export function verifyCoveringArrayCertificate(
  spec: CoveringSpec,
  rows: readonly CoveringRow[],
): CoverageCertificate {
  const names = Object.keys(spec.axes)
  const groups: string[][] = []
  for (let i = 0; i < names.length; i++)
    for (let j = i + 1; j < names.length; j++) groups.push([names[i]!, names[j]!])
  const c = names.filter(a => spec.coreAxes.includes(a))
  for (let i = 0; i < c.length; i++)
    for (let j = i + 1; j < c.length; j++)
      for (let k = j + 1; k < c.length; k++) groups.push([c[i]!, c[j]!, c[k]!])
  const invalidRows = rows.flatMap((r, i) =>
    names.every(a => spec.axes[a]!.includes(r[a]!)) && spec.valid(r) ? [] : [i],
  )
  const sound = rows.filter((_, i) => !invalidRows.includes(i))
  const uncovered: PartialRow[] = []
  let requiredTuples = 0
  for (const group of groups) {
    let tuples: Array<Record<string, string>> = [{}]
    for (const a of group)
      tuples = tuples.flatMap(t =>
        spec.axes[a]!.filter(v => v !== NOT_APPLICABLE).map(v => ({ ...t, [a]: v })),
      )
    for (const t of tuples.filter(t => spec.valid(t))) {
      requiredTuples++
      if (!sound.some(r => Object.entries(t).every(([a, v]) => r[a] === v))) uncovered.push(t)
    }
  }
  return {
    ok: uncovered.length === 0 && invalidRows.length === 0,
    requiredTuples,
    uncovered,
    invalidRows,
  }
}
