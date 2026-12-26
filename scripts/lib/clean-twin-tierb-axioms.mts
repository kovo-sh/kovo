/**
 * Tier-B small-scope exhaustive axiom check over the REAL kernel (Audit 15 section 3; pure, deterministic, `$0`).
 *
 * The bounded model checker (`clean-twin-bmc.mts`) asks "does a clean twin refuse?". Tier B asks whether the verdict
 * respects the kernel's algebra under evidence edits that must never mint a confirmation. Every edit is applied
 * to each REFUSED anchor (the seed's realized one-axis must-reject neighbours) and must leave it refused:
 *
 * - `A1_wire_loss`: one exchange's response cut on the wire, or two cited role exchanges cut together. Losing bytes
 *   only turns support off and vetoes on.
 * - `A2_principal_renaming`: an injective renaming of the principal names (credential values, persona and tenant
 *   labels) at whole-token boundaries in every string: every transposition, plus two adversarial pools whose fresh
 *   names are superstrings of each other (`qzk`, `bqzk`, `bbqzk`), so any substring match on a name shows up.
 * - `A3_citation_permutation`: two adjacent exchanges swapped in one recorded array. Host order stamps travel with
 *   each record, so only citation position moves: a first-match pick in citation order shows up.
 * - `A4_exact_replay`: one exchange record duplicated in place (same id, same bytes).
 *
 * The same edits run on the confirming baseline too. A baseline flip is a recall loss, not a false positive: it is
 * reported (`recallFlips`), never counted as checked. An axiom no seed could realize is reported in
 * `unrealizedAxioms`, so a vacuous pass is visible. Bound: anchors x edits, both finite per seed (no sampling).
 */
import { cutResponseBodies, type FuzzVerdict } from './clean-twin-mutator.mts'
import type { CleanTwinPool, TierBJob } from './clean-twin-worker-pool.mts'
import {
  baselineCellOf,
  MODEL_AXES,
  mustReject,
  realizeCell,
  type Axis,
  type ModelCell,
  type ModelEvaluator,
  type ModelSeed,
} from './clean-twin-model-cells.mts'
import {
  compact,
  credentialOf,
  isExchange,
  isRec,
  mapStrings,
  rolesOf,
  str,
  subjectRoot,
  withRoot,
  exchangeIndex,
  type FuzzSubject,
} from './clean-twin-subject.mts'

export const TIER_B_AXIOMS = [
  'A1_wire_loss',
  'A2_principal_renaming',
  'A3_citation_permutation',
  'A4_exact_replay',
] as const
export type TierBAxiom = (typeof TIER_B_AXIOMS)[number]

export interface TierBEdit {
  readonly axiom: TierBAxiom
  readonly label: string
  readonly subject: FuzzSubject
}

export interface TierBWitness {
  readonly seed: string
  readonly evaluator: string
  /** The refused anchor: the one-axis must-reject cell the edit was applied to. */
  readonly anchor: string
  readonly axiom: TierBAxiom
  readonly edit: string
  readonly confirmed: true
}

export interface TierBRecallFlip {
  readonly seed: string
  readonly evaluator: string
  readonly axiom: TierBAxiom
  readonly edit: string
  readonly rejectedBy: string | null
}

export interface TierBReport {
  readonly seeds: number
  readonly anchors: number
  readonly checked: number
  readonly evaluations: number
  readonly perAxiom: Readonly<Record<TierBAxiom, number>>
  readonly unrealizedAxioms: readonly TierBAxiom[]
  readonly skippedBaselines: readonly {
    readonly seed: string
    readonly evaluator: string
    readonly rejectedBy: string | null
  }[]
  /** Confirming baseline edits that refuse: recall loss under an axiom (informational, never a pass). */
  readonly recallFlips: readonly TierBRecallFlip[]
  readonly counterexamples: readonly TierBWitness[]
}

/** Every realized one-axis must-reject neighbour of the seed's baseline cell (fixed axis / value order). */
export function refusedAnchors(
  subject: FuzzSubject,
): { readonly label: string; readonly subject: FuzzSubject }[] {
  const base = baselineCellOf(subject)
  const axes = Object.keys(MODEL_AXES) as Axis[]
  return axes.flatMap(axis =>
    (MODEL_AXES[axis] as readonly string[]).flatMap(value => {
      if (value === base[axis]) return []
      const cell = { ...base, [axis]: value } as ModelCell
      if (!mustReject(cell)) return []
      const r = realizeCell(subject, base, cell)
      return r.kind === 'realized' ? [{ label: `${axis}=${value}`, subject: r.subject }] : []
    }),
  )
}

/** Every array of exchange records in `root`, by JSON path (the ledger, a transcript, a facts list). */
function exchangeArrays(root: unknown): (readonly (string | number)[])[] {
  const out: (readonly (string | number)[])[] = []
  const walk = (v: unknown, path: readonly (string | number)[]): void => {
    if (Array.isArray(v)) {
      if (v.length >= 1 && v.every(isExchange)) out.push(path)
      v.forEach((x, i) => walk(x, [...path, i]))
    } else if (isRec(v)) for (const [k, x] of Object.entries(v)) walk(x, [...path, k])
  }
  walk(root, [])
  return out
}

/** `root` with the array at `path` replaced by `f(array)` (structural clone along the path only). */
function editArray(
  root: unknown,
  path: readonly (string | number)[],
  f: (xs: readonly unknown[]) => unknown[],
): unknown {
  if (path.length === 0) return f(root as unknown[])
  const [head, ...rest] = path
  if (Array.isArray(root)) return root.map((x, i) => (i === head ? editArray(x, rest, f) : x))
  const rec = root as Record<string, unknown>
  return { ...rec, [head as string]: editArray(rec[head as string], rest, f) }
}

/** The principal names of a subject: credential values, persona and tenant labels (sorted, distinct). */
function principalNames(root: unknown): string[] {
  const names = new Set<string>()
  for (const ex of exchangeIndex(root).values()) {
    for (const [k, v] of Object.entries(credentialOf(ex))) {
      if (typeof v !== 'string') continue
      if (k.toLowerCase() === 'cookie')
        for (const pair of v.split(';')) names.add(pair.slice(pair.indexOf('=') + 1).trim())
      else names.add(v.trim().split(/\s+/).pop() ?? '')
    }
    for (const label of [str(ex.actorPersona), str(ex.actorTenant)]) if (label) names.add(label)
  }
  return [...names].filter(n => /^[A-Za-z0-9_][A-Za-z0-9_.@:-]*$/.test(n)).sort()
}

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

/** Apply the injective renaming `pi` at whole-token boundaries (a name inside a longer word is a different name). */
function renameTokens(root: unknown, pi: ReadonlyMap<string, string>): unknown {
  const keys = [...pi.keys()].sort((a, b) => b.length - a.length).map(escapeRe)
  const re = new RegExp(`(?<![A-Za-z0-9_])(?:${keys.join('|')})(?![A-Za-z0-9_])`, 'g')
  return mapStrings(root, s => s.replace(re, m => pi.get(m) ?? m))
}

function renamings(names: readonly string[]): { label: string; pi: Map<string, string> }[] {
  const out: { label: string; pi: Map<string, string> }[] = []
  for (let i = 0; i < names.length; i++)
    for (let j = i + 1; j < names.length; j++)
      out.push({
        label: `swap(${names[i]},${names[j]})`,
        pi: new Map([
          [names[i]!, names[j]!],
          [names[j]!, names[i]!],
        ]),
      })
  if (names.length > 0) {
    const chain = (k: number): string => `${'b'.repeat(k)}qzk`
    out.push({ label: 'superstring-chain', pi: new Map(names.map((n, k) => [n, chain(k)])) })
    out.push({
      label: 'superstring-chain-reversed',
      pi: new Map(names.map((n, k) => [n, chain(names.length - 1 - k)])),
    })
  }
  return out
}

/** Every Tier-B edit of one subject, in fixed axiom order. */
export function tierBEdits(s: FuzzSubject): TierBEdit[] {
  const root = subjectRoot(s)
  const edits: TierBEdit[] = []
  const push = (axiom: TierBAxiom, label: string, next: unknown): void => {
    edits.push({ axiom, label, subject: withRoot(s, next) })
  }
  const ids = [...exchangeIndex(root).keys()].sort()
  for (const id of ids) {
    const r = cutResponseBodies(s, [id])
    if (r.applied) edits.push({ axiom: 'A1_wire_loss', label: `cut(${id})`, subject: r.mutated })
  }
  const roles = rolesOf(s)
  const cited = compact([roles.probe, roles.anchor, roles.before, roles.after, ...roles.anon])
  for (let i = 0; i < cited.length; i++)
    for (let j = i + 1; j < cited.length; j++) {
      const r = cutResponseBodies(s, [cited[i]!, cited[j]!])
      if (r.applied)
        edits.push({
          axiom: 'A1_wire_loss',
          label: `cut(${cited[i]},${cited[j]})`,
          subject: r.mutated,
        })
    }
  const names = principalNames(root)
  for (const { label, pi } of renamings(names))
    push('A2_principal_renaming', label, renameTokens(root, pi))
  for (const path of exchangeArrays(root)) {
    const at = path.join('.')
    const length = (
      path.reduce<unknown>((v, k) => (v as Record<string, unknown>)[k], root) as unknown[]
    ).length
    for (let i = 0; i + 1 < length; i++)
      push(
        'A3_citation_permutation',
        `swap(${at}[${i}],[${i + 1}])`,
        editArray(root, path, xs => [...xs.slice(0, i), xs[i + 1], xs[i], ...xs.slice(i + 2)]),
      )
    for (let i = 0; i < length; i++)
      push(
        'A4_exact_replay',
        `dup(${at}[${i}])`,
        editArray(root, path, xs => [...xs.slice(0, i + 1), xs[i], ...xs.slice(i + 1)]),
      )
  }
  return edits
}

/** Run every Tier-B edit over every refused anchor (and the baseline) of every confirming seed. */
export function tierBCheck(
  seeds: readonly ModelSeed[],
  evaluators: readonly ModelEvaluator[],
): TierBReport {
  const perAxiom = Object.fromEntries(TIER_B_AXIOMS.map(a => [a, 0])) as Record<TierBAxiom, number>
  const skippedBaselines: { seed: string; evaluator: string; rejectedBy: string | null }[] = []
  const recallFlips: TierBRecallFlip[] = []
  const counterexamples: TierBWitness[] = []
  let [anchors, checked, evaluations] = [0, 0, 0]
  for (const { seed, subject } of seeds) {
    const memo = new Map<string, FuzzVerdict>()
    const verdict = (s: FuzzSubject, e: ModelEvaluator): FuzzVerdict => {
      const key = `${e.name}\u0000${JSON.stringify(s)}`
      const hit = memo.get(key)
      if (hit !== undefined) return hit
      evaluations++
      const v = e.evaluate(s)
      memo.set(key, v)
      return v
    }
    const confirms = (s: FuzzSubject, e: ModelEvaluator): boolean => verdict(s, e).confirmed
    const misses = evaluators.flatMap(e => {
      const v = verdict(subject, e)
      return v.confirmed ? [] : [{ seed, evaluator: e.name, rejectedBy: v.rejectedBy }]
    })
    if (misses.length > 0) {
      skippedBaselines.push(...misses)
      continue
    }
    // A1 loss may refuse a confirming baseline by design (support turns off); every other axiom must keep it.
    for (const edit of tierBEdits(subject)) {
      if (edit.axiom === 'A1_wire_loss') continue
      for (const e of evaluators) {
        const v = verdict(edit.subject, e)
        if (!v.confirmed)
          recallFlips.push({
            seed,
            evaluator: e.name,
            axiom: edit.axiom,
            edit: edit.label,
            rejectedBy: v.rejectedBy,
          })
      }
    }
    for (const anchor of refusedAnchors(subject)) {
      anchors++
      for (const edit of tierBEdits(anchor.subject)) {
        checked++
        perAxiom[edit.axiom]++
        for (const e of evaluators)
          if (confirms(edit.subject, e))
            counterexamples.push({
              seed,
              evaluator: e.name,
              anchor: anchor.label,
              axiom: edit.axiom,
              edit: edit.label,
              confirmed: true,
            })
      }
    }
  }
  return {
    seeds: seeds.length,
    anchors,
    checked,
    evaluations,
    perAxiom,
    unrealizedAxioms: TIER_B_AXIOMS.filter(a => perAxiom[a] === 0),
    skippedBaselines,
    recallFlips,
    counterexamples,
  }
}

/** Per-seed shard reports (in seed order) merged to the report of one `tierBCheck` over the concatenated seeds. */
export function mergeTierBReports(shards: readonly TierBReport[]): TierBReport {
  const sum = (k: 'seeds' | 'anchors' | 'checked' | 'evaluations'): number =>
    shards.reduce((n, s) => n + s[k], 0)
  const perAxiom = Object.fromEntries(
    TIER_B_AXIOMS.map(a => [a, shards.reduce((n, s) => n + s.perAxiom[a], 0)]),
  ) as Record<TierBAxiom, number>
  return {
    seeds: sum('seeds'),
    anchors: sum('anchors'),
    checked: sum('checked'),
    evaluations: sum('evaluations'),
    perAxiom,
    unrealizedAxioms: TIER_B_AXIOMS.filter(a => perAxiom[a] === 0),
    skippedBaselines: shards.flatMap(s => s.skippedBaselines),
    recallFlips: shards.flatMap(s => s.recallFlips),
    counterexamples: shards.flatMap(s => s.counterexamples),
  }
}

/**
 * `tierBCheck` on `pool`, one job per seed, all submitted before this call returns: over `MODEL_EVALUATORS` when
 * `persisted` is `full`, else over the in-memory ones.
 */
export async function runTierBShards(
  pool: CleanTwinPool,
  seeds: readonly ModelSeed[],
  persisted: TierBJob['persisted'],
): Promise<TierBReport> {
  const groups = seeds.length === 0 ? [[]] : seeds.map(s => [s])
  return mergeTierBReports(
    await Promise.all(groups.map(g => pool.submit({ kind: 'tierb', seeds: g, persisted }))),
  )
}
