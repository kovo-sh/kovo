/**
 * What happened to the lists of one JSON document between two reads of it. Pure over the two documents; who read them,
 * and whether anything but the probe may explain the change, is the caller's question (`readback-delta.ts`).
 *
 * A list gained or lost entries only when they stood together in one place, every other entry kept its value and its order,
 * and the rest of the document is the same but for numbers that moved by exactly as many (the list's own count).
 */
import { isDeepStrictEqual } from 'node:util'
import { stableCanonicalJson } from '../../kernel/support/json-leaves.ts'
import { isRecord } from '../../protocol/wire-error.ts'
import { scalarLeaves, type ScalarLeaf } from '../coding-prove/support/json-leaves.ts'
import { clockOf } from './counterparty-witness.ts'

/** `reordered`: the same entries in another order. `unexplained`: no change, or any other one. Neither shows a write. */
export type CollectionDelta = 'inserted' | 'removed' | 'reordered' | 'unexplained'

/** The neighbouring entries one list gained or lost: `count` of them from `at`, in `entries`, the longer of its two states. */
interface EntryRun {
  readonly path: ScalarLeaf[0]
  readonly entries: readonly unknown[]
  readonly at: number
  readonly count: number
}

export type CollectionChange =
  | {
      readonly kind: Extract<CollectionDelta, 'inserted' | 'removed'>
      readonly runs: readonly [EntryRun, ...EntryRun[]]
    }
  | { readonly kind: Extract<CollectionDelta, 'reordered' | 'unexplained'> }

/** One difference between the two documents. */
type Step =
  | { readonly kind: 'run'; readonly by: number; readonly run: EntryRun }
  | { readonly kind: 'number'; readonly by: number }
  | { readonly kind: 'reordered' }
  /** One entry of a list changed in its place. */
  | {
      readonly kind: 'entry'
      readonly path: ScalarLeaf[0]
      readonly entries: readonly unknown[]
      readonly at: number
      readonly now: unknown
    }

export const textOf = (value: ScalarLeaf[1]): string => String(value).trim().toLowerCase()

/** A scalar that may be an id, as text. */
export const idTextOf = (value: ScalarLeaf[1]): string | null =>
  typeof value === 'string' || typeof value === 'number' ? String(value).toLowerCase() : null

/** The two lists hold the same entries, each as often. */
function isSameMultiset(was: readonly unknown[], now: readonly unknown[]): boolean {
  const [a, b] = [was, now].map(list => list.map(stableCanonicalJson))
  return !a!.includes(null) && isDeepStrictEqual(a!.toSorted(), b!.toSorted())
}

function listStepOf(
  was: readonly unknown[],
  now: readonly unknown[],
  path: ScalarLeaf[0],
): Step | null {
  const by = now.length - was.length
  if (by === 0) {
    const moved = was.flatMap((entry, i) => (isDeepStrictEqual(entry, now[i]) ? [] : [i]))
    const [at, ...others] = moved
    if (at !== undefined && others.length === 0)
      return { kind: 'entry', path, entries: was, at, now: now[at] }
    return isSameMultiset(was, now) ? { kind: 'reordered' } : null
  }
  const [entries, rest] = by > 0 ? [now, was] : [was, now]
  const count = Math.abs(by)
  const at = entries.findIndex((entry, i) => i >= rest.length || !isDeepStrictEqual(entry, rest[i]))
  return isDeepStrictEqual(entries.toSpliced(at, count), rest)
    ? { kind: 'run', by, run: { path, entries, at, count } }
    : null
}

/** Every difference between the two documents; `null`: one of them is none a list explains. */
function stepsOf(was: unknown, now: unknown, path: ScalarLeaf[0] = []): readonly Step[] | null {
  if (isDeepStrictEqual(was, now)) return []
  if (typeof was === 'number' && typeof now === 'number') return [{ kind: 'number', by: now - was }]
  if (Array.isArray(was) && Array.isArray(now)) {
    const step = listStepOf(was, now, path)
    return step === null ? null : [step]
  }
  if (!isRecord(was) || !isRecord(now)) return null
  const keys = Object.keys(was)
  if (keys.length !== Object.keys(now).length || !keys.every(k => Object.hasOwn(now, k)))
    return null
  const steps = keys.map(k => stepsOf(was[k], now[k], [...path, k]))
  return steps.every(s => s !== null) ? steps.flat() : null
}

const UNEXPLAINED: CollectionChange = { kind: 'unexplained' }

/** How the lists of the document changed from `was` to `now`. */
export function collectionChangeOf(was: unknown, now: unknown): CollectionChange {
  const steps = stepsOf(was, now) ?? []
  if (steps.length > 0 && steps.every(s => s.kind === 'reordered')) return { kind: 'reordered' }
  const runs = steps.flatMap(s => (s.kind === 'run' ? [s] : []))
  const [first, ...others] = runs
  if (first === undefined) return UNEXPLAINED
  const isOneWay = others.every(({ by }) => by > 0 === first.by > 0)
  // A number beside the lists is their count, or something else moved too.
  const isCounted = steps.every(
    s => s.kind === 'run' || (s.kind === 'number' && runs.some(({ by }) => by === s.by)),
  )
  if (!isOneWay || !isCounted) return UNEXPLAINED
  return {
    kind: first.by > 0 ? 'inserted' : 'removed',
    runs: [first.run, ...others.map(({ run }) => run)],
  }
}

/** The leaves of the entries gained or lost, by name; an entry that shows only a clock has none. */
export const runLeavesOf = (runs: readonly EntryRun[]): readonly string[] =>
  runs.flatMap(({ path, entries, at, count }) =>
    entries
      .slice(at, at + count)
      .flatMap((entry, i) => scalarLeaves(entry, [...path, String(at + i)]))
      .filter(([, value]) => clockOf(textOf(value)) === null)
      .map(([leaf]) => leaf.join('.')),
  )

/** The entry at `at` holds an id of `ids` in a field that tells all the entries apart. */
function isNamedEntry(entries: readonly unknown[], at: number, ids: ReadonlySet<string>): boolean {
  const rows = entries.map(
    entry => new Map(scalarLeaves(entry).map(([p, value]) => [JSON.stringify(p), idTextOf(value)])),
  )
  const isKey = (field: string): boolean => {
    const values = rows.map(row => row.get(field) ?? null)
    return !values.includes(null) && new Set(values).size === values.length
  }
  return [...rows[at]!].some(([field, id]) => id !== null && ids.has(id) && isKey(field))
}

/** The leaves of the one entry the document lost, when `ids` name it. `[]`: no such entry. */
export function vanishedEntryOf(
  change: CollectionChange,
  ids: ReadonlySet<string>,
): readonly string[] {
  if (change.kind !== 'removed') return []
  const [{ path, entries, at, count }, ...others] = change.runs
  if (others.length > 0 || count !== 1 || !isNamedEntry(entries, at, ids)) return []
  return scalarLeaves(entries[at]).map(([p]) => [...path, at, ...p].join('.'))
}

/**
 * The leaves that changed in the one entry `ids` name, when nothing else in the document did (`status: open` to `closed`).
 * It keeps its fields and its id. A clock, or a number that may be a counter, is no such change.
 */
export function changedEntryOf(
  was: unknown,
  now: unknown,
  ids: ReadonlySet<string>,
): readonly string[] {
  const [step, ...others] = stepsOf(was, now) ?? []
  if (step?.kind !== 'entry' || others.length > 0) return []
  const { path, entries, at } = step
  if (!isNamedEntry(entries, at, ids) || !isNamedEntry(entries.with(at, step.now), at, ids))
    return []
  const [old, shown] = [entries[at], step.now].map(
    entry =>
      new Map(scalarLeaves(entry).map(([p, value]) => [[...path, at, ...p].join('.'), value])),
  )
  if (old!.size !== shown!.size || ![...old!.keys()].every(leaf => shown!.has(leaf))) return []
  return [...shown!].flatMap(([leaf, value]) => {
    const before = old!.get(leaf)
    const isState =
      before !== undefined &&
      before !== value &&
      [before, value].every(v => typeof v !== 'number' && clockOf(textOf(v)) === null)
    return isState ? [leaf] : []
  })
}
