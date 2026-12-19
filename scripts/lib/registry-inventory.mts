/**
 * Identity-based shrink-only inventory diff for per-item registries (C103-W0-B, M5).
 *
 * A per-item registry (one record file per scenario / pin under a directory) is compared against its merge-base
 * inventory by record IDENTITY, never by count: a branch that deletes one record and adds another keeps the count
 * flat but still introduces a new id (`added.size > 0` with `next.size === base.size`), so count ratchets cannot see
 * it. The diff reports added ids, removed ids, duplicate ids, a missing registry directory, immutable-field edits,
 * and `active`-floor regressions (an active record removed or demoted). `enforceInventory` turns the diff into
 * typed violations: any addition needs the explicit allow flag / `Registry-add:` trailer (shrink-only), and any
 * active-floor regression needs `Verdict-flip:` (monotonic floor).
 */
import { isDeepStrictEqual } from 'node:util'

/** How a registry's record type exposes its identity, immutable fields, and floor membership. */
export interface RegistryRecordCodec<T> {
  /** Parse one record file; throws on a malformed record (callers decide warn vs fail-closed). */
  readonly parse: (text: string, label: string) => T
  readonly id: (record: T) => string
  /** Fields that may never change once a record id exists at base. */
  readonly immutableFields: readonly string[]
  /** Whether the record counts toward the monotonic floor (removal / demotion needs `Verdict-flip:`). */
  readonly isActive: (record: T) => boolean
  readonly field: (record: T, name: string) => unknown
}

export interface InventoryItem<T> {
  readonly file: string
  readonly record: T
}

export interface DuplicateId {
  readonly id: string
  readonly files: readonly string[]
}

export type Inventory<T> =
  | { readonly kind: 'missing_directory'; readonly dir: string }
  | {
      readonly kind: 'present'
      readonly dir: string
      readonly entries: ReadonlyMap<string, InventoryItem<T>>
      readonly duplicates: readonly DuplicateId[]
    }

export interface ImmutableEdit {
  readonly id: string
  readonly field: string
  readonly before: unknown
  readonly after: unknown
}

export interface InventoryDiff {
  readonly added: ReadonlySet<string>
  readonly removed: ReadonlySet<string>
  /** Equal-count identity swap: ids were added while the inventory size did not grow. */
  readonly identitySwap: boolean
  readonly duplicates: readonly DuplicateId[]
  readonly missingDirectory: readonly ('base' | 'next')[]
  readonly immutableEdits: readonly ImmutableEdit[]
  /** Active-at-base ids that were removed or are no longer active. */
  readonly floorRegressions: readonly string[]
}

export interface InventoryPolicy {
  /** Explicit allow flag or `Registry-add:` trailer: additions are otherwise rejected (shrink-only). */
  readonly allowAdditions: boolean
  /** `Verdict-flip:` trailer: active removals / demotions are otherwise rejected (monotonic floor). */
  readonly verdictFlip: boolean
}

export type InventoryViolation =
  | {
      readonly kind: 'added_without_allow'
      readonly ids: readonly string[]
      readonly identitySwap: boolean
    }
  | { readonly kind: 'duplicate_id'; readonly duplicate: DuplicateId }
  | { readonly kind: 'missing_directory'; readonly dir: string }
  | { readonly kind: 'immutable_edit'; readonly edit: ImmutableEdit }
  | { readonly kind: 'floor_regression'; readonly ids: readonly string[] }

/** Index records by codec identity, keeping every duplicate id (first file wins the entry slot). */
export function buildInventory<T>(
  dir: string,
  items: readonly InventoryItem<T>[] | null,
  codec: RegistryRecordCodec<T>,
): Inventory<T> {
  if (items === null) return { kind: 'missing_directory', dir }
  const entries = new Map<string, InventoryItem<T>>()
  const filesById = new Map<string, string[]>()
  for (const item of [...items].sort((a, b) => a.file.localeCompare(b.file))) {
    const id = codec.id(item.record)
    const files = filesById.get(id) ?? []
    files.push(item.file)
    filesById.set(id, files)
    if (!entries.has(id)) entries.set(id, item)
  }
  const duplicates = [...filesById]
    .filter(([, files]) => files.length > 1)
    .map(([id, files]) => ({ id, files }))
    .sort((a, b) => a.id.localeCompare(b.id))
  return { kind: 'present', dir, entries, duplicates }
}

function entriesOf<T>(inv: Inventory<T>): ReadonlyMap<string, InventoryItem<T>> {
  return inv.kind === 'present' ? inv.entries : new Map<string, InventoryItem<T>>()
}

/** Identity diff of `next` against `base`. */
export function diffInventory<T>(
  base: Inventory<T>,
  next: Inventory<T>,
  codec: RegistryRecordCodec<T>,
): InventoryDiff {
  const before = entriesOf(base)
  const after = entriesOf(next)
  const added = new Set([...after.keys()].filter(id => !before.has(id)).sort())
  const removed = new Set([...before.keys()].filter(id => !after.has(id)).sort())
  const immutableEdits: ImmutableEdit[] = []
  const floorRegressions: string[] = []
  for (const [id, was] of [...before].sort(([a], [b]) => a.localeCompare(b))) {
    const now = after.get(id)
    if (now === undefined) {
      if (codec.isActive(was.record)) floorRegressions.push(id)
      continue
    }
    if (codec.isActive(was.record) && !codec.isActive(now.record)) floorRegressions.push(id)
    for (const field of codec.immutableFields) {
      const b = codec.field(was.record, field)
      const a = codec.field(now.record, field)
      if (!isDeepStrictEqual(a, b)) immutableEdits.push({ id, field, before: b, after: a })
    }
  }
  const missingDirectory: ('base' | 'next')[] = []
  if (base.kind === 'missing_directory') missingDirectory.push('base')
  if (next.kind === 'missing_directory') missingDirectory.push('next')
  return {
    added,
    removed,
    identitySwap: added.size > 0 && after.size <= before.size,
    duplicates: next.kind === 'present' ? next.duplicates : [],
    missingDirectory,
    immutableEdits,
    floorRegressions,
  }
}

/**
 * Shrink-only + monotonic-floor enforcement. A missing base directory is a bootstrap (every record is an addition);
 * a missing current directory always fails closed.
 */
export function enforceInventory(
  diff: InventoryDiff,
  next: Inventory<unknown>,
  policy: InventoryPolicy,
): readonly InventoryViolation[] {
  const violations: InventoryViolation[] = []
  if (next.kind === 'missing_directory')
    violations.push({ kind: 'missing_directory', dir: next.dir })
  for (const duplicate of diff.duplicates) violations.push({ kind: 'duplicate_id', duplicate })
  if (diff.added.size > 0 && !policy.allowAdditions)
    violations.push({
      kind: 'added_without_allow',
      ids: [...diff.added],
      identitySwap: diff.identitySwap,
    })
  for (const edit of diff.immutableEdits) violations.push({ kind: 'immutable_edit', edit })
  if (diff.floorRegressions.length > 0 && !policy.verdictFlip)
    violations.push({ kind: 'floor_regression', ids: diff.floorRegressions })
  return violations
}

export function formatViolation(v: InventoryViolation): string {
  switch (v.kind) {
    case 'added_without_allow':
      return (
        `added id(s) ${v.ids.join(', ')}${v.identitySwap ? ' (equal-count identity swap)' : ''}: ` +
        'the registry is shrink-only; pass the explicit allow flag or a `Registry-add:` trailer'
      )
    case 'duplicate_id':
      return `duplicate id ${v.duplicate.id} in ${v.duplicate.files.join(', ')}`
    case 'missing_directory':
      return `registry directory ${v.dir} is missing from the current tree`
    case 'immutable_edit':
      return (
        `immutable field ${v.edit.field} of ${v.edit.id} changed ` +
        `${JSON.stringify(v.edit.before)} -> ${JSON.stringify(v.edit.after)}`
      )
    case 'floor_regression':
      return `active id(s) ${v.ids.join(', ')} removed or demoted without a \`Verdict-flip:\` trailer`
    default: {
      const never: never = v
      throw new Error(`unknown inventory violation ${JSON.stringify(never)}`)
    }
  }
}
