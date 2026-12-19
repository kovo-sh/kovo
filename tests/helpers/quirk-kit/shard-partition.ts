/**
 * Quirk-matrix shard partitions: one shard's certified covering array split across sibling test files so no single
 * file outgrows the fast-gate per-file wall budget, with every planned cell still run exactly once.
 *
 * Every part plans the FULL shard (same seed, same certificate) and runs the round-robin slice `row index % of ===
 * index`, so row ids, wires and open-FN keys are byte-identical to the unsplit shard. The part count is
 * auto-discovered from the sibling files (`quirk-matrix-shard-<name>.test.ts` is part 1, `...-part-<n>.test.ts` the
 * rest; no registry): a missing, duplicate or non-contiguous part fails the suite, so a slice can never silently drop.
 */
import { readdirSync } from 'node:fs'
import { basename, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

/** The slice of a shard's planned rows one test file runs. */
export type ShardSlice =
  | { readonly kind: 'whole' }
  | { readonly kind: 'part'; readonly index: number; readonly of: number }

export const WHOLE_SHARD: ShardSlice = { kind: 'whole' }

const SHARD_FILE_RE = /^quirk-matrix-shard-(.+?)(?:-part-(\d+))?\.test\.ts$/

/** Part number (1-based) of a shard file name, or null when it is not a file of `shard`. */
function partOf(shard: string, file: string): number | null {
  const m = SHARD_FILE_RE.exec(file)
  if (!m || m[1] !== shard) return null
  return m[2] === undefined ? 1 : Number(m[2])
}

/** The slice the calling shard file (`import.meta.url`) owns among its auto-discovered sibling parts. */
export function discoverShardSlice(shard: string, fileUrl: string): ShardSlice {
  const file = fileURLToPath(fileUrl)
  const own = partOf(shard, basename(file))
  if (own === null) throw new Error(`${basename(file)} is not a file of quirk shard ${shard}`)
  const parts = readdirSync(dirname(file))
    .map(f => partOf(shard, f))
    .filter((n): n is number => n !== null)
    .sort((a, b) => a - b)
  if (parts.some((n, i) => n !== i + 1))
    throw new Error(
      `quirk shard ${shard}: parts must be exactly 1..${parts.length}, found ${parts.join(',')}`,
    )
  return parts.length === 1 ? WHOLE_SHARD : { kind: 'part', index: own - 1, of: parts.length }
}

/** Rows (or any planned items) this slice runs: all of them, or the round-robin `index % of` subset. */
export function sliceItems<T>(items: readonly T[], slice: ShardSlice): readonly T[] {
  if (slice.kind === 'whole') return items
  return items.filter((_, i) => i % slice.of === slice.index)
}

/** True when this slice owns the shard's fixed solo cells (the whole shard, or part 1). */
export const ownsSoloCells = (slice: ShardSlice): boolean =>
  slice.kind === 'whole' || slice.index === 0

/** Suite-name suffix: empty for a whole shard, ` part i/n` otherwise. */
export const sliceLabel = (slice: ShardSlice): string =>
  slice.kind === 'whole' ? '' : ` part ${slice.index + 1}/${slice.of}`

/**
 * Open-FN records this slice scores: a record keyed to a planned row another slice runs belongs to that slice; every
 * other record (this slice's rows, or a stale key no slice plans) stays, so stale records still fail the ratchet.
 */
export function sliceOpenFnTargets<T extends { readonly defect: string; readonly wire: string }>(
  targets: readonly T[],
  planned: readonly { readonly defect: { readonly id: string }; readonly wire: string }[],
  ran: readonly { readonly defect: { readonly id: string }; readonly wire: string }[],
): T[] {
  const key = (defect: string, wire: string) => `${defect}\u0000${wire}`
  const ranKeys = new Set(ran.map(r => key(r.defect.id, r.wire)))
  const elsewhere = new Set(planned.map(r => key(r.defect.id, r.wire)).filter(k => !ranKeys.has(k)))
  return targets.filter(t => !elsewhere.has(key(t.defect, t.wire)))
}
