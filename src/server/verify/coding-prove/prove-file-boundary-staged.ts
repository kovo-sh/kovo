/**
 * Which requests and which directory listings a `file_boundary` write round compares (`layer: verify`, pure). One arm may
 * be a chain: upload, then process, then a trailing trigger. The script's `kovo.control` / `kovo.probe` bind one request
 * of each chain, at any position; the host's own listings say where the control chain ends and the variant chain starts.
 */
import { assertNever } from '../../run-status.ts'
import { entryCarriesNonce } from './prove-fs-snapshot-poll.ts'
import type { FsSentinelRecord } from './prove-host-mints.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'

export type DropListing = FsSentinelRecord['snapshots'][number]

/** Both arms in send order (each holds its bound request) and the three listings that bracket them. */
export interface StageSplit {
  readonly control: readonly RecordedRoundExchange[]
  readonly variant: readonly RecordedRoundExchange[]
  readonly before: DropListing
  readonly between: DropListing
  readonly after: DropListing
}

/**
 * Which listing of a window the kernel reads. `first_non_empty_else_last`: any entry ever listed counts, even one
 * cleaned up later (both veto windows: contamination must veto). `strongest_witness_else_last`: the latest listing of the
 * highest `witnessRank` (the probe window: an async write lands after the first listing, a partial file is complete only
 * once flushed, and a target may reap the file again before the last listing).
 */
type WindowListingPick = 'first_non_empty_else_last' | 'strongest_witness_else_last'

/** What one listing witnesses: 2 = an entry carrying the nonce, 1 = entries without it, 0 = an empty drop dir. */
function witnessRank({ entries }: DropListing): 0 | 1 | 2 {
  if (entries.some(entryCarriesNonce)) return 2
  return entries.length > 0 ? 1 : 0
}

/** The recorded listing `pick` selects, unmodified, from the listings inside `(from, to)` (`undefined`: it holds none). */
function settledListing(
  rec: FsSentinelRecord,
  from: number,
  to: number,
  pick: WindowListingPick,
): DropListing | undefined {
  const window = rec.snapshots.filter(s => s.seq > from && s.seq < to)
  switch (pick) {
    case 'first_non_empty_else_last':
      return window.find(s => s.entries.length > 0) ?? window.at(-1)
    case 'strongest_witness_else_last':
      return window.reduce<DropListing | undefined>(
        (best, s) => (best === undefined || witnessRank(s) >= witnessRank(best) ? s : best),
        undefined,
      )
    default:
      return assertNever(pick, 'WindowListingPick')
  }
}

/** The arms with the listings around them; `null` when one of the three windows holds no listing. */
function bracketed(
  rec: FsSentinelRecord,
  control: readonly RecordedRoundExchange[],
  variant: readonly RecordedRoundExchange[],
): StageSplit | null {
  const veto = 'first_non_empty_else_last'
  const before = settledListing(rec, -Infinity, control[0]!.seq, veto)
  const between = settledListing(rec, control.at(-1)!.seq, variant[0]!.seq, veto)
  const after = settledListing(rec, variant.at(-1)!.seq, Infinity, 'strongest_witness_else_last')
  return before && between && after ? { control, variant, before, between, after } : null
}

/** One request per side: the two bound arms alone. */
export const singleArmSplitOf = (
  rec: FsSentinelRecord,
  control: RecordedRoundExchange,
  variant: RecordedRoundExchange,
): StageSplit | null => bracketed(rec, [control], [variant])

/**
 * The round's two equally long chains, or `null` (the caller judges the two bound arms alone, where the kernel refuses
 * every other request of the round). The control chain opens with the first request after the mint and ends at a listing;
 * the variant chain is the same number of requests right after it. Each holds its bound arm, and exactly one listing
 * position may split the round so. A request left over after the variant chain is no stage: it stays a round exchange,
 * where the kernel admits only an exact replay of the last stage.
 *
 * A listing inside the control chain that shows any entry voids the split: the control wrote out of root and removed it
 * again. An entry listed between the chains becomes `between`, so the kernel names it.
 */
export function stageSplitOf(
  rec: FsSentinelRecord,
  exchanges: readonly RecordedRoundExchange[],
  control: RecordedRoundExchange,
  variant: RecordedRoundExchange,
): StageSplit | null {
  const sent = exchanges.filter(x => x.seq > rec.mintedSeq).toSorted((a, b) => a.seq - b.seq)
  const [controlAt, variantAt] = [sent.indexOf(control), sent.indexOf(variant)]
  if (controlAt < 0) return null
  const lengths = new Set(rec.snapshots.map(s => sent.filter(x => x.seq < s.seq).length))
  const [length, ...others] = [...lengths].filter(
    n => n > 1 && controlAt < n && variantAt >= n && variantAt < 2 * n && 2 * n <= sent.length,
  )
  if (length === undefined || others.length > 0) return null
  const split = bracketed(rec, sent.slice(0, length), sent.slice(length, 2 * length))
  if (split === null) return null
  const [opening, closing] = [split.control[0]!.seq, split.control.at(-1)!.seq]
  const isDirty = rec.snapshots.some(
    s => s.seq > opening && s.seq < closing && s.entries.length > 0,
  )
  return isDirty ? null : split
}

/**
 * The request a two-write `kovo.control` / `kovo.probe` of an `out_of_root_read` round is about: the last of an upload and
 * the trigger that processes it. Only a round that reads a minted `fsSentinel` has such an arm: the kernel credits the
 * host's planted secret alone, so the upload before the trigger adds no witness. `null` (the caller refuses the phase as
 * before): no such round, any other number of writes, or the script returned a response of another request.
 */
export function resolveFileBoundaryReadPhaseArm<T extends { readonly seq: number }>(
  writes: readonly T[],
  opts: { readonly hasFsSentinel: boolean; readonly returned?: T | null },
): T | null {
  if (!opts.hasFsSentinel || writes.length !== 2) return null
  const [, trigger] = writes.toSorted((a, b) => a.seq - b.seq)
  return trigger !== undefined && (opts.returned ?? trigger) === trigger ? trigger : null
}

/** What a running phase needs of its round to take that arm. */
export interface StagedReadPort {
  /** True iff the round settles as an `out_of_root_read` of an `fsSentinel` it already minted (`settlesSentinelRead`). */
  readonly readsFsSentinel: () => boolean
  /** Told whenever a phase took the arm: a universal round may then settle as that read alone. */
  readonly onStagedSentinelRead: () => void
}

/** {@link resolveFileBoundaryReadPhaseArm} for a running phase; the round is told when the arm is taken. */
export function stagedReadArmOf<T extends { readonly seq: number }>(
  port: StagedReadPort,
  writes: readonly T[],
  returned: T | null,
): T | null {
  const hasFsSentinel = port.readsFsSentinel()
  const arm = resolveFileBoundaryReadPhaseArm(writes, { hasFsSentinel, returned })
  if (arm !== null) port.onStagedSentinelRead()
  return arm
}
