/**
 * Host-polled drop listings of an asynchronous `file_boundary` write (`layer: verify`). A target may answer `202` and let a
 * worker write the file later, after the script took its last `fsSnapshot`. The host then keeps listing the drop dir:
 *
 *   - `probe_wait` (settlement): until the nonce lands, a foreign entry appears, or the registered drain window ends. It
 *     takes at most half of what the settlement phase has left, so the kernel can still judge the round afterwards;
 *   - `control_hold` (exit of `kovo.control(...)`): for a fixed time, so a worker the benign control queued is given at
 *     least as long to write as the probe's own worker took. Any entry ends it: the control window is contaminated.
 *
 * Every listing is an ordinary recorded `fsSnapshot`; the kernel judges them exactly as it judges the script's. A listing
 * that fails ends the wait; a control whose hold ended so is no control (`unlistedControlHolds`).
 */
import { pollUntil, type PollClock, SYSTEM_POLL_CLOCK } from '../../core/async/poll-until.ts'
import { isErr, mapResult, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { PROVE_SETTLE_POLL_INTERVAL_MS } from '../../run-safety-budgets.ts'
import { assertNever } from '../../run-status.ts'
import { PROVE_OOB_DRAIN_MS, PROVE_OOB_DRAIN_WINDOW } from './oob/round-drain.ts'
import {
  type FsDirEntry,
  type FsDropListing,
  type FsNotListed,
  fsNotListedMisuse,
  type FsSentinelRecord,
  listFsSentinel,
  nonAuthzMintLedgerOf,
} from './prove-host-mints-nonauthz.ts'
import type { RoundState } from './prove-round-state.ts'

/** Whether the host's content scan found the write nonce in one entry. */
export function entryCarriesNonce({ nonceCarriage }: FsDirEntry): boolean {
  switch (nonceCarriage.kind) {
    case 'exact':
    case 'contains':
      return true
    case 'absent':
    case 'unscanned':
      return false
    default:
      return assertNever(nonceCarriage, 'NonceCarriage')
  }
}

/** Whether an entry without the nonce may still become the probe's file: a parent directory, or a write in progress. */
function mayStillLand({ content }: FsDirEntry, nonce: string): boolean {
  switch (content.kind) {
    case 'directory':
      return true
    case 'whole':
      return nonce.startsWith(content.text)
    case 'withheld':
      return content.reason === 'unreadable'
    default:
      return assertNever(content, 'FsSentinelEntryContent')
  }
}

/** What one listing shows. The nonce decides it, whatever else the same archive or upload left beside it. */
export type FsDropReading = 'empty' | 'sentinel' | 'in_progress' | 'unexpected'

export function readFsDrop({ entries }: FsDropListing, nonce: string): FsDropReading {
  if (entries.length === 0) return 'empty'
  if (entries.some(entryCarriesNonce)) return 'sentinel'
  return entries.every(e => mayStillLand(e, nonce)) ? 'in_progress' : 'unexpected'
}

/** Which wait a poll serves (module doc). */
export type FsSnapshotPollMode =
  | { readonly kind: 'probe_wait'; readonly phaseRemainingMs: number }
  | { readonly kind: 'control_hold'; readonly holdMs: number }

/** Why a poll ended. */
export type FsSnapshotPollStop =
  | 'sentinel_landed'
  | 'unexpected_entry'
  | 'window_elapsed'
  | 'aborted'

export interface FsSnapshotPollOutcome {
  readonly stop: FsSnapshotPollStop
  /** The last listing taken (already recorded on the sentinel). */
  readonly listing: FsDropListing
  readonly waitedMs: number
}

/** How long `mode` may list: a test narrows only the probe's await, never the control's hold. */
export function fsPollWindowMsOf(mode: FsSnapshotPollMode): number {
  switch (mode.kind) {
    case 'probe_wait':
      return Math.min(PROVE_OOB_DRAIN_WINDOW.ms, mode.phaseRemainingMs / 2)
    case 'control_hold':
      return Math.min(mode.holdMs, PROVE_OOB_DRAIN_MS)
    default:
      return assertNever(mode, 'FsSnapshotPollMode')
  }
}

/**
 * Lists `rec`'s drop dir now, then every poll interval until `mode` is served, its window ends, `signal` aborts or a
 * listing fails.
 */
export async function pollFsSentinel(
  state: RoundState,
  rec: FsSentinelRecord,
  mode: FsSnapshotPollMode,
  signal: AbortSignal,
  clock: PollClock = SYSTEM_POLL_CLOCK,
): Promise<Result<FsSnapshotPollOutcome, FsNotListed>> {
  const startedMs = clock.now()
  const ends = (reading: FsDropReading): boolean =>
    mode.kind === 'control_hold'
      ? reading !== 'empty'
      : reading === 'sentinel' || reading === 'unexpected'
  const { kind, value } = await pollUntil({
    read: () =>
      mapResult(listFsSentinel(state, rec), listing => ({
        listing,
        reading: readFsDrop(listing, rec.nonce),
      })),
    done: read => isErr(read) || ends(read.value.reading),
    intervalMs: PROVE_SETTLE_POLL_INTERVAL_MS,
    deadlineMs: startedMs + fsPollWindowMsOf(mode),
    ...{ signal, clock },
  })
  if (isErr(value)) return value
  const { listing, reading } = value.value
  const stopOf = (): FsSnapshotPollStop => {
    switch (kind) {
      case 'satisfied':
        return reading === 'sentinel' ? 'sentinel_landed' : 'unexpected_entry'
      case 'expired':
        return 'window_elapsed'
      case 'aborted':
        return 'aborted'
      default:
        return assertNever(kind, 'PollOutcome.kind')
    }
  }
  return ok({ stop: stopOf(), listing, waitedMs: clock.now() - startedMs })
}

/**
 * The control hold a replay needs after the probe's write took `dwellMs`: twice that and one poll interval, so the
 * replay's own, slightly different dwell is still covered. The coverage check reads recorded instants, never this value.
 */
export const fsControlHoldFor = (dwellMs: number): number =>
  Math.min(2 * dwellMs + PROVE_SETTLE_POLL_INTERVAL_MS, PROVE_OOB_DRAIN_MS)

/**
 * `control` with the round's hold at its exit (`asyncFsControlHoldMs`; `0`: none). `kovo.control('variant', fn)` fills the
 * probe's own slot, so it is never held. A hold that could not list the drop dir throws at the script, and the ledger keeps
 * why: a script that catches it still has no control.
 */
export function withFsControlHold(
  state: RoundState,
  control: (...args: readonly unknown[]) => Promise<unknown>,
  gate: <T>(op: (signal: AbortSignal) => Promise<T>) => Promise<T>,
): (...args: readonly unknown[]) => Promise<unknown> {
  return async (...args) => {
    const view = await control(...args)
    const { fsSentinels, unlistedControlHolds } = nonAuthzMintLedgerOf(state)
    const rec = fsSentinels.at(-1)
    const holdMs = state.asyncFsControlHoldMs
    if (holdMs > 0 && rec !== undefined && args[0] !== 'variant') {
      const mode = { kind: 'control_hold', holdMs } as const
      const held = await gate(signal => pollFsSentinel(state, rec, mode, signal))
      if (isErr(held)) unlistedControlHolds.push(held.error)
      unwrapOrThrow(held, fsNotListedMisuse)
    }
    return view
  }
}
