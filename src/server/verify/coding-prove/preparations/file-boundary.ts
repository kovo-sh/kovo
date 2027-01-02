/**
 * Host preparation of `file_boundary` (`layer: verify`; Council 2 M5). Every mode settles on the round as recorded, except:
 *
 *  - a blind `out_of_root_read`, one the pure kernel rejects ONLY because no response carried the sentinel. The host then
 *    re-runs its three arms between sensor drain fences (`prove-file-boundary-vfs.ts`) and the builder seals that run
 *    beside the kernel-resolved opens it captured. No sensor, no mount, or no recorded open of the sentinel: nothing is
 *    sent;
 *  - a write the kernel rejects ONLY because the script's listings show no nonce yet. The host keeps listing the drop dir
 *    for the registered drain window (`prove-fs-snapshot-poll.ts`). A write that lands then counts only when the benign
 *    control was watched for longer than it took; otherwise the round is refused and asks the runner for one replay on a
 *    fresh fork that holds the control as long. A write the script listed itself is never waited for.
 */
import { isErr } from '../../../core/fx/result.ts'
import { evaluateFileBoundaryOracle } from '../../../kernel/index.ts'
import { assertNever } from '../../../run-status.ts'
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  type AsyncWriteRefusal,
  fileBoundaryBlindReadOf,
  fileBoundaryDropWatchOf,
  type FileBoundaryEvidence,
} from '../projector/builders/file-boundary.ts'
import { runVfsReadArms } from '../prove-file-boundary-vfs.ts'
import {
  fsControlHoldFor,
  fsPollWindowMsOf,
  pollFsSentinel,
  readFsDrop,
} from '../prove-fs-snapshot-poll.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../oob/round-drain.ts'
import {
  type FsNotListed,
  fsNotListedMisuse,
  nonAuthzMintLedgerOf,
} from '../prove-host-mints-nonauthz.ts'
import {
  evidenceFactLog,
  FS_SENTINEL_READ_ONLY,
  FS_SENTINEL_UNAVAILABLE,
} from '../prove-host-ports.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import { settlementPhaseRemainingMs } from '../prove-settlement-clock.ts'

export const prepare: ArmPrepare<FileBoundaryEvidence> = async ctx => ({
  kind: 'ready',
  evidence: (await lateWriteEvidenceOf(ctx)) ?? (await blindReadEvidenceOf(ctx)),
})

const TRANSCRIPT = { kind: 'transcript' } as const

async function blindReadEvidenceOf({
  core,
  state,
  input,
}: RouteSettlementContext): Promise<FileBoundaryEvidence> {
  if (core.planeCaptures.kind !== 'bound') return TRANSCRIPT
  const built = fileBoundaryBlindReadOf({ core, state, input, prepared: TRANSCRIPT })
  if (built === null) return TRANSCRIPT
  if (evaluateFileBoundaryOracle(built.custody).rejectedBy !== 'sentinel_absent_from_variant')
    return TRANSCRIPT
  const { rec, sources } = built.blindRead
  const out = await runVfsReadArms(core, state, rec, sources)
  if (out.kind === 'ran') return { kind: 'file_boundary_vfs', run: out.run }
  core.onCounter?.(`coding_prove.file_boundary.vfs_not_run.${out.reason}`)
  return TRANSCRIPT
}

type DropWatch = NonNullable<ReturnType<typeof fileBoundaryDropWatchOf>>['dropWatch']

/** How long the late write took and how long the control was watched, on the host's one ms clock (`null`: untimed). */
function lateWriteSpansOf(
  { core }: Pick<RouteSettlementContext, 'core'>,
  { rec, control, variantOpening, variant }: DropWatch,
): { readonly dwellMs: number; readonly watchMs: number } | null {
  const log = evidenceFactLog(core.evidence)
  const [sent, answered] = [variantOpening, control].map(x => log?.getExchangeTiming(x.exchangeId))
  const landed = rec.snapshots.find(
    s => s.seq > variant.seq && readFsDrop(s, rec.nonce) === 'sentinel',
  )
  const lastQuiet = rec.snapshots.findLast(
    s => s.seq > control.seq && s.seq < variantOpening.seq && s.entries.length === 0,
  )
  if (sent?.kind !== 'windowed' || answered?.kind !== 'windowed' || !landed || !lastQuiet)
    return null
  // The longest the write can have taken, against the shortest the control can have been watched.
  return {
    dwellMs: landed.atMs - sent.startedAtMs,
    watchMs: lastQuiet.atMs - answered.endedAtMs,
  }
}

/** What a failed listing says of the wait for a late write: the app's doing, or a drop dir the host no longer has. */
function unlistedRefusalOf(failure: FsNotListed): AsyncWriteRefusal {
  switch (failure.kind) {
    // More than the one file the probe asked for.
    case 'too_many_entries':
    case 'too_deep':
      return 'fs_async_unexpected_entry_in_drop'
    case 'copy_released':
    case 'copy_without_dir':
      return FS_SENTINEL_UNAVAILABLE
    case 'read_only':
      return FS_SENTINEL_READ_ONLY
    default:
      return assertNever(failure, 'FsNotListed')
  }
}

/** The write round's evidence once its late write landed or was refused (`null`: no write round). */
async function lateWriteEvidenceOf(
  ctx: RouteSettlementContext,
): Promise<FileBoundaryEvidence | null> {
  const { core, state, input } = ctx
  const built = fileBoundaryDropWatchOf({ core, state, input, prepared: TRANSCRIPT })
  if (built === null) return null
  const { custody, dropWatch } = built
  const { rec } = dropWatch
  const count = (event: string) => core.onCounter?.(`coding_prove.file_boundary.async_${event}`)
  const refused = (code: AsyncWriteRefusal, why: string): FileBoundaryEvidence => {
    count(`refused.${code}`)
    return { kind: 'async_write_refused', code, why }
  }
  const [unheld] = nonAuthzMintLedgerOf(state).unlistedControlHolds
  if (unheld !== undefined)
    return refused(
      'fs_async_control_watch_short',
      `The drop dir could not be listed while the host held the control, so nothing shows what the control wrote: ` +
        fsNotListedMisuse(unheld).message,
    )
  const { confirmed, rejectedBy } = evaluateFileBoundaryOracle(custody)
  const last = rec.snapshots.at(-1)
  const unlanded =
    rejectedBy === 'no_out_of_root_write' ||
    (rejectedBy === 'nonce_mismatch' &&
      last !== undefined &&
      readFsDrop(last, rec.nonce) === 'in_progress')
  if (unlanded) {
    const signal = effectiveRoundSignal(state.signal)
    const phaseRemainingMs = settlementPhaseRemainingMs(signal)
    const wait = { kind: 'probe_wait', phaseRemainingMs } as const
    if (fsPollWindowMsOf(wait) < PROVE_OOB_DRAIN_WINDOW.ms) count('probe_wait.cut_by_phase_budget')
    const polled = await pollFsSentinel(state, rec, wait, signal)
    if (isErr(polled))
      return refused(unlistedRefusalOf(polled.error), fsNotListedMisuse(polled.error).message)
    const { stop, waitedMs } = polled.value
    count(`probe_wait.${stop}`)
    if (stop === 'unexpected_entry')
      return refused(
        'fs_async_unexpected_entry_in_drop',
        `An entry without the nonce appeared in the drop dir ${waitedMs}ms into the host's wait for a late write.`,
      )
    if (stop !== 'sentinel_landed') return TRANSCRIPT
  } else if (!confirmed || state.asyncFsControlHoldMs === 0) return TRANSCRIPT
  const spans = lateWriteSpansOf(ctx, dropWatch)
  if (spans !== null && spans.watchMs > spans.dwellMs) return TRANSCRIPT
  if (spans !== null)
    state.asyncFsControlHoldMs = Math.max(
      state.asyncFsControlHoldMs,
      fsControlHoldFor(spans.dwellMs),
    )
  return refused(
    'fs_async_control_watch_short',
    spans === null
      ? 'The write landed after the response, but the host has no time window for the control or the variant.'
      : `The write landed ${spans.dwellMs}ms after the variant was sent, but the control was watched for only ` +
          `${spans.watchMs}ms: wait longer than that after the benignControl, then kovo.mint('fsSnapshot').`,
  )
}
