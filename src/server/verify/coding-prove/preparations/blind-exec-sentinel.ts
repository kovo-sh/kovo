/** Host preparation of `blind_exec_sentinel` (`layer: verify`): closes the host watch of the planted sentinel's drop tree. */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { waitWithinDrain } from '../oob-round-drain.ts'
import { blindExecRoundOf, type DropWatch } from '../projector/builders/blind-exec-sentinel.ts'
import { blindExecWatchDueMs } from '../prove-causal-blind-exec-producer.ts'
import { snapshotFsSentinel, type FsSentinelRecord } from '../prove-host-mints-nonauthz.ts'
import { openOobDrainWindow } from '../prove-oob-custody.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import type { RoundState } from '../prove-round-state.ts'
import { ProveSandboxApiMisuseError } from '../prove-sandbox-api.ts'

/**
 * Closes the host watch: one host listing at settlement, then (when a listing already holds a product) a wait until
 * every pair's due instant and a closing listing. The wait is bounded by the registered drain window and the round's
 * signal; a watch the bound cuts short stays short (the kernel then rejects the control window).
 */
async function closeHostWatch(
  state: RoundState,
  rec: FsSentinelRecord,
  dueMs: () => number | null,
): Promise<DropWatch> {
  try {
    snapshotFsSentinel(state, rec)
    const due = dueMs()
    if (due === null || Date.now() >= due) return { kind: 'closed' }
    const { controlWatch } = openOobDrainWindow(effectiveRoundSignal(state.signal))
    await waitWithinDrain(
      Math.min(due - Date.now(), controlWatch.remainingMs()),
      controlWatch.signal,
    )
    snapshotFsSentinel(state, rec)
    return { kind: 'closed' }
  } catch (err) {
    if (err instanceof ProveSandboxApiMisuseError) return { kind: 'unlisted', why: err.message }
    throw err
  }
}

/** A round whose arms never bound has no watch to close: its builder names the gap. */
export const prepare: ArmPrepare = async ctx => {
  const round = blindExecRoundOf(ctx)
  if (round.kind === 'gap') return { kind: 'transcript' }
  const { ledger, pairs, rec } = round
  const watch = await closeHostWatch(ctx.state, rec, () => {
    const due = pairs.map(p => blindExecWatchDueMs(ledger, p, rec.snapshots))
    return due.some(d => d !== null) ? Math.max(...due.map(d => d ?? 0)) : null
  })
  return { kind: 'drop_watch', watch }
}
