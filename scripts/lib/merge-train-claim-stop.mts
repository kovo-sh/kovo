/**
 * Who ended a merge-train claimant: the record that lets reclaimDeadClaims (merge-train-batch-size.mts) charge only
 * real crashes to a claimed head.
 *
 * A claimant (the merge-batch process that ran merge-train-queue `dequeueReadyBatch` with its own pid) that receives
 * an external stop signal — the standing consumer's restart (systemd stops the whole unit; a second daemon signal
 * SIGTERMs the cycle's process group), an operator stop — marks its own in-flight claims `claimStop: '<SIGNAL>'` under
 * the queue lock before it dies. The next reclaim settles those claims as an environment fault (merge-infra-verdict
 * runFaultRow `callerStopping`: never charged to the head's RETRY_BUDGET). A claimant that dies without a mark (an
 * uncaught throw, an OOM / SIGKILL, a stop whose mark could not be written) stays a charged `crash` head fault (fail
 * closed: bounded by RETRY_BUDGET).
 */

/** Stop signals a claimant records before dying (their default action terminates the process). */
export const CLAIM_STOP_SIGNALS: readonly NodeJS.Signals[] = ['SIGTERM', 'SIGINT', 'SIGHUP']

/** The queue-entry fields the stop record reads and writes. */
export interface ClaimStopEntry {
  state?: unknown
  claimedBy?: unknown
  claimStop?: unknown
}

/** Mark `claimant`'s in-flight claims as ended by `signal` (an external stop, not a crash). Returns how many. */
export function markClaimsStopped(
  entries: ClaimStopEntry[],
  claimant: number,
  signal: NodeJS.Signals,
): number {
  let marked = 0
  for (const e of entries) {
    if (e.state !== 'in_flight' || e.claimedBy !== claimant) continue
    e.claimStop = signal
    marked += 1
  }
  return marked
}

/** Did an external stop end this claim (its claimant recorded the signal before dying)? */
export const claimEndedByStop = (e: ClaimStopEntry): boolean =>
  typeof e.claimStop === 'string' && (CLAIM_STOP_SIGNALS as readonly string[]).includes(e.claimStop)

const recorders = new Map<string, (signal: NodeJS.Signals) => void>() // queue file -> stop record (process-scoped)
let installed = false

/**
 * Install (once per process) the stop recorder for this process's claims on queue `file`: on a stop signal every
 * registered `record(signal)` runs (a failed write is reported and the claim stays a charged crash), then, when no
 * other listener owns the signal, it is re-raised so the process still terminates with that signal.
 */
export function recordClaimStopsOnSignal(
  file: string,
  record: (signal: NodeJS.Signals) => void,
  report: (line: string) => void,
): void {
  recorders.set(file, record)
  if (installed) return
  installed = true
  const onStop = (signal: NodeJS.Signals) => {
    for (const [queue, write] of recorders) {
      try {
        write(signal)
      } catch (err) {
        const why = err instanceof Error ? err.message : String(err)
        report(`CLAIM_STOP_UNRECORDED queue=${queue} signal=${signal} error=${JSON.stringify(why)}`)
      }
    }
    for (const s of CLAIM_STOP_SIGNALS) process.off(s, onStop)
    installed = false
    recorders.clear()
    if (process.listenerCount(signal) === 0) process.kill(process.pid, signal)
  }
  for (const s of CLAIM_STOP_SIGNALS) process.on(s, onStop)
}
