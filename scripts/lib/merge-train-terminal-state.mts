/**
 * THE merge-outcome terminality classifier (QA bug hunt 5f6f7f95e). A merge path (the DAG's red-main re-merge,
 * red-revert's merge-batch landing) must never read a transient outcome as the branch's final verdict:
 *   - `landed`: the branch is on the base (LANDED_STATUSES);
 *   - `transient`: nothing was judged yet, so waiting / re-running may still land it:
 *       `train_owned` (STILL_QUEUED: the train still holds the ticket queued / claimed / in flight),
 *       `red_lock`    (deferred behind a red `main-red.lock`: redMainVerdict),
 *       `no_verdict`  (nothing gated or landed: the merge lock stayed busy (GATE_UNAVAILABLE / LOCK_TIMEOUT) or the
 *                      base kept moving (BASE_MOVED));
 *   - `failed`: every other status, typed (a gate / review / conflict verdict, an unknown or ambiguous status).
 * `settleMerge` re-runs an attempt while its outcome is transient, within the caller's existing deadline; a deadline
 * expiry or an abort is its own non-landed variant (fail closed), never a guessed final state.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { redMainVerdict } from './kovo-dispatch-red-main.mts'
import { LANDED_STATUSES, MERGE_STATUS, isMergeStatus } from './merge-status.mts'

export type TransientCause = 'train_owned' | 'red_lock' | 'no_verdict'

export type MergeOutcomeState =
  | { readonly kind: 'landed'; readonly status: string }
  | { readonly kind: 'failed'; readonly status: string }
  | { readonly kind: 'transient'; readonly status: string; readonly cause: TransientCause }
export type TransientMergeState = Extract<MergeOutcomeState, { readonly kind: 'transient' }>
export type TerminalMergeState = Exclude<MergeOutcomeState, TransientMergeState>

/** The facts one merge outcome carries: its wire status and merge-batch's red-main fact (null: none). */
export interface MergeOutcomeFacts {
  readonly status: string
  readonly mainRed: string | null
}

const NO_VERDICT_STATUSES: readonly string[] = [
  MERGE_STATUS.GATE_UNAVAILABLE,
  MERGE_STATUS.LOCK_TIMEOUT,
  MERGE_STATUS.BASE_MOVED,
  MERGE_STATUS.PRIVATE_UNCHECKED,
]

export function classifyMergeOutcome(o: MergeOutcomeFacts): MergeOutcomeState {
  const { status } = o
  if (isMergeStatus(status) && LANDED_STATUSES.includes(status)) return { kind: 'landed', status }
  if (status === MERGE_STATUS.STILL_QUEUED)
    return { kind: 'transient', status, cause: 'train_owned' }
  if (redMainVerdict(o).red) return { kind: 'transient', status, cause: 'red_lock' }
  if (NO_VERDICT_STATUSES.includes(status))
    return { kind: 'transient', status, cause: 'no_verdict' }
  return { kind: 'failed', status }
}

/** A dispatcher merge record (merge-stream / merge-train outcome objects built in untyped .mjs); exit 0 is landed. */
export function classifyMergeRecord(m: {
  readonly exit: unknown
  readonly status: unknown
  readonly mainRed: unknown
}): MergeOutcomeState {
  const status = typeof m.status === 'string' ? m.status : ''
  if (m.exit === 0) return { kind: 'landed', status }
  const mainRed = typeof m.mainRed === 'string' && m.mainRed ? m.mainRed : null
  return classifyMergeOutcome({ status, mainRed })
}

/** True when a dispatcher merge record ended with no verdict (merge lock busy / base moved): never `merge-failed`. */
export function isNoVerdictRecord(m: Parameters<typeof classifyMergeRecord>[0]): boolean {
  const s = classifyMergeRecord(m)
  return s.kind === 'transient' && s.cause === 'no_verdict'
}

/** One poll between re-runs of a transient outcome (the DAG red-main wait's RED_LOCK_POLL_MS cadence). */
export const TRANSIENT_RECHECK_POLL_MS = 15_000

/** `ms` of sleep that resolves early (never rejects) once `signal` aborts; any other timer error propagates. */
export async function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  try {
    await delay(ms, undefined, { signal })
  } catch (err) {
    if (!signal.aborted) throw err
  }
}

/** The caller's existing wait budget: re-runs happen one `pollMs` apart until `budgetMs` (from the first attempt). */
export interface TransientWait {
  readonly budgetMs: number
  readonly pollMs: number
  readonly nowMs: () => number
  readonly sleep: (ms: number) => Promise<void>
  readonly signal: AbortSignal
}

export type SettledMerge<O> =
  | { readonly kind: 'terminal'; readonly state: TerminalMergeState; readonly outcome: O }
  | { readonly kind: 'deadline'; readonly state: TransientMergeState; readonly outcome: O }
  | { readonly kind: 'aborted'; readonly state: TransientMergeState; readonly outcome: O }

/**
 * Run `attempt(n)` (n = 0, 1, ...) until `classify` calls its outcome terminal; a transient outcome waits one poll and
 * re-runs while the budget lasts. `onTransient` reports each transient outcome that will be re-checked.
 */
export async function settleMerge<O>(
  attempt: (n: number) => Promise<O>,
  classify: (outcome: O) => MergeOutcomeState,
  wait: TransientWait,
  onTransient: (state: TransientMergeState, n: number) => void,
): Promise<SettledMerge<O>> {
  const deadline = wait.nowMs() + wait.budgetMs
  for (let n = 0; ; n += 1) {
    const outcome = await attempt(n)
    const state = classify(outcome)
    if (state.kind !== 'transient') return { kind: 'terminal', state, outcome }
    if (wait.signal.aborted) return { kind: 'aborted', state, outcome }
    if (wait.nowMs() + wait.pollMs > deadline) return { kind: 'deadline', state, outcome }
    onTransient(state, n)
    await wait.sleep(wait.pollMs)
    if (wait.signal.aborted) return { kind: 'aborted', state, outcome }
  }
}
