/**
 * Raw host fact appended when a swarm Coordinator turn calls no tool (narration only). Shared by every Coordinator loop
 * (`coding-swarm-coordinator`, `coding-swarm-coord-v2`): a tool-less turn is NEVER a finish — the Coordinator ends only
 * via its explicit finish tool, the budget / turn gate, the deadline / abort signal, or a fatal provider failure.
 * The notice is appended as one new user message (the KV prefix is never rewritten).
 */

/** Live raw facts at the tool-less turn (the same values the `[host progress]` line reports). */
export interface NarrationOnlyFacts {
  /** Running + queued workers. */
  readonly activeWorkers: number
  readonly idleSlots: number
  readonly spendUsd: number
  readonly budgetUsd: number
  readonly elapsedSec: number
  /** Total run window in seconds (`null`: no deadline). */
  readonly windowSec: number | null
}

/** The engine's own tool names, cited verbatim in the notice. */
export interface CoordinatorToolNames {
  readonly spawn: string
  readonly wait: string
  readonly message: string
  readonly finish: string
}

/** `elapsed + seconds to deadline` (`null` without a deadline): the run window the notice reports. */
export function coordinatorWindowSec(
  elapsedSec: number,
  deadlineMs: number | null,
  nowMs: number,
): number | null {
  if (deadlineMs === null) return null
  return Math.round(elapsedSec + Math.max(0, (deadlineMs - nowMs) / 1000))
}

export function renderNarrationOnlyNotice(
  f: NarrationOnlyFacts,
  tools: CoordinatorToolNames,
): string {
  const window = f.windowSec === null ? 'none' : `${f.windowSec}s`
  return (
    `[host notice] No tool called (narration only). active_workers=${f.activeWorkers} idle_slots=${f.idleSlots} ` +
    `spend=$${f.spendUsd.toFixed(2)}/$${f.budgetUsd.toFixed(2)} elapsed=${Math.round(f.elapsedSec)}s/${window}. ` +
    `Call a tool (${tools.spawn} / ${tools.wait} / ${tools.message} / bash) or call ${tools.finish} when done.`
  )
}
