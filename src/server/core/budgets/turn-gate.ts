/**
 * The ONE LLM turn-admission primitive shared by every coding-swarm engine (`minimal`, `accelerated`, `high-coord`):
 *   - `reserveTurn` / `createTurnGate` reserve a turn synchronously BEFORE `complete()` is awaited, so concurrent
 *     workers can never overshoot the operator's `maxTurns` between a check and the post-response increment;
 *   - `isRunRefusal` is the single classifier for "the run itself refused this turn" (USD / turn budget, deadline,
 *     abort): every engine stops the worker gracefully on it instead of failing the run as `worker_failed`;
 *   - `createTurnProgress` renders the tiny host-attested progress line a worker appends before each turn and emits
 *     the explore-before-prove counters (append-only: it never rewrites or compacts any prior message).
 */

/**
 * The serving port refused the turn because the run itself stopped (USD / turn budget, wall-clock deadline, abort):
 * the worker stops with `budget`, never failing the run.
 */
export class SwarmTurnRefusedError extends Error {
  override readonly name = 'SwarmTurnRefusedError'
}

/** Error class names a host port throws when the run refuses another turn (matched by class name across realms). */
const RUN_REFUSAL_ERROR_NAMES: ReadonlySet<string> = new Set([
  'SwarmTurnRefusedError',
  'LlmBudgetExceededError',
])

/** `true` when `err` is a run-level turn refusal (a graceful stop), never a worker failure. */
export function isRunRefusal(err: unknown): boolean {
  if (err instanceof SwarmTurnRefusedError) return true
  return err instanceof Error && RUN_REFUSAL_ERROR_NAMES.has(err.name)
}

/** Mutable admitted-turn count a gate reserves against (an engine-owned ledger or context). */
export interface TurnReservations {
  turns: number
}

/** Reserve one turn against `maxTurns` (absent = unbounded); `false` = the turn budget is exhausted. */
export function reserveTurn(state: TurnReservations, maxTurns: number | undefined): boolean {
  if (maxTurns !== undefined && state.turns >= maxTurns) return false
  state.turns += 1
  return true
}

/** Hand back a reserved turn the serving port refused (it was never served, so it must not count as used). */
export function releaseTurn(state: TurnReservations): void {
  state.turns = Math.max(0, state.turns - 1)
}

export interface TurnGateInput {
  readonly maxTurns?: number
  /** Operator gate checked first (abort + USD budget); `false` refuses without reserving. */
  readonly withinBudget: () => boolean
  /** Called once per refusal when the turn budget (not the USD budget) refused the turn. */
  readonly onTurnBudget: () => void
}

/** Synchronous admission: budget check, then an atomic reservation (no `await` between check and increment). */
export function createTurnGate(input: TurnGateInput): () => boolean {
  const state: TurnReservations = { turns: 0 }
  return () => {
    if (!input.withinBudget()) return false
    if (reserveTurn(state, input.maxTurns)) return true
    input.onTurnBudget()
    return false
  }
}

// ---- Host-attested progress (one appended line per turn; never a rewrite of prior history) ----

export interface TurnProgressInput {
  readonly spendUsd: () => number
  readonly elapsedSec: () => number
  /** Operator USD budget (`Infinity` / absent = unbounded). */
  readonly budgetUsd?: number
  /** Absolute run deadline (epoch ms); absent = no wall-clock deadline. */
  readonly deadlineMs?: number
  readonly now: () => number
  readonly counter: (name: string, delta?: number) => void
}

export interface TurnProgress {
  /**
   * One executed non-prove exploration action (a `kovo-run` explore round or a workspace shell command such as a
   * source read): raw telemetry only, so a worker reading source for many turns sees the count grow.
   */
  noteExplore(): void
  /** A `--prove` attempt at worker turn `turns`: emits `explore_since_prove` (+ `turns_to_first_prove` once). */
  noteProve(turns: number): void
  /** The 1-line host-attested status for the next turn. */
  line(turns: number): string
}

const usd = (n: number): string => `$${n.toFixed(2)}`

export function createTurnProgress(input: TurnProgressInput): TurnProgress {
  let exploresSinceProve = 0
  let proved = false
  return {
    noteExplore: () => void (exploresSinceProve += 1),
    noteProve(turns) {
      input.counter('explore_since_prove', exploresSinceProve)
      if (!proved) input.counter('turns_to_first_prove', turns)
      proved = true
      exploresSinceProve = 0
    },
    line(turns) {
      const budget = input.budgetUsd
      const cap = budget !== undefined && Number.isFinite(budget) ? usd(budget) : 'unbounded'
      const elapsed = Math.round(input.elapsedSec())
      const deadline =
        input.deadlineMs === undefined
          ? 'none'
          : `${elapsed + Math.max(0, Math.round((input.deadlineMs - input.now()) / 1000))}s`
      return [
        `[host progress] spend ${usd(input.spendUsd())}/${cap}`,
        `elapsed ${elapsed}s/${deadline}`,
        `turns ${turns}`,
        `explores_since_prove ${exploresSinceProve}`,
      ].join(' · ')
    },
  }
}
