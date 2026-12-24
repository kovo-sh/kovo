/**
 * Worker shell health (operator decision `INFRA-GUARD: a`, extending the `sandbox_unavailable` startup guard): a run
 * whose worker shells are dead fails closed as a loud infra error instead of reading as a GREEN completion.
 *
 * Every sandbox shell call that settles is one host fact on the run ledger's `ShellHealthTally`:
 *   - succeeded: `execBash` returned, WHATEVER the command's own exit status (`rg` with no match exits 1, a command
 *     timeout reports `timedOut`): the shell works, so ordinary worker usage never counts against it;
 *   - sandbox infra error: `execBash` threw (the container / engine / lease broke) while the run was not stopping. The
 *     workspace already replaced the dead container and ran the command again (`seam-workspace.ts`), so a recovered
 *     fault is a success here.
 * A call cut short by the run's own abort is neither (the stop is not an infra fault).
 *
 * Two trips, both typed `SandboxDeadShellError`s the run's failure settlement classifies (`run-failure-settlement.ts`):
 *   - `sandbox_dead_shell_mid_run`: one worker saw `DEAD_SHELL_RETRY_STREAK` consecutive failed shell retries with zero
 *     recovery. A retry is a call issued after the worker observed the previous failure; sibling calls of one parallel
 *     batch failing on the same broken lease are one observation, and any success resets the streak. Its `scope` says
 *     who it ends: `worker` (that sub-worker retires alone, siblings keep going) while the run's shells are otherwise
 *     healthy; `run` when no shell call of the run ever succeeded, or a second session's shell died with no success
 *     anywhere since the first (a run-wide outage, not one worker's container).
 *   - `infra_dead_shell` (run end): the run attempted shell calls and none succeeded, or at least
 *     `NEAR_ZERO_MIN_ATTEMPTS` calls succeeded under `NEAR_ZERO_SUCCESS_RATIO` with sandbox infra errors among them.
 */
import { typedErrorLinkOf } from '../../runtime/sandbox/worker-sandbox-startup-error.ts'

/** The run's sandbox shell calls (shared by every session on the run ledger); attempted = succeeded + infra errors. */
export interface ShellHealthTally {
  shellCallsAttempted: number
  shellCallsSucceeded: number
  sandboxInfraErrors: number
  /** Sessions whose shell died (mid-run trip) since the run's last successful shell call. */
  deadSessionsSinceSuccess: number
}

export function emptyShellHealthTally(): ShellHealthTally {
  return {
    shellCallsAttempted: 0,
    shellCallsSucceeded: 0,
    sandboxInfraErrors: 0,
    deadSessionsSinceSuccess: 0,
  }
}

/** The two dead-shell settlement reasons (also the `sandboxDeadShell` class of `scripts/lib/infra-error-counters.mts`). */
export const DEAD_SHELL_REASONS = ['sandbox_dead_shell_mid_run', 'infra_dead_shell'] as const
export type DeadShellReason = (typeof DEAD_SHELL_REASONS)[number]

/** Who a dead shell ends: the one sub-worker that owns it, or the whole run. */
export type DeadShellScope = 'worker' | 'run'

/** Approved thresholds (`INFRA-GUARD: a`): a dead lane, and a near-zero run (success share of attempted calls). */
const DEAD_SHELL_RETRY_STREAK = 3
const NEAR_ZERO_MIN_ATTEMPTS = 5
const NEAR_ZERO_SUCCESS_RATIO = 0.1

export class SandboxDeadShellError extends Error {
  readonly reason: DeadShellReason
  readonly scope: DeadShellScope
  readonly tally: Readonly<ShellHealthTally>
  constructor(
    reason: DeadShellReason,
    scope: DeadShellScope,
    tally: Readonly<ShellHealthTally>,
    detail: string,
    options?: ErrorOptions,
  ) {
    super(`${reason}: ${detail} (${renderShellHealthTally(tally)})`, options)
    this.name = 'SandboxDeadShellError'
    this.reason = reason
    this.scope = scope
    this.tally = { ...tally }
  }
}

/** `attempted=N succeeded=M sandboxInfraErrors=K` (one line, code-shaped). */
export function renderShellHealthTally(t: Readonly<ShellHealthTally>): string {
  return `attempted=${t.shellCallsAttempted} succeeded=${t.shellCallsSucceeded} sandboxInfraErrors=${t.sandboxInfraErrors}`
}

/** The dead-shell trip inside `err` (itself, an `AggregateError` member, or a `cause` link), else null. */
export function sandboxDeadShellOf(err: unknown): SandboxDeadShellError | null {
  return typedErrorLinkOf(
    err,
    (e): e is SandboxDeadShellError => e instanceof SandboxDeadShellError,
  )
}

/** One session's view: feeds the run tally and owns its own consecutive-retry streak. */
export class WorkerShellHealth {
  private streak = 0
  private observedFailures = 0
  private tripped = false
  private readonly tally: ShellHealthTally
  private readonly workerId: string
  constructor(tally: ShellHealthTally, workerId: string) {
    this.tally = tally
    this.workerId = workerId
  }

  /** Taken when a call starts: the failures this session had observed by then. */
  begin(): number {
    return this.observedFailures
  }

  succeeded(): void {
    this.tally.shellCallsAttempted += 1
    this.tally.shellCallsSucceeded += 1
    this.tally.deadSessionsSinceSuccess = 0
    this.streak = 0
    this.tripped = false
  }

  /** A sandbox infra error (`cause`) of a call that started at `begun`; the mid-run trip at the retry streak. */
  failed(begun: number, cause: unknown): SandboxDeadShellError | null {
    this.tally.shellCallsAttempted += 1
    this.tally.sandboxInfraErrors += 1
    if (begun === this.observedFailures) this.streak += 1 // a retry issued after the last observed failure
    this.observedFailures += 1
    if (this.streak < DEAD_SHELL_RETRY_STREAK) return null
    // Parallel calls of the tripping batch are the same dead session, counted once.
    if (!this.tripped) this.tally.deadSessionsSinceSuccess += 1
    this.tripped = true
    const runWide = this.tally.shellCallsSucceeded === 0 || this.tally.deadSessionsSinceSuccess > 1
    const scope: DeadShellScope = runWide ? 'run' : 'worker'
    const detail = `worker ${this.workerId}: ${this.streak} consecutive sandbox shell retries failed with zero recovery`
    return new SandboxDeadShellError('sandbox_dead_shell_mid_run', scope, this.tally, detail, {
      cause,
    })
  }
}

/** The run-end gate over the run tally: `infra_dead_shell` when shell success was zero or near-zero, else null. */
export function deadShellAtRunEnd(t: Readonly<ShellHealthTally>): SandboxDeadShellError | null {
  if (t.shellCallsAttempted === 0) return null
  if (t.shellCallsSucceeded === 0)
    return new SandboxDeadShellError('infra_dead_shell', 'run', t, 'no worker shell call succeeded')
  const nearZero =
    t.shellCallsAttempted >= NEAR_ZERO_MIN_ATTEMPTS &&
    t.shellCallsSucceeded / t.shellCallsAttempted < NEAR_ZERO_SUCCESS_RATIO &&
    t.sandboxInfraErrors > 0
  return nearZero
    ? new SandboxDeadShellError('infra_dead_shell', 'run', t, 'near-zero worker shell success')
    : null
}
