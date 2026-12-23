/**
 * Post-seed `t=0` fork prewarm for one run session (`runRunSession`): once preflight and the attach boot facts have
 * settled, the run's fork universe freezes its `S_0` and boots ONE hot standby fork in the background, so Turn 1's
 * `kovo.fork()` checks out a warm fork instead of paying the freeze + boot. The standby lives while the run signal is
 * live and until `stop()` (session close, before the Tier 2 Judged pass); a prewarm failure or `unavailable` outcome
 * is an event, never a run failure (an explicit `fork()` still surfaces the real error). The same start attests whether
 * the target can be forked at all (`LabForkPort.forkability`), reported once as `lab.fork.s0_forkability_attested`
 * (an unsettled reading as `lab.fork.s0_forkability_unsettled`: the next checkout asks again). Session teardown disposes attach + booted forks.
 */
import { assertNever } from '../../shared/run-status.ts'
import type { RunScopeDrainReport } from '../core/ports/run-graph.ts'
import type { RunForkSource } from '../engine/live-bootstrap.ts'
import type { LabRunner } from '../lab-runner.ts'
import type { LabRunAttachScope } from '../runtime/lab/lab-attach-fork.ts'
import type { LabForkPort } from '../runtime/lab/lab-fork-router.ts'
import { noLabForkPort } from '../runtime/lab/lab-no-lab-fork-port.ts'
import type { ProveForkUniversePort } from '../verify/coding-prove/prove-host-ports.ts'
import type { RunSession, TurnSource } from './run-session.ts'

/** The run's fork universe as the session holds it: the prove-host port plus the lab router's `forkability` and standby `prewarm`. */
type RunForkUniverse =
  | { readonly kind: 'bound'; readonly port: LabForkPort }
  | Exclude<ProveForkUniversePort, { readonly kind: 'bound' }>

/** The run's fork source: its embedder's port, else this process's LabRunner (`null`: none, so nothing forks). */
export function runForkSourceOf(
  forkSource: RunForkSource,
  labRunner: LabRunner | null,
): Pick<LabRunner, 'forkPortFor' | 'disposeAttachForks' | 'disposeBootedForks'> | null {
  switch (forkSource.kind) {
    case 'lab_runner':
      return labRunner
    case 'port':
      return forkSource.source
    default:
      return assertNever(forkSource)
  }
}

/**
 * P5C: a live run's lab fork universe (`LabRunner.forkPortFor`, or the embedder's port). Without a source `kovo.fork`
 * fails closed: `no_lab` for a remote target, `unavailable` for a loopback one, which some lab may well hold.
 */
export function runForkUniverseBinding(
  source: Pick<LabRunner, 'forkPortFor'> | null,
  runId: string,
  scope: LabRunAttachScope,
): RunForkUniverse {
  if (source === null) {
    const reason = 'run_no_lab_runner'
    if (scope.kind !== 'no_lab') return { kind: 'unavailable', reason }
    return { kind: 'no_lab', reason, forkability: noLabForkPort().forkability }
  }
  return { kind: 'bound', port: source.forkPortFor(runId, scope) }
}

export interface RunForkPrewarmHandle {
  /** Release the standby (idempotent): an unclaimed warming launch is cancelled, an idle ready fork disposed. */
  readonly stop: () => void
  /** Settles (never rejects) once the prewarm and its terminal event have settled. */
  readonly done: Promise<void>
}

const IDLE: RunForkPrewarmHandle = { stop: () => {}, done: Promise.resolve() }

const messageOf = (err: unknown): string => (err instanceof Error ? err.message : String(err))

export function startRunForkPrewarm(input: {
  readonly runId: string
  readonly forkUniverse: RunSession['forkUniverse']
  readonly sourceKind: TurnSource<unknown>['kind']
  readonly runSignal: AbortSignal
  /** Monotonic milliseconds of the run's `HostRuntime`. */
  readonly now: () => number
  readonly event: (kind: string, message: string, detail?: Record<string, unknown>) => void
}): RunForkPrewarmHandle {
  const { forkUniverse, runSignal, now } = input
  // `--no-llm` never forks, a run without a lab runner has no universe, and an aborted run starts nothing.
  if (input.sourceKind === 'null' || forkUniverse.kind !== 'bound' || runSignal.aborted) return IDLE
  const stopCtrl = new AbortController()
  const signal = AbortSignal.any([runSignal, stopCtrl.signal])
  // The event store may already be closed when a late settle lands: the dropped event is surfaced, never thrown.
  const event = (kind: string, message: string, detail: Record<string, unknown>): void => {
    try {
      input.event(kind, message, { runId: input.runId, ...detail })
    } catch (err) {
      console.warn(`[run-fork-prewarm] ${kind} event dropped: ${messageOf(err)}`)
    }
  }
  const startedAt = now()
  event('fork_prewarm.started', 'Fork universe prewarm started (S_0 freeze + hot standby).', {})
  const prewarmed = forkUniverse.port.prewarm(signal).then(
    outcome => {
      const elapsedMs = now() - startedAt
      switch (outcome.kind) {
        case 'ready':
          return event('fork_prewarm.ready', 'Fork universe prewarm ready.', { elapsedMs })
        case 'unavailable':
          return event('fork_prewarm.unavailable', 'Fork universe prewarm unavailable.', {
            elapsedMs,
            reason: outcome.reason,
          })
        case 'aborted':
          return event('fork_prewarm.aborted', 'Fork universe prewarm released.', { elapsedMs })
        default:
          return assertNever(outcome)
      }
    },
    (err: unknown) => {
      const elapsedMs = now() - startedAt
      if (signal.aborted)
        event('fork_prewarm.aborted', 'Fork universe prewarm released.', { elapsedMs })
      else
        event('fork_prewarm.failed', 'Fork universe prewarm failed.', {
          elapsedMs,
          error: messageOf(err),
        })
    },
  )
  // Asked after `prewarm`, so both share the one start.
  const attested = forkUniverse.port.forkability(signal).then(
    reading => {
      switch (reading.kind) {
        case 'attested': {
          const { value, trialContainerSpawns } = reading
          const verdict =
            value.kind === 'forkable'
              ? { forkability: value.kind, s0Epoch: value.s0Epoch }
              : { forkability: value.kind, standingReason: value.standingReason }
          return event('lab.fork.s0_forkability_attested', `Target is ${value.kind} at S_0.`, {
            ...verdict,
            trial_container_spawns: trialContainerSpawns,
          })
        }
        case 'unsettled':
          return event('lab.fork.s0_forkability_unsettled', 'Target forkability is unsettled.', {
            fault: reading.fault,
            detail: reading.detail,
          })
        default:
          return assertNever(reading)
      }
    },
    (err: unknown) => {
      // Only the prewarm's own abort rejects a reading: its release event already says so.
      if (!signal.aborted)
        event('lab.fork.s0_forkability_unsettled', 'Target forkability is unsettled.', {
          fault: 'not_started',
          detail: messageOf(err),
        })
    },
  )
  const done = Promise.all([prewarmed, attested]).then(() => undefined)
  return { stop: () => stopCtrl.abort(new Error('run session closed')), done }
}

/**
 * Session teardown: dispose the run's attach-mode AND booted-lab forks (both always run; the run id may start again),
 * then drain the session scope. A fork fault never skips the drain nor replaces the turn source's outcome: it is
 * labelled, warned once, and appended to the drain report's `errors`.
 */
export async function disposeRunForksThenDrain(
  source: Pick<LabRunner, 'disposeAttachForks' | 'disposeBootedForks'> | null,
  runId: string,
  drain: () => Promise<RunScopeDrainReport>,
): Promise<RunScopeDrainReport> {
  const settled = await Promise.allSettled([
    source?.disposeAttachForks(runId),
    source?.disposeBootedForks(runId),
  ])
  const faults = settled.flatMap((s, i) =>
    s.status === 'rejected'
      ? [`${i === 0 ? 'lab.attach_forks' : 'lab.booted_forks'}: ${messageOf(s.reason)}`]
      : [],
  )
  for (const fault of faults) console.warn(`[run-session] ${fault}`)
  const report = await drain()
  return faults.length === 0 ? report : { ...report, errors: [...report.errors, ...faults] }
}
