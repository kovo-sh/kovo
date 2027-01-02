/**
 * Post-seed `t=0` fork prewarm for one run session (`runRunSession`): once preflight and the attach boot facts have
 * settled, the run's fork universe freezes its `S_0` and keeps a stock of hot forks in the background, so Turn 1's
 * `kovo.fork()` checks out a warm fork instead of paying the freeze + boot. The stock lives while the run signal is
 * live and until `stop()` (session close, before the Tier 2 Judged pass); a prewarm failure or `unavailable` outcome
 * is an event, never a run failure (an explicit `fork()` still surfaces the real error). The same start attests whether
 * the target can be forked at all (`LabForkPort.forkability`), reported once as `lab.fork.s0_forkability_attested`
 * (an unsettled reading as `lab.fork.s0_forkability_unsettled`: the next checkout asks again). Session teardown disposes attach + booted forks.
 */
import { textOf } from '../core/ids/lab-ids.ts'
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../shared/run-status.ts'
import type { CheckedOutForkEntropy, ForkNeed, ForkServing } from '../core/ports/fork-entropy.ts'
import type { LabCopyPort, LabCopyState } from '../core/ports/lab-copy-state.ts'
import type { RunScopeDrainReport } from '../core/ports/run-graph.ts'
import type { RunForkSource } from '../engine/live-bootstrap.ts'
import type { LabRunner } from '../lab-runner.ts'
import type { LabRunAttachScope } from '../runtime/lab/lab-fork-adapter-attach.ts'
import type { DbPlantExecutor } from '../runtime/lab/db-plant.ts'
import {
  bindForkDbSnapshotPort,
  bindLabCopySnapshotPort,
} from '../runtime/lab/lab-db-snapshot-binding.ts'
import type {
  ForkDbExecutor,
  LabForkOutcome,
  LabForkPort,
  LabForkUniverse,
} from '../runtime/lab/lab-fork-coordinator.ts'
import { forkBoundExecutor } from '../runtime/lab/lab-fork-lifetime.ts'
import { noLabForkPort } from '../runtime/lab/lab-no-lab-fork-port.ts'
import type {
  ForkCheckoutPurpose,
  ProveDbSnapshotPort,
  ProveForkUniverse,
  ProveForkUniversePort,
} from '../verify/coding-prove/prove-host-ports.ts'
import type { RunSession, TurnSource } from './run-session.ts'

/** The run's fork universe as the session holds it: the prove-host port plus the lab router's `forkability` and standby `prewarm`. */
export type RunForkUniverse =
  | { readonly kind: 'bound'; readonly port: DbBoundForkPort }
  | { readonly kind: 'bound'; readonly copies: 'installed_lab'; readonly port: DbBoundForkPort }
  | Exclude<ProveForkUniversePort, { readonly kind: 'bound' }>

/** Binds the snapshot port over one fork's own databases, for as long as the fork lives. */
export type ForkDbSnapshotBinder = (
  fork: Pick<LabForkUniverse, 'sql' | 'lifetime'>,
) => ProveDbSnapshotPort

/** One message per DB client started on a guest VM's engine: `{ by, cloneId, client }`. */
const vmGuestDbQueries = channel('lab.fork.vm_guest_db_queries')

/** `exec`, with every client it starts on a guest's engine reported. */
function guestQueriesReported(exec: ForkDbExecutor): DbPlantExecutor {
  const { endpoint, readSession } = exec
  switch (endpoint.kind) {
    case 'host':
      return exec
    case 'guest': {
      const { cloneId } = endpoint
      const report = (client: 'one_shot' | 'read_session'): void =>
        vmGuestDbQueries.publish({ by: 1, cloneId, client })
      return {
        run: (argv, signal) => {
          report('one_shot')
          return exec.run(argv, signal)
        },
        listSqliteFiles: (query, signal) => {
          report('one_shot')
          return exec.listSqliteFiles(query, signal)
        },
        readSession:
          'spawn' in readSession
            ? {
                ...readSession,
                spawn: (...args) => {
                  report('read_session')
                  return readSession.spawn(...args)
                },
              }
            : readSession,
      }
    }
    default:
      return assertNever(endpoint)
  }
}

/**
 * CF-01: each checked-out fork's snapshot port reads that fork's OWN clones (index-aligned with the live DBs they
 * redirect) on the engine that runs them, never the live lab's; its read sessions and one-shot calls end with the fork, whose removal waits for them
 * (whoever ends it: the drain is a teardown hook of the fork's own lifetime). A fork without a database has nothing to
 * bracket, and says so without a read.
 */
export const labForkDbSnapshots: ForkDbSnapshotBinder = fork => {
  const { sql, lifetime } = fork
  switch (sql.kind) {
    case 'none':
      return { kind: 'unavailable', reason: 'fork_without_database' }
    case 'copy_rows': // its gate reads them, and each read ends with the copy
      return bindLabCopySnapshotPort(sql.read)
    case 'bound': {
      const exec = forkBoundExecutor(guestQueriesReported(sql.dbExecutor), lifetime)
      const port = bindForkDbSnapshotPort({ exec, conns: sql.connections, gaps: sql.gaps })
      if (port.kind === 'bound') lifetime.onBeforeTeardown(() => port.drainSessions('all'))
      return port
    }
    default:
      return assertNever(sql)
  }
}

/** A lab fork as the run hands it over: what the prove host reads, and the lifetime the run's own reads of it end with. */
type HandedOverFork = ProveForkUniverse & Pick<LabForkUniverse, 'lifetime'>

/** The fields of a lab fork that stay in the lab, each with its reason. */
interface LabOnlyForkFields {
  readonly containerName: 'The lab addresses the container itself; a round dials the origin.'
  readonly sql: 'A round reads the databases through dbSnapshots, which ends with the fork.'
  readonly backend: 'No round asks how the state was copied; the lab tests check it.'
  readonly witness: 'No round arms it yet: a file write is proven through fsSentinel.'
}

/** `Lab`, or the names of its fields that are neither handed over nor {@link LabOnlyForkFields}: no fork fits those. */
export type AccountedFork<Lab> = [
  Exclude<keyof Lab, keyof HandedOverFork | keyof LabOnlyForkFields>,
] extends [never]
  ? Lab
  : { readonly forgotten: Exclude<keyof Lab, keyof HandedOverFork | keyof LabOnlyForkFields> }

/** `fork` as its round gets it, field by field: a new field of the lab's fork does not compile until it has a place. */
function handOverFork<E extends CheckedOutForkEntropy>(
  fork: AccountedFork<LabForkUniverse> & { readonly entropy: E },
  dbSnapshots: ProveDbSnapshotPort,
): HandedOverFork & { readonly entropy: E } {
  return {
    forkId: textOf(fork.forkId), // a round's recorded exchanges and facts name their fork in text
    servedFrom: fork.servedFrom,
    vitalityMs: fork.vitalityMs,
    readmitMs: fork.readmitMs,
    entropy: fork.entropy,
    origin: fork.origin,
    fsSentinel: fork.fsSentinel,
    dbSnapshots,
    statementJournal: fork.statementJournal,
    oobPeers: fork.oobPeers,
    heap: fork.heap,
    coldRestart: signal => fork.coldRestart(signal),
    lifetime: fork.lifetime,
    dispose: () => fork.dispose(),
  }
}

/** The lab's fork port whose every checkout carries its fork-bound snapshot port (CF-01: never the live DB's). */
export type DbBoundForkPort = Omit<LabForkPort, 'fork'> & {
  fork<N extends ForkNeed>(
    signal: AbortSignal,
    purpose: ForkCheckoutPurpose,
    need: N,
  ): Promise<
    | { readonly kind: 'forked'; readonly fork: ForkServing<N, HandedOverFork> }
    | Exclude<LabForkOutcome, { readonly kind: 'forked' }>
  >
}

/** `port` with each checked-out fork bound to its own databases, whoever ends the fork. */
function forkDbBound(port: LabForkPort, bind: ForkDbSnapshotBinder): DbBoundForkPort {
  return {
    forkability: signal => port.forkability(signal),
    prewarm: signal => port.prewarm(signal),
    fork: async (signal, _purpose, need) => {
      const out = await port.fork(signal, need)
      if (out.kind !== 'forked') return out
      return { kind: 'forked', fork: handOverFork(out.fork, bind(out.fork)) }
    },
  }
}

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
  forkDb: ForkDbSnapshotBinder,
): RunForkUniverse {
  if (source === null) {
    const reason = 'run_no_lab_runner'
    if (scope.kind !== 'no_lab') return { kind: 'unavailable', reason }
    return { kind: 'no_lab', reason, forkability: noLabForkPort().forkability }
  }
  const port = forkDbBound(source.forkPortFor(runId, scope), forkDb)
  return scope.kind === 'installed_lab'
    ? { kind: 'bound', copies: scope.kind, port }
    : { kind: 'bound', port }
}

/** The run's first lab copy as the Root's footer reads it: `preparing` only while the prewarm it wraps is in flight. */
export class RunLabCopy implements LabCopyPort {
  /** Monotonic milliseconds of the run's `HostRuntime`. */
  readonly #now: () => number
  #preparingSinceMs: number | null = null

  constructor(now: () => number) {
    this.#now = now
  }

  /** `prewarm`, reported as preparing until it settles, however it ends. */
  during<T>(prewarm: Promise<T>): Promise<T> {
    this.#preparingSinceMs = this.#now()
    return prewarm.finally(() => {
      this.#preparingSinceMs = null
    })
  }

  state(): LabCopyState {
    const since = this.#preparingSinceMs
    if (since === null) return { kind: 'idle' }
    return {
      kind: 'preparing',
      elapsedSec: Math.max(0, Math.floor((this.#now() - since) / 1000)),
    }
  }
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
  /** Told while the prewarm runs. */
  readonly labCopy: RunLabCopy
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
  const prewarmed = input.labCopy.during(forkUniverse.port.prewarm(signal)).then(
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
              ? {
                  ...{ forkability: value.kind, s0Epoch: value.s0Epoch },
                  volatileSiblings: value.volatileSiblings,
                }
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
