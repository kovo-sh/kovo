/**
 * Standing queued-only merge-train consumer for `merge-queue-daemon.mjs --daemon`, the ONE consume-cycle runner
 * (`runConsumeCycle`, also used by `runRollingTrain` for `--drain` / `--once`), and the abortable process-group
 * spawner shared with red-revert (merge-train-red-revert-landing.mts).
 *
 * The consumer never discovers or enqueues branches: tickets come only from `enqueueBranch` producers.
 * It wakes on a queue-file change (fs.watch on the queue directory, because writes land via tmp + rename),
 * with an interval poll as fallback; each wake runs one rolling train (`drainRollingTrain`, which takes the
 * shared consumer flock non-blocking) when anything is claimable. `main-red.lock` -> first land the oldest emergency
 * (main-red fix-forward) ticket alone through the gate (`deps.onRedFixForward`, one per wake), else idle after one
 * red-revert attempt per lock (`deps.onRedLock`: revert the culprit landing through the gate, then resume). The first
 * SIGINT/SIGTERM (or an `opts.abortSignal` abort) finishes the current cycle and exits 0; a second one kills the in-flight merge-batch
 * process group (SIGTERM, then SIGKILL after a grace period). The orphan repair sweep runs on its own interval
 * outside a red main, including while a merge-batch process is in flight, and right after a rolling-train cycle
 * settled a ticket failed (so an unowned failure is repaired at once).
 */
import { existsSync, mkdirSync, watch } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnExitSettled } from './exit-settled-spawn.mts'
import { parseMergeBatchResultV1 } from './harness-contracts.mts'
import { type CodeFreshness, CONSUMER_CODE_STALE_EXIT } from './merge-train-code-freshness.mts'
import { liveSafeKillDeps, safeKill } from './merge-infra-safe-kill.mts'
import { formatMergeLogClockLine } from './merge-log-clock.mts'
import { childVerdict, exitStatus, type ChildExit } from './merge-infra-verdict.mts'
import type { RedFixForwardAttempt } from './merge-train-red-fix-forward.mts'
import {
  createPostLandingRecheck,
  registerStandingConsumer,
} from './merge-train-standing-consumer.mts'

import {
  claimableCount,
  coalesceSingleTicket,
  coalesceWindowMs,
  drainRollingTrain,
  type CoalesceYield,
  type ConsumeCycleResult,
} from './merge-train-queue.mjs'
import { queuePath, readQueue } from './merge-train-queue-store.mts'
import { batchLandingArgs, type TrainRemoteGate } from './merge-batch-ticket-landing.mts'
import { trainPush } from './merge-train-git-facts.mts'

export interface ConsumerOpts {
  repo: string
  base: string
  remoteGate: TrainRemoteGate
  push: boolean | null
  json: boolean
  interval: number
  coalesceMs: number | null
  /** `runQueuedDaemon`: aborting it is a first stop (finish the current cycle, then exit), like one SIGTERM. */
  abortSignal?: AbortSignal
}
/** The options one consume cycle runs with (`DaemonDeps.runCycle`, `runConsumeCycle`). */
export type CycleOpts = Pick<ConsumerOpts, 'repo' | 'base' | 'remoteGate' | 'push' | 'abortSignal'>
export interface DaemonDeps {
  lockPath: string
  redLock: string
  /** Standing-consumer liveness record (merge-train-standing-consumer.mts) held for the daemon's lifetime. */
  standingFile: string
  log: (msg: string) => void
  /** Has merge-train code changed since this process loaded it? Read on every wake, a red lock included. */
  codeFreshness: CodeFreshness
  /** Every wake: re-open the ticket a landed red-revert still owes (merge-train-red-revert-ticket.mts `settleOwedReopen`). */
  settleOwedReopen: () => boolean
  /** Red-lock wake: one red-revert attempt, then the lock's owed proof (merge-train-red-revert.mts); true = resume now.
   *  `abortSignal` is the daemon's second-signal abort: it kills the attempt's merge-batch gate group. */
  onRedLock: (abortSignal: AbortSignal) => Promise<boolean>
  /** Red-lock wake, first: land the oldest emergency (main-red) ticket alone, waiving only the observed lock id
   *  (merge-train-red-fix-forward.mts); a proof the lock owes runs before it (`reproved`);
   *  `none` = no emergency ticket to land (the train idles on the lock). */
  onRedFixForward: (abortSignal: AbortSignal) => Promise<RedFixForwardAttempt>
  /** One merge-batch consume cycle (`runConsumeCycle` in production); its `abortSignal` is the second-signal abort. */
  runCycle: (opts: CycleOpts) => Promise<ConsumeCycleResult>
}

const KILL_GRACE_MS = 1000
const WAKE_DEBOUNCE_MS = 100
const SELF_DIR = dirname(fileURLToPath(import.meta.url))

/** Signal the merge-batch group through the fail-closed safe-kill path: false = gone or refused (no escalation). */
function signalGroup(pid: number, signal: NodeJS.Signals) {
  const r = safeKill({ kind: 'group', pid }, signal, liveSafeKillDeps())
  return r.kind === 'signalled' && r.pids.length > 0
}

/**
 * Same-boot liveness of the merge-batch process group THIS process just spawned (signal 0, delivers nothing): the
 * pgid is a live child handle, never a persisted record, so it stays a direct `process.kill` (no boot identity).
 */
function spawnedChildGroupAlive(pid: number) {
  try {
    process.kill(-pid, 0)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw err
  }
}

export interface GroupResult {
  /** Shell-convention status of `exit` (a kill is 128 + n, a spawn failure 127). */
  code: number
  exit: ChildExit
  output: string
}

/**
 * Spawn `cmd args` capturing stdout (stderr inherited). With an `abort` signal the child leads its own
 * process group and an abort SIGTERMs the whole group, escalating to SIGKILL after KILL_GRACE_MS.
 * Settles on the child's own exit (exit-settled-spawn.mts): a descendant that inherited stdout and outlives the
 * child (a daemonized ssh ControlPersist master) never holds the await — before, `'close'` waited on it silently.
 */
export function spawnGroup(
  cmd: string,
  args: string[],
  o: { cwd: string; env?: NodeJS.ProcessEnv; abort?: AbortSignal },
): Promise<GroupResult> {
  const { abort } = o
  const aborted: ChildExit = { kind: 'signaled', signal: 'SIGTERM' }
  if (abort?.aborted)
    return Promise.resolve({ code: exitStatus(aborted), exit: aborted, output: '' })
  const { child, settled } = spawnExitSettled(cmd, args, {
    cwd: o.cwd,
    env: o.env ?? process.env,
    detached: Boolean(abort), // Keep one-shot merges in the invoking terminal's process group.
    stderr: 'inherit',
  })
  let escalation: NodeJS.Timeout | undefined
  let result: GroupResult | undefined
  let resolveP: (r: GroupResult) => void = () => {}
  const finish = () => {
    if (!result || escalation) return
    abort?.removeEventListener('abort', terminate)
    resolveP(result)
  }
  const terminate = () => {
    if (!child.pid || !signalGroup(child.pid, 'SIGTERM')) return
    escalation = setTimeout(() => {
      signalGroup(child.pid!, 'SIGKILL')
      escalation = undefined
      finish()
    }, KILL_GRACE_MS)
  }
  abort?.addEventListener('abort', terminate, { once: true })
  return new Promise<GroupResult>((resolve, reject) => {
    resolveP = resolve
    settled.then(
      ({ exit, output }) => {
        result = { code: exitStatus(exit), exit, output }
        // The leader can exit while a descendant in its group is still alive: the escalation then kills it.
        if (escalation && child.pid && !spawnedChildGroupAlive(child.pid)) {
          clearTimeout(escalation)
          escalation = undefined
        }
        finish()
      },
      err => {
        abort?.removeEventListener('abort', terminate)
        reject(err)
      },
    )
  })
}

/** Watch the queue file's directory (writes land via tmp + rename, which replaces the file's inode). */
function watchQueueFile(file: string, onChange: () => void, log: (m: string) => void) {
  mkdirSync(dirname(file), { recursive: true })
  try {
    const w = watch(dirname(file), (_event, name) => {
      if (name === null || name === basename(file)) onChange()
    })
    return () => w.close()
  } catch (err) {
    log(
      `notice — queue watch unavailable for ${file} (${(err as Error).message}); interval polling only`,
    )
    return () => {}
  }
}

/** One merge-batch consume cycle (`merge-train-queue.mjs consume`) in a child process; with `abortSignal` it leads
 *  its own process group, so a second daemon signal kills it. */
export async function runConsumeCycle(opts: CycleOpts): Promise<ConsumeCycleResult> {
  const args = [join(SELF_DIR, 'merge-train-queue.mjs'), 'consume', '--base', opts.base]
  args.push(...batchLandingArgs(opts))
  const r = await spawnGroup(process.execPath, args, { cwd: opts.repo, abort: opts.abortSignal })
  const ended = childVerdict(r.exit, 'merge-batch cycle', () => true) // killed / unspawnable: no summary
  if (ended.kind === 'inconclusive') return { code: r.code, error: ended.detail }
  const parsed = parseMergeBatchResultV1(r.output)
  if (!parsed.ok || !parsed.value.queue || !parsed.value.merged) {
    const field = parsed.ok ? 'queue or merged' : parsed.reason
    return { code: r.code, error: `invalid merge-batch summary (rc=${r.code}): ${field}` }
  }
  const { merged, results, queue, gateCalls, landings } = parsed.value
  return { code: r.code, dequeued: queue.dequeued, merged, results, queue, gateCalls, landings }
}

/** One orphan-repair sweep of `file` (failed + unowned ticket -> one repair dispatch per sha); a throw only logs. */
export async function sweepQueueOrphans(
  file: string,
  repo: string,
  intervalMs: number,
  log: (msg: string) => void,
): Promise<void> {
  try {
    const { sweepOrphanRepairs } = await import('./merge-train-orphan-sweep.mts') // the claim lib imports us
    sweepOrphanRepairs({ file, repo, intervalMs })
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    log(`ORPHAN_SWEEP_FAILED ${message} (landings continue; next sweep retries)`)
  }
}

/** One consumer startup step; a throw logs a typed CONSUMER_STARTUP_FAILED line and propagates (exit non-zero). */
function startupStep<T>(log: (msg: string) => void, step: () => T): T {
  try {
    return step()
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    log(`CONSUMER_STARTUP_FAILED ${message} (standing consumer not registered; exiting non-zero)`)
    throw err
  }
}

/**
 * Run the standing queued-only consumer until SIGINT/SIGTERM (exit 0), or until a cycle boundary finds the
 * merge-train code changed since load (CODE_STALE: exit 75 so systemd restarts it on fresh code).
 */
export async function runQueuedDaemon(opts: ConsumerOpts, deps: DaemonDeps): Promise<number> {
  const { log } = deps
  const file = queuePath()
  // Fallible config parsing runs before any side-effecting install (signal handlers, watch, standing record).
  const config = startupStep(log, () => ({
    push: trainPush(opts),
    windowMs: opts.coalesceMs ?? coalesceWindowMs(),
  }))
  let stopping = false
  let exitCode = 0
  const abort = new AbortController()
  let wake: (() => void) | null = null
  let timer: NodeJS.Timeout | null = null
  let debounce: NodeJS.Timeout | null = null
  const sleep = (ms: number) =>
    new Promise<void>(r => {
      wake = r
      timer = setTimeout(r, ms)
    })
  const wakeNow = () => {
    if (timer) clearTimeout(timer)
    wake?.()
  }
  const stopOnce = (why: string) => {
    stopping = true
    log(`${why} — finishing the current cycle, then exiting (send again to abort it)`)
    wakeNow()
  }
  const restartOnFreshCode = () => {
    log('merge-train code changed since start — exiting for a restart on fresh code')
    exitCode = CONSUMER_CODE_STALE_EXIT
    stopping = true
  }
  const onSignal = (sig: NodeJS.Signals) => {
    if (stopping) {
      log(`${sig} again — terminating in-flight merge-batch cycle`)
      abort.abort()
      return
    }
    stopOnce(sig)
  }
  const onAbort = () => {
    if (!stopping) stopOnce('abort')
  }
  const onChange = () => {
    debounce ??= setTimeout(() => {
      debounce = null
      noteQueue() // a new unverified head re-checks now, even while a cycle gates
      wakeNow()
    }, WAKE_DEBOUNCE_MS)
  }
  const stopped = () => stopping
  const trainOpts = { ...opts, push: config.push, abortSignal: abort.signal }
  const intervalMs = opts.interval * 1000
  const { windowMs } = config
  const recheck = createPostLandingRecheck({ repo: opts.repo, base: opts.base, file, log })
  /** The queue's unverified heads re-check before they lead (merge-train-standing-consumer.mts `onQueue`). */
  const noteQueue = () => {
    try {
      recheck.onQueue(readQueue(file).entries)
    } catch (err) {
      log(
        `QUEUED_RECHECK_FAILED fault=queue_read ${(err as Error).message} (no unverified re-check started)`,
      )
    }
  }
  const drainDeps = {
    file,
    lockPath: deps.lockPath,
    redLock: deps.redLock,
    codeFreshness: deps.codeFreshness,
    stopped,
    coalesce: (y: CoalesceYield) => coalesceSingleTicket({ file, windowMs, stopped, ...y }),
    runCycle: async (o: typeof trainOpts) => {
      const r = await deps.runCycle(o)
      recheck.afterCycle(r) // background: the next cycle's gate never waits on it
      return r
    },
    // The interval timer below drives routine sweeps; a cycle that settled a ticket failed sweeps at once.
    sweepOrphans: async (point: 'cycle_start' | 'after_failure') => {
      if (point === 'after_failure') await sweepQueueOrphans(file, opts.repo, intervalMs, log)
    },
  }
  let sweep: Promise<void> | undefined
  const sweepIfReady = () => {
    if (stopping || sweep || existsSync(deps.redLock)) return
    sweep = sweepQueueOrphans(file, opts.repo, intervalMs, log).finally(() => {
      sweep = undefined
    })
  }
  let unwatch = () => {}
  let unregister = () => {}
  let sweepTimer: NodeJS.Timeout | undefined
  // Every install below sits inside the try, so a throw while installing still tears down what landed.
  try {
    process.on('SIGINT', onSignal)
    process.on('SIGTERM', onSignal)
    if (opts.abortSignal?.aborted) onAbort()
    opts.abortSignal?.addEventListener('abort', onAbort, { once: true })
    startupStep(log, () => {
      unwatch = watchQueueFile(file, onChange, log)
      unregister = registerStandingConsumer(deps.standingFile)
    })
    log(
      `daemon started (queued-only, base=${opts.base}, interval=${opts.interval}s, push=${trainOpts.push})`,
    )
    log(formatMergeLogClockLine(Date.now())) // dates this daemon's lines in its append-only standing log
    sweepIfReady()
    sweepTimer = setInterval(sweepIfReady, intervalMs)
    while (!stopping) {
      try {
        // The daemon itself runs the red-lock landings and timers: replaced code never waits for a drain to notice.
        if (deps.codeFreshness.check().stale) {
          restartOnFreshCode()
          break
        }
        noteQueue()
        deps.settleOwedReopen()
        if (existsSync(deps.redLock)) {
          const fixForward = await deps.onRedFixForward(abort.signal)
          if (fixForward.kind !== 'none' && !existsSync(deps.redLock)) continue // landed / proven: resume
          if (fixForward.kind === 'none') log(`idle — ${deps.redLock} present; no merges attempted`)
          if (await deps.onRedLock(abort.signal)) continue
        } else if (claimableCount(file) > 0) {
          const r = await drainRollingTrain(trainOpts, drainDeps)
          const line = opts.json
            ? JSON.stringify(r)
            : `merge-train: ${r.status} cycles=${r.cycles.length}`
          process.stdout.write(`${line}\n`)
          if (r.error) log(`cycle error: ${r.error}`)
          if (r.status === 'CODE_STALE') restartOnFreshCode()
        }
      } catch (err) {
        log(`cycle error: ${(err as Error).stack || (err as Error).message}`)
      }
      if (!stopping) await sleep(intervalMs)
    }
  } finally {
    clearInterval(sweepTimer)
    if (debounce) clearTimeout(debounce)
    if (timer) clearTimeout(timer)
    unwatch()
    unregister()
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
    opts.abortSignal?.removeEventListener('abort', onAbort)
    // The post-landing recheck is never awaited here: it is a background child that settles its own tickets
    // (its recheck hold releases when its pid dies), so a SIGTERM exits as soon as the current cycle ends.
    await sweep
  }
  log('daemon stopped')
  return exitCode
}
