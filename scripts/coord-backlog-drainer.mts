#!/usr/bin/env node
// @coord-callable: drain the coord backlog into dispatch waves, or set its war-room / pause policy
import { spawnSync } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { closeSync, mkdirSync, openSync, readFileSync, rmSync, statSync, watch } from 'node:fs'
import type { FSWatcher } from 'node:fs'
import { dirname, join } from 'node:path'
import { parseArgs } from 'node:util'
import { isRecallLane0, isRecallRoom } from './coord-backlog.mts'
import { resolveFleetPaths } from './fleet-snapshot.mts'
import { readBacklog, writeFileAtomic } from './lib/coord-backlog.mts'
import {
  liveInflight,
  probeFleetNodes,
  saturatorTargets,
} from './lib/coord-backlog-drainer-capacity.mts'
import type { ProbedNode } from './lib/coord-backlog-drainer-capacity.mts'
import {
  isCodingLease,
  lockWave,
  planWave,
  publishAndClaim,
  readDrainerFleet,
  reconcileMergedClaims,
  releaseUnstartedClaims,
  WAVE_LOG,
} from './lib/coord-backlog-drainer.mts'
import type { StartingWave, WaveFeed } from './lib/coord-backlog-drainer.mts'
import { claimSettler, startableJobs, unreadReporter } from './lib/coord-backlog-drainer-claims.mts'
import { formatSkips } from './lib/coord-backlog-drainer-brief.mts'
import { refusedTickets } from './lib/coord-backlog-drainer-refused.mts'
import { autoFeedProofGt } from './lib/coord-backlog-drainer-autofeed.mts'
import { clusterHeadroomRatio, spareCapacityGate } from './lib/coord-backlog-drainer-backfill.mts'
import { startDispatch } from './lib/coord-backlog-drainer-launch.mts'
import { finishedStreams } from './lib/coord-backlog-drainer-live-dag.mts'
import { progressRecorder } from './lib/coord-backlog-drainer-progress.mts'
import { quietDrops } from './lib/coord-backlog-drainer-timer.mts'
import {
  backedOffIds,
  readRequeueState,
  requeueStatePath,
  settleDispatchExit,
} from './lib/coord-backlog-drainer-requeue.mts'
import { proofGtBufferStarved } from './lib/value-stream-dbr-cohort.mts'
import {
  applyPolicyCommand,
  drainerPolicyPath,
  parseDrainerMode,
  readDrainerPolicy,
  warRoomAdmission,
} from './lib/coord-backlog-drainer-policy.mts'
import type { PolicyCommand } from './lib/coord-backlog-drainer-policy.mts'
import { startsByItself } from './lib/coord-backlog-drainer-route.mts'
import {
  drainerDrumLane,
  drainerPasses,
  reportDrumLane,
} from './lib/coord-backlog-drainer-lanes.mts'
import { createReadonlyBackfill } from './lib/drainer-readonly-backfill.mts'
import { signalDrainerWake } from './lib/drainer-wake.mts'
import { readTrainLandingRecords } from './lib/landed-on-main.mts'
import {
  checkReload,
  loadedCode,
  readOwnPid,
  startSuccessor,
} from './lib/coord-backlog-drainer-reload.mts'
import type { CodeFingerprint } from './lib/coord-backlog-drainer-reload.mts'
import {
  createGitLookup,
  DEFAULT_MAIN_REF,
  defaultLedgerPath,
  launchableJobs,
  loadLedger,
} from './wave-ledger.mts'
import type { WaveHold } from './wave-ledger.mts'

const USAGE =
  'usage: node scripts/coord-backlog-drainer.mts [--once | --daemon [--interval 60]] [--max-wip <n>] [--dry-run] [--json]\n' +
  '         [--quiet]   (--quiet drops routine no-op events: blocked / held / skipped / backfill-yield)\n' +
  '       node scripts/coord-backlog-drainer.mts (--mode proof-gt-war-room|balanced|paused | --pause | --resume |\n' +
  '         --status) [--json]: set / show the policy in <state>/drainer-policy.json (a change wakes the\n' +
  '         daemon; every tick rereads it). proof-gt-war-room plans proof-gt rows first, then p0 rows / approved waves.\n' +
  '         The war room (and any mode whose Proof-GT buffer is 0) first clusters a newer ~/runs/proof-gt-rep12-latest\n' +
  '         .json (else proof-gt-latest.json) into rows (proof-gt-cluster-to-backlog; cursor <state>/drainer-state.json),\n' +
  '         and the war room then plans drum rows (proof-gt / recall / kernel-refactor) first, and\n' +
  '         backfills every other p1 row last while cluster headroom > 40%.\n' +
  '  Every open p0 / p1 pull row can start, whatever its track; p2 / p3 rows start only as jobs of an approved wave.\n' +
  '  Rows the QA room filed wait while another of its tickets is in work or waiting to land (not p0 / wrong confirmation).\n' +
  '  Inside a lane, a row that names a failing test on a local branch starts before one that does not.\n' +
  '  Admission follows live pool-scheduler headroom alone; --max-wip (or KOVO_DRAINER_MAX_WIP) is an optional operator\n' +
  '  coding-WIP ceiling (default: none). Coding WIP never counts gate / pre-enqueue / kernel-review leases.\n' +
  '  A --daemon writes <state>/coord-backlog-drainer.pid; SIGUSR1 or touching <state>/drainer-wake.stamp wakes it.\n' +
  '  A --daemon lock holder also pauses idle warm-farm stacks every 15m (KOVO_WARM_FARM_AUTO_PAUSE=0 opts out).\n' +
  '  Red main and a stalled merge train block every lane. A tick with no eligible item backfills one read-only\n' +
  '  next-council AUTO_BL_AUDIT audit or AUTO_FN_HUNT hunt (lock holder only, >= 30% headroom, singleton).\n' +
  '  Fleet auto-saturator: lane 0 (recall) plans first, alone: approved waves of a `recall` / `recall-*` room, then\n' +
  '  open track=recall p0/p1 rows; the lanes below then plan against a fleet already reserving lane 0 streams.\n' +
  '  Lane 1 launches approved <state>/wave-ledger.json waves whose dependency waves landed on\n' +
  '  KOVO_WAVE_LEDGER_MAIN_REF (default origin/main); lane 2 backlog rows; lane 3 offloads slow-test /\n' +
  '  adt-debt / port-optionality to local sol-fast; merge-failure-class rows rank last. Kernel streams run up to\n' +
  '  KOVO_DRAINER_KERNEL_CONCURRENCY (4).\n' +
  '  Self-reload: before every tick a --daemon lock holder compares its own loaded code (this script and\n' +
  "  scripts/lib/coord-backlog-drainer*.mts) with the main ref; once the checkout holds main's newer drainer code it\n" +
  '  hands the lock to a successor on that code (DRAINER_CODE_RELOADED <old> -> <new>). A successor that dies before\n' +
  '  taking the lock hands it back (DRAINER_RELOAD_FAILED) and that code is never retried.\n' +
  '  Every tick opens the rows this drainer claimed, and starts the wave streams it started, that no process, DAG run,\n' +
  '  branch or merge ticket works on any more. A claimed row whose job ended by itself gets a `claim-ended` event: with\n' +
  '  nothing to change it is closed with the reason and its rooms are told; one that needs more files, or that the\n' +
  '  kernel review refused, is open again with those files or that report. Any other end waits for a person:\n' +
  '  `coord-backlog.mts release` opens a row; a wave stream is dispatched by hand.\n' +
  '  Auto-requeue (no coordinator wake): a dispatch exit 75 (QUEUE_WAIT_TIMEOUT) with live upstream branches releases\n' +
  '  its unstarted claims after a 60s backoff (<= 4x per item); an exit 1 whose failed nodes are only still-queued on\n' +
  '  the merge train is delegated; one refused for an unattested head / PRECHECK_CONFLICT re-dispatches (<= 2x).\n'
const REPO_DIR = dirname(import.meta.dirname)
const LOCK_BUSY = 75
const DISPATCH_USAGE_EXIT = 2 // kovo-dispatch USAGE_EXIT_CODE: a pre-spawn rejection (usage, brief_lint, plan)
const MAX_TIMER_MS = 2 ** 31 - 1 // Node clamps larger timer delays to 1 ms.
const PID_FILE = 'coord-backlog-drainer.pid'
const WAKE_STAMP = 'drainer-wake.stamp'
type WakeCause = 'timer' | 'stop' | 'SIGUSR1' | 'wake-stamp'
/** warm-farm-placement `createWarmFarmIdleSweep` (untyped .mjs: loaded through a typed dynamic import). */
interface WarmFarmIdleSweep {
  maybeSweep(): Promise<unknown> | null
  settled(): Promise<unknown>
}
async function warmFarmIdleSweep(env: NodeJS.ProcessEnv): Promise<WarmFarmIdleSweep> {
  const href = new URL('./lib/warm-farm-placement.mjs', import.meta.url).href
  const lib = (await import(href)) as {
    createWarmFarmIdleSweep(o: { env: NodeJS.ProcessEnv }): WarmFarmIdleSweep
  }
  return lib.createWarmFarmIdleSweep({ env })
}

/** Where a drain run writes: the CLI passes `process`; in-process callers pass their own sinks. */
export type DrainerIo = {
  stdout: { write(chunk: string): unknown }
  stderr: { write(chunk: string): unknown }
}
function options(argv: string[]) {
  const { values } = parseArgs({
    args: argv,
    options: {
      once: { type: 'boolean' },
      daemon: { type: 'boolean' },
      interval: { type: 'string' },
      'max-wip': { type: 'string' },
      'dry-run': { type: 'boolean' },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
      mode: { type: 'string' },
      pause: { type: 'boolean' },
      resume: { type: 'boolean' },
      status: { type: 'boolean' },
      quiet: { type: 'boolean' },
    },
  })
  const commands: (PolicyCommand | { kind: 'status' })[] = [
    ...(values.mode === undefined
      ? []
      : [{ kind: 'mode', mode: parseDrainerMode(values.mode) } as const]),
    ...(values.pause ? [{ kind: 'pause' } as const] : []),
    ...(values.resume ? [{ kind: 'resume' } as const] : []),
    ...(values.status ? [{ kind: 'status' } as const] : []),
  ]
  if (commands.length > 1)
    throw new Error('--mode, --pause, --resume and --status are mutually exclusive')
  const drainFlags = [
    values.once,
    values.daemon,
    values['dry-run'],
    values.interval,
    values['max-wip'],
    values.quiet,
  ]
  if (commands.length && drainFlags.some(v => v !== undefined))
    throw new Error('policy commands take only --json')
  if (values.once && values.daemon) throw new Error('--once and --daemon are mutually exclusive')
  if (values.interval !== undefined && !values.daemon)
    throw new Error('--interval requires --daemon')
  const positiveInteger = (raw: string, flag: string): number => {
    const value = Number(raw)
    if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value < 1)
      throw new Error(`${flag} must be a positive integer`)
    return value
  }
  const intervalMs = positiveInteger(values.interval ?? '60', '--interval') * 1000
  if (intervalMs > MAX_TIMER_MS) throw new Error('--interval exceeds the supported timer range')
  return {
    daemon: values.daemon === true,
    dryRun: values['dry-run'] === true,
    json: values.json === true,
    quiet: values.quiet === true,
    help: values.help === true,
    policy: commands[0] ?? null,
    intervalMs,
    maxWip:
      values['max-wip'] === undefined ? null : positiveInteger(values['max-wip'], '--max-wip'),
  }
}

/** Hold a stable inode for the lifetime of this drainer process (never inherited by the dispatchers it starts). */
function takeLock(path: string): number | null {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const fd = openSync(path, 'a', 0o600)
  const result = spawnSync('flock', ['-n', '-E', String(LOCK_BUSY), '3'], {
    stdio: ['ignore', 'ignore', 'pipe', fd],
    encoding: 'utf8',
  })
  if (result.status === 0) return fd
  closeSync(fd)
  if (result.status === LOCK_BUSY) return null
  throw new Error(
    `flock ${path}: ${result.error?.message ?? (result.stderr.trim() || result.signal || result.status)}`,
  )
}

/**
 * Lane-1 feed: approved, unlanded wave-ledger streams whose dependency waves landed on the main ref, started or not. A
 * ledger with no approved unfinished wave never touches git. `recallWaves`: the recall-room waves Lane 0 plans first.
 */
function readWaveFeed(
  env: NodeJS.ProcessEnv,
  trainQueue: string,
): {
  feed: WaveFeed
  held: WaveHold[]
  recallWaves: ReadonlySet<string>
} {
  const ledgerPath = defaultLedgerPath(env)
  const ledger = loadLedger(ledgerPath)
  const live = Object.values(ledger.waves).some(
    wave => wave.launch !== null && wave.completedAt === null && wave.repliedAt === null,
  )
  if (!live) return { feed: { ledgerPath, ready: [] }, held: [], recallWaves: new Set() }
  const mainRef = env.KOVO_WAVE_LEDGER_MAIN_REF || DEFAULT_MAIN_REF
  const lookup = createGitLookup(REPO_DIR, mainRef, readTrainLandingRecords(trainQueue))
  const { ready, held } = launchableJobs(ledger, lookup)
  const recallWaves = new Set(
    Object.values(ledger.waves)
      .filter(wave => isRecallRoom(wave.room))
      .map(wave => wave.wave),
  )
  return { feed: { ledgerPath, ready }, held, recallWaves }
}

/** `--mode` / `--pause` / `--resume` / `--status`: the policy file only (no drainer lock, no tick). */
function runPolicy(
  command: PolicyCommand | { kind: 'status' },
  json: boolean,
  io: DrainerIo,
): number {
  process.chdir(REPO_DIR)
  const env = process.env
  const path = drainerPolicyPath(env)
  const { stateDir } = resolveFleetPaths({ env })
  const read =
    command.kind === 'status'
      ? readDrainerPolicy(path)
      : ({ source: 'file', policy: applyPolicyCommand(path, command, new Date()) } as const)
  const { policy } = read
  // A live daemon rereads the policy on its next tick: wake it now rather than at its interval.
  if (command.kind !== 'status')
    signalDrainerWake({ stateDir, reason: `drainer-policy ${policy.mode}`, env })
  const event = { status: 'policy', command: command.kind, path, ...read }
  io.stdout.write(
    json
      ? `${JSON.stringify(event)}\n`
      : `policy mode=${policy.mode} resumeMode=${policy.resumeMode} (${read.source} ${path})\n`,
  )
  return 0
}

type Plan = Awaited<ReturnType<typeof planWave>>
type Wave = Extract<Plan, { status: 'planned' }>['wave']

async function run(opts: ReturnType<typeof options>, io: DrainerIo): Promise<number> {
  // Resolve relative state overrides from the same checkout as the dispatcher.
  process.chdir(REPO_DIR)
  const env = process.env
  const targets = saturatorTargets(env)
  // C89 h2: no default ceiling. An explicit operator --max-wip (else KOVO_DRAINER_MAX_WIP) still bounds coding WIP.
  const maxWip = opts.maxWip ?? targets.maxWip
  const { stateDir, backlog, dagRuns, redLock, queue: trainQueue } = resolveFleetPaths({ env })
  const log = (line: string) => io.stderr.write(`[coord-backlog-drainer] ${line}\n`)
  const record = progressRecorder(stateDir, () => lock !== null, log)
  const emit = (event: object, line: string) => {
    record(event)
    if (!(opts.quiet && quietDrops(event)))
      io.stdout.write(opts.json ? `${JSON.stringify(event)}\n` : `${line}\n`)
  }
  const blocked = (reason: string, detail: object = {}) =>
    emit(
      { status: 'blocked', reason, ...detail },
      `blocked ${reason}${Object.keys(detail).length ? ` ${JSON.stringify(detail)}` : ''}`,
    )
  const lockPath = join(stateDir, 'coord-backlog-drainer.lock')
  let lock = opts.dryRun ? null : takeLock(lockPath)
  if (!opts.dryRun && lock === null) {
    blocked('lock-busy')
    return 0
  }
  // Self-reload (lock holder daemon): the code this process loaded, and main-ref code a successor already died on.
  const running = opts.daemon && lock !== null ? loadedCode() : null
  let exitCode = 0
  type LiveWave = {
    jobs: StartingWave['jobs']
    closed: Promise<void>
    releaseItem(id: string): number
  }
  const children = new Map<ChildProcess, LiveWave>()
  const stopping = new AbortController()
  const stop = (signal: NodeJS.Signals) => {
    stopping.abort()
    for (const child of children.keys()) child.kill(signal)
  }
  const term = () => stop('SIGTERM')
  const interrupt = () => stop('SIGINT')
  process.on('SIGTERM', term)
  process.on('SIGINT', interrupt)

  // Wake sources: SIGUSR1 and a fresh wake-stamp mtime. A wake during a tick is kept for the next idle.
  let pendingWake: WakeCause | null = null
  let wakeIdle: ((cause: WakeCause) => void) | null = null
  const wake = (cause: WakeCause) => {
    pendingWake = cause
    wakeIdle?.(cause)
  }
  const usr1 = () => wake('SIGUSR1')
  const stampPath = join(stateDir, WAKE_STAMP)
  const stampMtime = () => statSync(stampPath, { throwIfNoEntry: false })?.mtimeMs ?? null
  let watcher: FSWatcher | null = null
  const pidPath = join(stateDir, PID_FILE)
  let ownsPid = false
  // Standing idle-pause sweep (background, throttled, fail-open): never delays a tick.
  const sweep = opts.daemon && lock !== null ? await warmFarmIdleSweep(env) : null
  // Only the lock holder may start the read-only backfill; a dry run never spawns it.
  const backfill =
    lock === null ? null : createReadonlyBackfill({ stateDir, repoDir: REPO_DIR, redLock }, env)
  if (opts.daemon) process.on('SIGUSR1', usr1)
  // A --once lock holder watches too: node-done wakes free finished streams' locks while it waits for its waves.
  if (opts.daemon || lock !== null) {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 })
    let seen = stampMtime()
    watcher = watch(stateDir, (_event, name) => {
      if (name !== WAKE_STAMP) return
      const mtime = stampMtime()
      if (mtime === null || mtime === seen) return
      seen = mtime
      wake('wake-stamp')
    })
    // Only the lock holder publishes its PID: a dry-run daemon must never redirect wakers away from the real one.
    if (opts.daemon && lock !== null) {
      writeFileAtomic(pidPath, `${process.pid}\n`)
      ownsPid = true
    }
  }
  const idle = (ms: number) =>
    new Promise<WakeCause>(resolve => {
      const done = (cause: WakeCause) => {
        clearTimeout(timer)
        stopping.signal.removeEventListener('abort', onStop)
        wakeIdle = null
        pendingWake = null
        resolve(cause)
      }
      const onStop = () => done('stop')
      const timer = setTimeout(() => done('timer'), ms)
      stopping.signal.addEventListener('abort', onStop, { once: true })
      wakeIdle = done
      if (stopping.signal.aborted) done('stop')
      else if (pendingWake !== null) done(pendingWake)
    })

  const childWaves = (): StartingWave[] =>
    [...children].flatMap(([child, { jobs }]) =>
      child.pid === undefined ? [] : [{ pid: child.pid, jobs }],
    )
  /** Free each finished DAG node's subsystem locks while its wave still runs; on error they stay until it closes. */
  const releaseFinished = () => {
    if (children.size === 0) return
    try {
      const finished = finishedStreams(dagRuns)
      for (const [{ pid }, { releaseItem }] of children)
        for (const id of (pid !== undefined && finished.get(pid)) || []) {
          const keys = releaseItem(id)
          if (keys > 0)
            emit(
              { status: 'subsystem-released', id, keys },
              `subsystem-released ${id} (${keys} keys)`,
            )
        }
    } catch (err) {
      log(`WARN per-node subsystem release failed: ${(err as Error).message}`)
    }
  }
  /**
   * Start a planned wave's dispatch (lock holder only). Its cross-bot subsystem locks are taken before the claim and
   * held until each stream's DAG node finishes (`releaseFinished`) or the dispatch child closes. Null: launched; else why it was not (nothing claimed, nothing locked).
   */
  const launch = async (wave: Wave, ids: string[], event: object) => {
    const { command, manifestPath, launches } = wave
    const subsystem = lockWave(wave)
    if (!subsystem.ok) {
      const { holder, conflictingKeys } = subsystem
      return { reason: 'subsystem-lock-busy', detail: { ids, holder, conflictingKeys } } as const
    }
    let published = false
    try {
      published = publishAndClaim(backlog, wave)
    } finally {
      if (!published) subsystem.release()
    }
    if (!published) return { reason: 'backlog-changed', detail: {} } as const
    const stdoutPath = join(dirname(manifestPath), WAVE_LOG)
    const child = await startDispatch({
      command,
      stdoutPath,
      cwd: REPO_DIR,
      env,
      backlog,
      ids,
      releaseLocks: subsystem.release,
    })
    const closed = new Promise<void>(resolve => {
      let launchError: string | undefined // of a child that runs: startDispatch settles one that never did
      child.on('error', err => {
        launchError = err.message
      })
      child.once('close', (code, signal) => {
        children.delete(child)
        subsystem.release()
        const stdout = readFileSync(stdoutPath, 'utf8')
        io.stderr.write(stdout)
        let settled: ReturnType<typeof settleDispatchExit> | null = null
        let settleError: string | null = null
        if (launchError === undefined && signal === null)
          try {
            settled = settleDispatchExit({
              code,
              ids,
              stdout,
              backlog,
              repoDir: REPO_DIR,
              launches,
              stateDir,
              trainQueue,
              now: Date.now(),
            })
          } catch (err) {
            settleError = (err as Error).message
          }
        if (settled?.kind === 'requeue') {
          const { cause, released } = settled
          const retained = ids.filter(id => !released.includes(id))
          const line = `dispatch requeued ${ids.join(', ')} (exit ${code}, ${cause}): released ${released.join(', ')}`
          emit({ status: 'dispatch-requeued', ids, code, cause, released, retained }, line)
        } else if (settled?.kind === 'delegated') {
          const { inFlight } = settled
          emit(
            { status: 'dispatch-delegated', ids, code, inFlight },
            `dispatch delegated ${inFlight.join(', ')} to the merge train (still queued)`,
          )
        } else if (code !== 0) {
          exitCode = code ?? 1
          const why = settleError ?? (settled?.kind === 'escalate' ? settled.why : null)
          const failure =
            `dispatch failed for ${ids.join(', ')} (${launchError ?? signal ?? code})` +
            (why ? ` [${why}]` : '')
          // A pre-spawn rejection started no stream: hand its claims back instead of stranding them forever.
          let released: string[] = []
          let releaseError: string | null = null
          if (code === DISPATCH_USAGE_EXIT && launchError === undefined) {
            try {
              released = releaseUnstartedClaims(backlog, ids, REPO_DIR)
            } catch (err) {
              releaseError = (err as Error).message
            }
          }
          const streams = launches?.claims.map(claim => claim.stream) ?? []
          const retained = ids.filter(id => !released.includes(id) && !streams.includes(id))
          const message =
            `${failure}.` +
            (released.length ? ` Released unstarted claims ${released.join(', ')}.` : '') +
            (retained.length ? ` Claims retained for ${retained.join(', ')} in ${backlog}.` : '') +
            (releaseError ? ` Claim release failed: ${releaseError}.` : '') +
            ` Manifest at ${manifestPath}.`
          io.stderr.write(`coord-backlog-drainer: ${message}\n`)
          emit(
            { status: 'dispatch-failed', ids, code, signal, released, retained, message },
            message,
          )
        } else {
          emit({ status: 'dispatch-complete', ids }, `dispatch complete ${ids.join(', ')}`)
        }
        resolve()
      })
    })
    children.set(child, {
      closed,
      releaseItem: subsystem.releaseItem,
      jobs: wave.placements.map(({ stream, files, demand }) => ({ stream, files, demand })),
    })
    emit(
      { status: 'dispatched', ...event, subsystemKeys: subsystem.keys },
      `dispatched ${ids.join(', ')} via ${manifestPath}`,
    )
    return null
  }

  let lastHeld = '[]'
  let lastDrum = ''
  const refusals = refusedTickets(REPO_DIR, env, emit)
  const settleClaims = claimSettler(emit)
  const unchecked = unreadReporter(emit)
  const policyPath = drainerPolicyPath(env)
  // drainer.coding_wip_uninflated_ticks: ticks whose live non-coding leases stayed out of coding WIP (C89 E4).
  let codingWipUninflatedTicks = 0
  const tick = async () => {
    releaseFinished()
    const fleet = readDrainerFleet(env, childWaves(), REPO_DIR)
    const nonCodingLeases = fleet.pool.leases.filter(lease => !isCodingLease(lease)).length
    if (nonCodingLeases > 0) codingWipUninflatedTicks++
    // Landed `agents/<id>` branches close their claims first, so merged work never shadows open items' leases.
    const reconcile = reconcileMergedClaims(backlog, REPO_DIR, {
      write: lock !== null,
      trainQueue,
    })
    let { items } = reconcile
    const { reconciled } = reconcile
    if (reconciled.length)
      emit(
        { status: 'reconciled', reconciled, dryRun: lock === null },
        `reconciled landed tickets to done: ${reconciled.map(r => `${r.id}@${r.sha.slice(0, 12)}`).join(', ')}`,
      )
    // Then the drainer's own claims that nothing works on any more: settled by how their job ended, or open again.
    const running = new Set(childWaves().flatMap(wave => wave.jobs.map(job => job.stream)))
    const asked = { env, backlog, repoDir: REPO_DIR, stateDir, running }
    if (lock !== null && settleClaims(asked)) items = readBacklog(backlog)
    // Operator policy, reread every tick: paused plans nothing.
    const { policy } = readDrainerPolicy(policyPath)
    if (policy.mode === 'paused') return void blocked('policy-paused', { policyPath })
    // Keep the drum buffer stocked (the war room always, other modes once the Proof-GT buffer is 0): cluster the
    // preferred-cohort replay (rep12, else legacy) when newer than its last synced stamp (idempotent, fail-safe).
    const buffer = items.filter(item => item.status !== 'open' || startsByItself(item))
    if (policy.mode === 'proof-gt-war-room' || proofGtBufferStarved(buffer)) {
      const feed = autoFeedProofGt(env, { dryRun: lock === null })
      if (feed.kind === 'failed')
        log(`WARN proof-gt auto-feed failed (${feed.input}): ${feed.detail}`)
      if (feed.kind === 'fed' || feed.kind === 'failed')
        emit({ status: 'proof-gt-autofeed', ...feed }, `proof-gt-autofeed ${JSON.stringify(feed)}`)
      if (feed.kind === 'fed' && feed.added > 0) items = readBacklog(backlog)
    }
    const startable = items.filter(startsByItself)
    // One fleet probe per tick, shared by the lane headroom, planWave, and the backfill.
    let probed: Promise<readonly ProbedNode[]> | null = null
    const probe = () => (probed ??= probeFleetNodes(env))
    const now = Date.now()
    const { feed, held: waveHeld, recallWaves } = readWaveFeed(env, trainQueue)
    const startableStreams = startableJobs(feed.ready, asked)
    for (const unread of startableStreams.unread) unchecked(unread)
    refusals.refresh(startable, feed.ready)
    const waveFeed = { ...feed, ready: startableStreams.jobs }
    // Requeued items wait out their backoff. Read last: a dispatch seen to have ended may have just written its wait.
    const backedOff = backedOffIds(readRequeueState(requeueStatePath(stateDir)), now)
    // Report a changed set of held approved waves (dependencies unknown / not landed) once, not every tick.
    if (JSON.stringify(waveHeld) !== lastHeld) {
      lastHeld = JSON.stringify(waveHeld)
      if (waveHeld.length)
        emit({ status: 'wave-held', held: waveHeld }, `wave-held ${JSON.stringify(waveHeld)}`)
    }
    const { kernelStreams } = targets
    const config = { maxWip, stateDir, repoDir: REPO_DIR, probe, now, waveFeed, kernelStreams }
    // Lane 0 (recall): recall-room approved waves and recall p0/p1 rows plan first, alone; every other feed plans
    // after them against a fleet that already reserves Lane 0's streams (leases, WIP, and headroom).
    const lane0 = new Set([
      ...waveFeed.ready.filter(r => recallWaves.has(r.wave)).map(r => r.stream),
      ...startable.filter(isRecallLane0).map(item => item.id),
    ])
    // War room: drum rows plan first, alone; then p0 rows and approved waves; then the other p1 rows as gated backfill.
    const warRoom =
      policy.mode === 'proof-gt-war-room'
        ? warRoomAdmission(
            startable,
            waveFeed.ready.map(r => r.stream),
          )
        : null
    // Drum: open rows feeding the active value-stream-drum.json drum plan after war room / recall, before main.
    const drumLane = drainerDrumLane(startable, env)
    lastDrum = reportDrumLane(drumLane, lastDrum, emit)
    const waits = (id: string) => backedOff.has(id) || refusals.holds(id)
    // War-room backfill plans last, only into gated spare capacity.
    const passes = [
      ...drainerPasses(warRoom, lane0, drumLane.ids),
      ...(warRoom?.backfill.size
        ? [{ lane: 'backfill' as const, keep: (id: string) => warRoom.backfill.has(id) }]
        : []),
    ].map(pass => ({ ...pass, keep: (id: string) => !waits(id) && pass.keep(id) }))
    // A dry run dispatches nothing, so its planned Lane 0 streams are reserved for the later pass by hand.
    const dryRunReserved: StartingWave[] = []
    // A job that has already ended still counts as part of this tick's QA wave.
    const startedThisTick = new Set<string>()
    for (const [index, { lane, keep }] of passes.entries()) {
      const recallLane = lane === 'recall'
      const passFleet =
        index === 0
          ? fleet
          : readDrainerFleet(env, [...childWaves(), ...dryRunReserved], REPO_DIR, startedThisTick)
      if (lane === 'backfill') {
        // Waves the earlier lanes started this tick are not leased yet: fold them in as planWave does.
        const nodes = await probe()
        const reserved = passFleet.unleased.map(job => job.demand)
        const inflight = liveInflight({ nodes, snapshot: passFleet.pool, reserved, now })
        const gate = spareCapacityGate(clusterHeadroomRatio(nodes, inflight))
        if (gate.kind === 'yield')
          return void emit(
            { status: 'backfill-yield', ...gate },
            `backfill-yield ${JSON.stringify(gate)}`,
          )
      }
      // Each pass keeps its own streams in both feeds: backlog rows and the lane-1 wave jobs (`waveFeed`).
      const plan = await refusals.admit(keep, kept => {
        const ready = waveFeed.ready.filter(r => kept(r.stream))
        const rows = startable.filter(item => kept(item.id))
        return planWave(rows, passFleet, { ...config, waveFeed: { ...waveFeed, ready } })
      })
      if (plan.status === 'planned' && plan.wave.skippedBriefLint.length) {
        const { skippedBriefLint } = plan.wave
        emit(
          { status: 'skipped-brief-lint', skippedBriefLint },
          `skipped-brief-lint ${formatSkips(skippedBriefLint)}`,
        )
      }
      if (plan.status === 'blocked') {
        const { status: _, reason, ...detail } = plan
        // A priority lane with nothing admissible falls through; a fleet-wide block (red, stall, WIP) ends the tick.
        if (
          index < passes.length - 1 &&
          (reason === 'no-eligible-items' || reason === 'no-headroom')
        ) {
          const status =
            lane === 'recall' || lane === 'drum' ? `${lane}-lane-blocked` : 'war-room-lane-blocked'
          emit(
            { status, reason, ...detail },
            `${status} ${reason}${Object.keys(detail).length ? ` ${JSON.stringify(detail)}` : ''}`,
          )
          continue
        }
        blocked(reason, detail)
        // The read-only backfill only fills a tick that started nothing.
        if (startedThisTick.size > 0 || backfill === null) return
        if (reason !== 'no-eligible-items') return
        const result = await backfill.check({ nodes: probe, leases: fleet.pool.leases, now })
        if (result.settled)
          emit(
            { status: 'readonly-backfill-settled', settled: result.settled },
            `readonly-backfill settled ${JSON.stringify(result.settled)}`,
          )
        // Without council inputs the gate can only yield: stay silent on that per-tick no-op.
        if (result.outcome === 'no-council-inputs') return
        const { settled: _settled, ...outcome } = result
        return void emit(
          { status: 'readonly-backfill', ...outcome },
          `readonly-backfill ${JSON.stringify(outcome)}`,
        )
      }

      const { wave } = plan
      const { skippedBriefLint } = wave
      const ids = wave.items.map(item => item.id)
      const { command, manifestPath, manifest, briefs, launches } = wave
      const lanesById = Object.fromEntries(ids.map((id, i) => [id, wave.lanes[i]]))
      const waveLaunches = launches?.claims.map(claim => `${claim.wave}/${claim.stream}`) ?? []
      const saturation = {
        liveWip: passFleet.liveWip + ids.length,
        nonCodingLeases,
        maxWip: Number.isFinite(maxWip) ? maxWip : null,
        codingWipUninflatedTicks,
      }
      const placements = wave.placements.map(({ stream, node, demand }) => ({
        stream,
        node,
        ...demand,
      }))
      const event = {
        ids,
        command,
        manifestPath,
        placements,
        lanes: lanesById,
        recallLane,
        lane,
        waveLaunches,
        saturation,
      }
      if (lock === null) {
        emit(
          { status: 'planned', ...event, cwd: REPO_DIR, manifest, briefs, skippedBriefLint },
          `planned ${ids.join(', ')}\n${JSON.stringify(command)}\n${JSON.stringify(manifest, null, 2)}`,
        )
        dryRunReserved.push({
          pid: process.pid,
          jobs: wave.placements.map(({ stream, files, demand }) => ({ stream, files, demand })),
        })
      } else {
        const refused = await launch(wave, ids, event)
        if (refused !== null) return void blocked(refused.reason, refused.detail)
      }
      for (const id of ids) startedThisTick.add(id)
    }
  }

  const mainRef = env.KOVO_WAVE_LEDGER_MAIN_REF || DEFAULT_MAIN_REF
  const reloadAttempted = new Set<string>()
  let lastReloadHeld = ''
  /** Hand the lock to a successor on reloaded code: true once it holds it (this process then only drains out). */
  const reload = async (from: CodeFingerprint, to: CodeFingerprint): Promise<boolean> => {
    if (lock === null) throw new Error('reload without the drainer lock')
    closeSync(lock)
    lock = null
    log(`DRAINER_CODE_RELOADED ${from.id} -> ${to.id}`)
    const successor = await startSuccessor(env, pidPath, stopping.signal)
    if (successor.kind === 'ready') return true
    exitCode = 1
    reloadAttempted.add(to.blobs)
    log(`DRAINER_RELOAD_FAILED ${to.id} (${successor.detail}); ${from.id} keeps the lock`)
    if (successor.stopping) return false
    lock = takeLock(lockPath)
    if (lock === null) blocked('lock-busy')
    return false
  }

  try {
    while (!stopping.signal.aborted) {
      const check = running === null ? null : checkReload(running, mainRef, reloadAttempted)
      if (check?.kind === 'reload') {
        if ((await reload(check.from, check.to)) || lock === null || stopping.signal.aborted) break
      } else if (check?.kind === 'held' && check.key !== lastReloadHeld) {
        lastReloadHeld = check.key
        log(`DRAINER_RELOAD_HELD ${check.detail}`)
      }
      try {
        await tick()
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err)
        exitCode = 1
        io.stderr.write(`coord-backlog-drainer: ${message}\n`)
        ;(opts.json ? emit : record)({ status: 'error', message }, message)
      }
      if (!opts.daemon || stopping.signal.aborted) break
      sweep?.maybeSweep()
      const cause = await idle(opts.intervalMs)
      if (cause === 'SIGUSR1' || cause === 'wake-stamp')
        emit({ status: 'woken', by: cause }, `woken by ${cause}`)
    }
    await sweep?.settled()
    // Draining out (--once, or a successor took over): no more ticks, but finished nodes still free their locks.
    const closed = Promise.all([...children.values()].map(child => child.closed))
    const drained = closed.then(() => wakeIdle?.('timer'))
    while (children.size > 0 && !stopping.signal.aborted) {
      releaseFinished()
      await idle(opts.intervalMs)
    }
    await drained
    return exitCode
  } finally {
    process.removeListener('SIGTERM', term)
    process.removeListener('SIGINT', interrupt)
    process.removeListener('SIGUSR1', usr1)
    watcher?.close()
    if (ownsPid && readOwnPid(pidPath) === String(process.pid)) rmSync(pidPath, { force: true })
    if (lock !== null) closeSync(lock)
  }
}

/** The drainer CLI (`argv` excludes the node and script paths) under `process.env`: its exit code. */
export async function runDrainerCli(argv: string[], io: DrainerIo): Promise<number> {
  let opts: ReturnType<typeof options>
  try {
    opts = options(argv)
  } catch (err) {
    io.stderr.write(`coord-backlog-drainer: ${(err as Error).message}\n${USAGE}`)
    return 2
  }
  if (opts.help) {
    io.stdout.write(USAGE)
    return 0
  }
  try {
    return opts.policy ? runPolicy(opts.policy, opts.json, io) : await run(opts, io)
  } catch (err) {
    io.stderr.write(`coord-backlog-drainer: ${(err as Error).message}\n`)
    return 1
  }
}

if (import.meta.main) process.exitCode = await runDrainerCli(process.argv.slice(2), process)
