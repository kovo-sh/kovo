#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  watch,
  writeFileSync,
} from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { fileURLToPath } from 'node:url'
import type { FleetSnapshot } from './fleet-snapshot.mts'
import { RECALL_FUNNEL_SNAPSHOT } from './recall-cliff-detector.mts'
import { readBacklog } from './lib/coord-backlog.mts'
import {
  isPriorityZeroRecall,
  MERGE_SUBJECT,
  recallSloAlarms,
} from './lib/coord-backlog-drainer-capacity.mts'
import type { RecallAlarm } from './lib/coord-backlog-drainer-capacity.mts'
import {
  assertNever,
  childVerdict,
  closeExit,
  conclusive,
  foldInfraVerdict,
} from './lib/merge-infra-verdict.mts'
import type { ChildExit, InfraVerdict } from './lib/merge-infra-verdict.mts'
import { DEFAULT_ALERT_COOLDOWN_MS, routeAlerts } from './lib/fleet-saturation-alerts.mts'
import type { AlertDedup, AlertRouting, Anomaly } from './lib/fleet-saturation-alerts.mts'
import { readSource, spawnSources } from './lib/fleet-saturation-sources.mts'
import type { FleetCheckDeps } from './lib/fleet-saturation-sources.mts'
import { loadPoolConfig } from './lib/pool-registry.mts'
import {
  liveDispatchDeclares,
  liveDispatchOwners,
  readProcessTable,
} from './lib/merge-train-dispatch-owners.mts'
import { queuePath } from './lib/merge-train-queue.mjs'
import { streamKeyOf } from './lib/merge-train-stream-key.mts'
import { SSH_KILL_GRACE_MS } from './lib/pool-remote-run.mts'

/** The hourly wake contract (`--exit-nonzero-on-underutilized`): exit 10 wakes @coordinator, on an anomaly only. */
const WAKE_EXIT = 10
const DRAINER_SCRIPT = fileURLToPath(new URL('coord-backlog-drainer.mts', import.meta.url))
/** Published by the `coord-backlog-drainer.mts --daemon` lock holder (its PID_FILE). */
const DRAINER_PID_FILE = 'coord-backlog-drainer.pid'
/** The self-heal drain pass's `--json` events and stderr (state dir; rewritten by every self-heal). */
const SELF_HEAL_EVENTS = 'fleet-saturation-self-heal.jsonl'
const SELF_HEAL_STDERR = 'fleet-saturation-self-heal.log'
/** Consecutive violating ticks (this check's invocations) before a violation is reported: more than one. */
const VIOLATION_TICKS = 2
const TICKS_FILE = 'fleet-saturation-ticks.json'
const TICKS_SCHEMA = 'kovo.fleet-saturation-ticks/v1' as const
// WAN-safe: a 15-40 ms cloud RTT plus SSH handshake jitter fits well inside 2s (LAN RTT is ~0.6 ms).
const DEFAULT_SSH_TIMEOUT_MS = 2000
// Accepted --ssh-timeout-ms range (the pool scheduler's own `--ssh-timeout-ms` contract).
const MIN_SSH_TIMEOUT_MS = 100
const MAX_SSH_TIMEOUT_MS = 999_999
// Source process startup and output on top of the scheduler's ssh timeout plus its kill grace.
const SOURCE_STARTUP_MARGIN_MS = 300
// The fleet snapshot is local-only (no SSH): its slowest blocking read is the lease-ledger lock, which waits up to 5s
// on its own and then fails that section by name. Bounding it by the SSH budget (~4.3s) killed it under contention.
const DEFAULT_SNAPSHOT_TIMEOUT_MS = 30_000
/** Snapshot sections the check reads; an error in any other section is reported, never fatal. */
const REQUIRED_SNAPSHOT_SECTIONS = ['git', 'pool', 'dag', 'train', 'backlog'] as const
/** A finished `agents/*` branch idle this long with no train ticket and no live dispatcher is UNENQUEUED. */
const MINUTE_MS = 60_000
const DEFAULT_UNENQUEUED_AGE_MS = 10 * MINUTE_MS
/** Train states that already hold a branch (a `failed` ticket bounced out of the train: un-enqueued again). */
const ENQUEUED_STATES: ReadonlySet<string> = new Set(['queued', 'in_flight', 'landed'])
const AGENT_BRANCH_REFS = 'refs/heads/agents/'
const ORIGIN_MAIN_REF = 'refs/remotes/origin/main'
const USAGE =
  'Usage: node scripts/fleet-saturation-check.mts [--json | --markdown] [--exit-nonzero-on-underutilized]' +
  ` [--ssh-timeout-ms <ms> (default ${DEFAULT_SSH_TIMEOUT_MS})]` +
  ` [--snapshot-timeout-ms <ms> (default ${DEFAULT_SNAPSHOT_TIMEOUT_MS})] [--report-file <path>]\n` +
  '  [--repo <dir> (default: this checkout)] ' +
  `[--un-enqueued-age-min <min> (default ${DEFAULT_UNENQUEUED_AGE_MS / MINUTE_MS})]\n` +
  `  [--cooldown-sec <s> (default $KOVO_SATURATION_COOLDOWN_SEC, else ${DEFAULT_ALERT_COOLDOWN_MS / 1000})] [--no-dedup]\n` +
  `Each run is one tick (streak in <state-dir>/${TICKS_FILE}); open backlog with an admissible node and no admitted\n` +
  'coding work for more than one tick is UNDERUTILIZED. The Recall-First SLO (RECALL_MERGE_STALL / CANARY_STALE)\n' +
  'is reported beside it. --report-file also writes the Markdown report there (the hourly routine passes\n' +
  '~/runs/fleet-saturation/last.md).\n' +
  '--exit-nonzero-on-underutilized is the hourly wake contract: an idle fleet beside open backlog is healed, never\n' +
  'a wake (a live drainer daemon drains it, else one detached `coord-backlog-drainer --once` drain pass runs here).\n' +
  `Exit ${WAKE_EXIT} (wake @coordinator) only on a coordinator-owned anomaly: RECALL_MERGE_STALL, DRAINER_DEAD (no live\n` +
  'drainer daemon and the self-heal pass failed), DAG_BLOCKED (skipped-upstream-failed nodes in a live DAG) or\n' +
  'UNENQUEUED_CLEAN_BRANCHES.\n' +
  'CANARY_STALE is routed to @foundry-warm-farm-ops (report `wakeRooms`), never a @coordinator wake. An unchanged\n' +
  'anomaly signature per room re-alerts at most once per cooldown (state <state-dir>/fleet-saturation-alert-state.json);\n' +
  'a suppressed repeat exits 0. --no-dedup alerts every tick.\n' +
  'UNENQUEUED_CLEAN_BRANCHES (@coordinator): an `agents/*` branch ahead of origin/main, idle longer than\n' +
  '--un-enqueued-age-min, with no queued / in_flight / landed train ticket and no live kovo-dispatch declaring it.\n' +
  'Branch checks against a custom merge train queue require --repo.\n'

type SchedulerStatus = {
  /** The scheduler's standard (coding-worker) admission floor: the one admission bar a node must clear. */
  minHeadroom: number
  nodes: {
    name: string
    local: boolean
    online: boolean
    offlineReason?: string
    headroom?: { effectiveFreeRatio: number; freeCpuRatio: number }
  }[]
}
type RemoteWorker =
  | {
      name: string
      online: true
      headroomPct: number
      cpuOccupancyPct: number
      admissible: boolean
    }
  | { name: string; online: false; offlineReason: string }
/** Persisted tick streak: consecutive invocations that observed the work-conservation violation condition. */
type TickStreak = { schema: typeof TICKS_SCHEMA; violatingTicks: number; since: string | null }
/**
 * Work-conservation invariant: open backlog, an admissible node, and zero admitted coding work is a violation.
 * One violating tick may be a dispatch in flight; it is reported only once it holds for more than one tick.
 */
type WorkConservation =
  | { kind: 'conserving'; reason: 'no_open_backlog' | 'no_admissible_node' | 'coding_admitted' }
  | { kind: 'violation_pending'; ticks: number; since: string }
  | { kind: 'violation'; ticks: number; since: string }

/** Whether the idle-fleet condition (open backlog + admissible node + no coding work) has a drainer on it. */
type DrainerHealth =
  | { kind: 'not_needed' }
  | { kind: 'alive'; pid: number }
  | { kind: 'not_running'; why: string }
  | { kind: 'self_healed'; why: string; pass: 'completed' | 'dispatched'; log: string }
  | { kind: 'dead'; why: string; detail: string; log: string }

/**
 * The fleet snapshot: exit 0, or exit 1 (a section failed) while every section the check reads is present; the
 * failed optional sections are reported in `errors`. A missing required section names every snapshot error.
 */
function parseSnapshot(code: number, stdout: string): FleetSnapshot | null {
  if (code !== 0 && code !== 1) return null
  const snapshot = JSON.parse(stdout) as FleetSnapshot
  return REQUIRED_SNAPSHOT_SECTIONS.every(section => snapshot[section] !== null) ? snapshot : null
}

/** `git -C repoDir …` stdout: a spawn failure, signal or non-zero exit is an inconclusive read and fails the check. */
function gitRead(env: NodeJS.ProcessEnv, repoDir: string, args: readonly string[]): string {
  const run = spawnSync('git', ['-C', repoDir, ...args], {
    encoding: 'utf8',
    env,
    maxBuffer: Infinity,
  })
  const exit: ChildExit = run.error
    ? { kind: 'spawn_error', message: run.error.message }
    : closeExit(run.status, run.signal, '')
  const read = childVerdict(exit, `git ${args.join(' ')}`, code => (code === 0 ? run.stdout : null))
  return foldInfraVerdict(read, {
    conclusive: out => out,
    inconclusive: (_fault, detail) => {
      throw new Error(run.stderr?.trim() ? `${detail}: ${run.stderr.trim()}` : detail)
    },
  })
}

function epochMs(value: unknown, where: string): number {
  const ms = typeof value === 'string' ? Date.parse(value) : NaN
  if (!Number.isFinite(ms)) throw new Error(`${where}: invalid timestamp ${JSON.stringify(value)}`)
  return ms
}

/** The last Canary-10 score (recall-funnel snapshot `generatedAt`): absent = never scored, unreadable = hard error. */
function readCanaryScoredAt(stateDir: string): number | null {
  const path = join(stateDir, RECALL_FUNNEL_SNAPSHOT)
  if (!existsSync(path)) return null
  const doc = JSON.parse(readFileSync(path, 'utf8')) as { generatedAt?: unknown }
  return epochMs(doc.generatedAt, `${path} generatedAt`)
}

/** Committer time (ms) of the newest `main` first-parent merge of a `recallIds` stream since `sinceMs` (null: none). */
function lastRecallMerge(
  env: NodeJS.ProcessEnv,
  repoDir: string,
  recallIds: ReadonlySet<string>,
  sinceMs: number,
) {
  const since = `--since=@${Math.floor(sinceMs / 1000)}`
  const log = gitRead(env, repoDir, ['log', '--first-parent', since, '--format=%ct%x09%s', 'main'])
  for (const line of log.split('\n')) {
    const tab = line.indexOf('\t')
    const id = tab < 0 ? undefined : MERGE_SUBJECT.exec(line.slice(tab + 1))?.[1]
    if (id !== undefined && recallIds.has(id)) return Number(line.slice(0, tab)) * 1000
  }
  return null
}

type UnenqueuedBranch = { branch: string; sha: string; ageMin: number }

function branchScanBase(
  env: NodeJS.ProcessEnv,
  repoDir: string,
  trainPath: string,
  explicitRepo: boolean,
): { kind: 'available'; sha: string } | { kind: 'unavailable'; message: string } {
  // The queue ledger has no repo identity. An override must be explicitly paired with its checkout.
  if (!explicitRepo && trainPath !== queuePath({ HOME: env.HOME }))
    return { kind: 'unavailable', message: 'a custom merge train queue requires --repo' }
  const refs = gitRead(env, repoDir, [
    'for-each-ref',
    '--format=%(refname)%09%(objectname)',
    ORIGIN_MAIN_REF,
  ])
  const prefix = `${ORIGIN_MAIN_REF}\t`
  const base = refs.split('\n').find(line => line.startsWith(prefix))
  return base
    ? { kind: 'available', sha: base.slice(prefix.length) }
    : { kind: 'unavailable', message: `missing ${ORIGIN_MAIN_REF}` }
}

/**
 * Finished branches nobody is landing (a train bounce on a transient red-main lock leaves one idle for hours):
 * `agents/*` tips with commits outside the remote-tracking main history, older than `ageMs`, holding no queued /
 * in-flight / landed train ticket, and declared by no live kovo-dispatch (merge-train-dispatch-owners: an
 * unreadable dispatcher manifest declares every stream, so it never raises a false alarm).
 */
function unenqueuedCleanBranches(
  env: NodeJS.ProcessEnv,
  repoDir: string,
  baseSha: string,
  train: NonNullable<FleetSnapshot['train']>,
  ageMs: number,
  nowMs: number,
): UnenqueuedBranch[] {
  const format = '--format=%(refname)%09%(objectname)%09%(committerdate:unix)'
  const refs = gitRead(env, repoDir, [
    'for-each-ref',
    `--no-merged=${baseSha}`,
    format,
    AGENT_BRANCH_REFS,
  ])
  const enqueued = new Set(
    train.entries.filter(e => ENQUEUED_STATES.has(e.state)).map(e => e.branch),
  )
  const idle = refs
    .split('\n')
    .filter(Boolean)
    .flatMap((line): UnenqueuedBranch[] => {
      const [ref, sha, ct] = line.split('\t')
      if (!ref?.startsWith(AGENT_BRANCH_REFS) || !sha || !/^\d+$/.test(ct ?? ''))
        throw new Error(`git for-each-ref: unexpected row ${JSON.stringify(line)}`)
      const branch = ref.slice('refs/heads/'.length)
      const idleMs = nowMs - Number(ct) * 1000
      if (idleMs <= ageMs || enqueued.has(branch)) return []
      return [{ branch, sha, ageMin: Math.floor(idleMs / MINUTE_MS) }]
    })
  if (!idle.length) return []
  const live = liveDispatchOwners(readProcessTable('/proc', env))
  return idle.filter(
    b =>
      !liveDispatchDeclares(live, {
        stream: streamKeyOf(b.branch),
        branch: b.branch,
        state: 'queued',
      }),
  )
}

const RECALL_ACTION: Readonly<Record<RecallAlarm['kind'], string>> = {
  RECALL_MERGE_STALL:
    '@coordinator should dispatch the open P0 recall rows now (the drainer reserves >= 50% of coding slots).',
  CANARY_STALE: '@foundry-warm-farm-ops should re-score Canary-10 on the current `main` head.',
}

/** Recall-First SLO: outstanding P0 recall rows (coord-backlog), recall merges on `main`, and the Canary-10 score. */
function assessRecallSlo(env: NodeJS.ProcessEnv, snapshot: FleetSnapshot, now: number) {
  const { git, backlog } = snapshot
  if (!git || !backlog) throw new Error('fleet snapshot is missing required sections')
  const recallRows = readBacklog(backlog.path).filter(isPriorityZeroRecall)
  const outstanding = recallRows.filter(row => row.status !== 'done')
  const outstandingSince = outstanding.map(row =>
    epochMs(row.createdAt, `${backlog.path} ${row.id} createdAt`),
  )
  const lastRecallMergeAt = outstandingSince.length
    ? lastRecallMerge(
        env,
        git.repoDir,
        new Set(recallRows.map(row => row.id)),
        Math.min(...outstandingSince),
      )
    : null
  const head = gitRead(env, git.repoDir, ['log', '-1', '--format=%ct', 'main']).trim()
  if (!/^\d+$/.test(head))
    throw new Error(`git log main: unexpected head time ${JSON.stringify(head)}`)
  const mainHeadAt = Number(head) * 1000
  const canaryScoredAt = readCanaryScoredAt(snapshot.stateDir)
  const alarms = recallSloAlarms({
    now,
    outstandingSince,
    lastRecallMergeAt,
    canaryScoredAt,
    mainHeadAt,
  })
  const iso = (ms: number | null) => (ms === null ? null : new Date(ms).toISOString())
  return {
    verdict: alarms.length ? 'STALLED' : 'ON_TRACK',
    outstandingRecall: outstanding.length,
    lastRecallMergeAt: iso(lastRecallMergeAt),
    canaryScoredAt: iso(canaryScoredAt),
    mainHeadAt: iso(mainHeadAt),
    alarms,
    action: alarms.length
      ? alarms.map(alarm => RECALL_ACTION[alarm.kind]).join(' ')
      : '@coordinator should keep recall-first dispatch running.',
  } as const
}

function parseTimeoutMs(flag: string, raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback
  const ms = Number(raw)
  if (!Number.isInteger(ms) || ms < MIN_SSH_TIMEOUT_MS || ms > MAX_SSH_TIMEOUT_MS)
    throw new Error(
      `${flag} must be an integer ${MIN_SSH_TIMEOUT_MS}..${MAX_SSH_TIMEOUT_MS} (got "${raw}")`,
    )
  return ms
}

/** `--cooldown-sec`, else `$KOVO_SATURATION_COOLDOWN_SEC`, else the 2h default (whole seconds >= 0). */
function parseCooldownMs(flag: string | undefined, env: string | undefined): number {
  const [source, raw] =
    flag !== undefined ? ['--cooldown-sec', flag] : ['KOVO_SATURATION_COOLDOWN_SEC', env]
  if (raw === undefined || raw === '') return DEFAULT_ALERT_COOLDOWN_MS
  const sec = Number(raw)
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(sec))
    throw new Error(`${source} must be a whole number of seconds (got "${raw}")`)
  return sec * 1000
}

const pct = (ratio: number) => Math.round(ratio * 1000) / 10
const validRatio = (v: unknown): v is number =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1

/** Read the persisted streak (missing -> no prior violating tick; unreadable -> hard error, never reset). */
function readStreak(path: string): TickStreak {
  if (!existsSync(path)) return { schema: TICKS_SCHEMA, violatingTicks: 0, since: null }
  const data = JSON.parse(readFileSync(path, 'utf8')) as Partial<TickStreak>
  if (data.schema !== TICKS_SCHEMA || !Number.isInteger(data.violatingTicks))
    throw new Error(`${path} has an unexpected schema; refusing to overwrite it`)
  return data as TickStreak
}

function writeStreak(path: string, streak: TickStreak): void {
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(streak)}\n`)
  renameSync(tmp, path)
}

function classify(
  openBacklog: number,
  admissibleNodeCount: number,
  codingAdmitted: number,
  streak: TickStreak,
  now: string,
): { conservation: WorkConservation; next: TickStreak } {
  const conserving = (reason: Extract<WorkConservation, { kind: 'conserving' }>['reason']) => ({
    conservation: { kind: 'conserving', reason } as const,
    next: { schema: TICKS_SCHEMA, violatingTicks: 0, since: null },
  })
  if (openBacklog === 0) return conserving('no_open_backlog')
  if (admissibleNodeCount === 0) return conserving('no_admissible_node')
  if (codingAdmitted > 0) return conserving('coding_admitted')
  const ticks = streak.violatingTicks + 1
  const since = streak.since ?? now
  const next: TickStreak = { schema: TICKS_SCHEMA, violatingTicks: ticks, since }
  const kind = ticks >= VIOLATION_TICKS ? 'violation' : 'violation_pending'
  return { conservation: { kind, ticks, since }, next }
}

function assessFleet(
  env: NodeJS.ProcessEnv,
  remoteWorkerNames: readonly string[],
  status: SchedulerStatus,
  snapshot: FleetSnapshot,
  sshTimeoutMs: number,
  unenqueuedAgeMs: number,
  explicitRepo: boolean,
) {
  const { git, pool, dag, train, backlog } = snapshot
  if (!git || !pool || !dag || !train || !backlog)
    throw new Error('fleet snapshot is missing required sections')
  if (!validRatio(status.minHeadroom))
    throw new Error('pool scheduler returned an invalid admission floor (minHeadroom)')

  const remoteWorkers = remoteWorkerNames.map((name): RemoteWorker => {
    const node = status.nodes.find(row => row.name === name && !row.local)
    if (!node) throw new Error(`pool scheduler status is missing registered remote node ${name}`)
    if (node.online === false)
      return { name, online: false, offlineReason: node.offlineReason ?? 'unknown' }
    const ratio = node.headroom?.effectiveFreeRatio
    const cpu = node.headroom?.freeCpuRatio
    if (node.online !== true || !validRatio(ratio) || !validRatio(cpu))
      throw new Error(`pool scheduler returned invalid headroom for ${name}`)
    return {
      name,
      online: true,
      headroomPct: pct(ratio),
      // Descriptive only: measured CPU occupancy never decides the verdict.
      cpuOccupancyPct: pct(1 - cpu),
      admissible: ratio >= status.minHeadroom,
    }
  })
  const admissibleNodes = remoteWorkers.flatMap(w => (w.online && w.admissible ? [w.name] : []))
  // Admitted coding work anywhere in the pool (local included): any of it means dispatch is placing work.
  const codingAdmitted = pool.nodes.reduce(
    (n, node) => n + (node.jobKinds['coding-worker'] ?? 0),
    0,
  )
  const openBacklog = backlog.open
  const ticksPath = join(snapshot.stateDir, TICKS_FILE)
  const nowMs = Date.now()
  const now = new Date(nowMs).toISOString()
  const { conservation, next } = classify(
    openBacklog,
    admissibleNodes.length,
    codingAdmitted,
    readStreak(ticksPath),
    now,
  )
  writeStreak(ticksPath, next)

  const branchBase = branchScanBase(env, git.repoDir, train.path, explicitRepo)
  const suggestedAction =
    conservation.kind === 'violation'
      ? '@coordinator should dispatch ready backlog items to the admissible idle nodes.'
      : conservation.kind === 'violation_pending'
        ? '@coordinator should recheck next tick: no coding work is admitted beside open backlog.'
        : '@coordinator should continue hourly monitoring.'
  return {
    verdict: conservation.kind === 'violation' ? 'UNDERUTILIZED' : 'WORK_CONSERVING',
    workConservation: conservation,
    admissionFloorPct: pct(status.minHeadroom),
    remoteWorkers,
    admissibleNodes,
    codingAdmitted,
    openBacklog,
    activeLeases: pool.totals.leases,
    trainDepth: train.depth,
    activeDags: dag.live,
    skippedUpstreamFailed: dag.nodeStatus['skipped-upstream-failed'] ?? 0,
    unenqueuedCleanBranches:
      branchBase.kind === 'available'
        ? unenqueuedCleanBranches(env, git.repoDir, branchBase.sha, train, unenqueuedAgeMs, nowMs)
        : [],
    snapshotErrors:
      branchBase.kind === 'unavailable'
        ? [...snapshot.errors, { section: 'unenqueuedCleanBranches', message: branchBase.message }]
        : snapshot.errors,
    suggestedAction,
    sshTimeoutMs,
    recallSlo: assessRecallSlo(env, snapshot, nowMs),
  }
}

/** The drainer daemon's published PID while it still names a running coord-backlog-drainer (procfs: a reused PID). */
function runningDrainer(stateDir: string) {
  const absent = (why: string) => ({ kind: 'absent', why }) as const
  const path = join(stateDir, DRAINER_PID_FILE)
  if (!existsSync(path)) return absent('no drainer daemon PID file')
  const raw = readFileSync(path, 'utf8').trim()
  if (!/^[1-9]\d*$/.test(raw)) throw new Error(`${path}: invalid PID ${JSON.stringify(raw)}`)
  const pid = Number(raw)
  try {
    process.kill(pid, 0)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ESRCH') return absent(`drainer daemon PID ${pid} is not running`)
    if (code !== 'EPERM') throw err
  }
  const cmdline = `/proc/${pid}/cmdline`
  if (existsSync(cmdline) && !readFileSync(cmdline, 'utf8').includes(basename(DRAINER_SCRIPT)))
    return absent(`PID ${pid} from ${DRAINER_PID_FILE} is not a coord-backlog-drainer`)
  return { kind: 'alive', pid } as const
}

/**
 * One `coord-backlog-drainer --once --json` drain pass, detached so a wave it dispatches outlives this check.
 * Conclusive once the pass dispatched a wave or exited 0; a spawn failure, crash or non-zero exit is inconclusive.
 */
function selfHealDrain(
  env: NodeJS.ProcessEnv,
  stateDir: string,
): Promise<InfraVerdict<'completed' | 'dispatched'>> {
  const events = join(stateDir, SELF_HEAL_EVENTS)
  const out = openSync(events, 'w')
  const err = openSync(join(stateDir, SELF_HEAL_STDERR), 'w')
  const pass = spawn(process.execPath, [DRAINER_SCRIPT, '--once', '--json'], {
    env,
    detached: true,
    stdio: ['ignore', out, err],
  })
  closeSync(out)
  closeSync(err)
  const label = 'coord-backlog-drainer --once'
  return new Promise(resolve => {
    let settled = false
    const settle = (verdict: InfraVerdict<'completed' | 'dispatched'>) => {
      if (settled) return
      settled = true
      watcher.close()
      resolve(verdict)
    }
    // Complete `--json` event lines only (the pass may be mid-write).
    const dispatched = () =>
      readFileSync(events, 'utf8')
        .split('\n')
        .slice(0, -1)
        .some(line => (JSON.parse(line) as { status?: unknown }).status === 'dispatched')
    const watcher = watch(events, () => {
      if (!dispatched()) return
      pass.unref()
      settle(conclusive('dispatched'))
    })
    pass.once('error', e =>
      settle(
        childVerdict<'completed'>({ kind: 'spawn_error', message: e.message }, label, () => null),
      ),
    )
    pass.once('exit', (code, signal) =>
      settle(
        childVerdict(closeExit(code, signal, ''), label, rc => (rc === 0 ? 'completed' : null)),
      ),
    )
  })
}

/** Idle fleet beside open backlog: a live drainer daemon, else (wake contract only) one self-heal drain pass. */
async function drainerHealth(
  env: NodeJS.ProcessEnv,
  conservation: WorkConservation,
  stateDir: string,
  selfHeal: boolean,
): Promise<DrainerHealth> {
  if (conservation.kind === 'conserving') return { kind: 'not_needed' }
  const running = runningDrainer(stateDir)
  if (running.kind === 'alive') return running
  if (!selfHeal) return { kind: 'not_running', why: running.why }
  const log = join(stateDir, SELF_HEAL_EVENTS)
  return foldInfraVerdict(await selfHealDrain(env, stateDir), {
    conclusive: (pass): DrainerHealth => ({ kind: 'self_healed', why: running.why, pass, log }),
    inconclusive: (_fault, detail): DrainerHealth => ({
      kind: 'dead',
      why: running.why,
      detail,
      log,
    }),
  })
}

function formatDrainer(drainer: DrainerHealth): string {
  switch (drainer.kind) {
    case 'not_needed':
      return 'No idle-fleet drain needed.'
    case 'alive':
      return `Drainer daemon PID ${drainer.pid} is draining the idle fleet.`
    case 'not_running':
      return `Drainer daemon not running (${drainer.why}); no self-heal outside the wake contract.`
    case 'self_healed':
      return `Self-healed: ${drainer.why}; one drain pass ${drainer.pass} (events ${drainer.log}).`
    case 'dead':
      return `DRAINER_DEAD: ${drainer.why}; the self-heal drain pass failed (${drainer.detail}; events ${drainer.log}).`
    default:
      return assertNever(drainer)
  }
}

function formatRecallAlarm(alarm: RecallAlarm): string {
  switch (alarm.kind) {
    case 'RECALL_MERGE_STALL':
      return (
        `RECALL_MERGE_STALL (${alarm.outstanding} P0 recall row(s) outstanding, ` +
        `no recall merge for ${alarm.hours}h since ${alarm.stalledSince})`
      )
    case 'CANARY_STALE':
      return alarm.scoredAt === null
        ? `CANARY_STALE (no Canary-10 score recorded; \`main\` head ${alarm.mainHeadAt})`
        : `CANARY_STALE (last Canary-10 score ${alarm.hours}h ago at ${alarm.scoredAt}; \`main\` moved ${alarm.mainHeadAt})`
    default:
      return assertNever(alarm)
  }
}

type Report = ReturnType<typeof assessFleet> &
  AlertRouting & {
    drainer: DrainerHealth
    anomalies: Anomaly[]
  }

/** Per-room alert line: who is alerted now, and which repeats the cooldown suppressed. */
function formatAlerts(report: Report): string {
  if (!report.anomalies.length) return 'No anomaly: no @coordinator wake.'
  const lines = report.alerts.map(a =>
    a.kind === 'alert'
      ? `${a.room === '@coordinator' ? 'Wake' : 'Route to'} ${a.room}: ${a.anomalies.join(', ')}.`
      : `Suppressed for ${a.room} (cooldown_dedup, same anomalies alerted ${a.lastAlertedAtIso}` +
        ` until ${a.cooldownEndsAtIso}): ${a.anomalies.join(', ')}.`,
  )
  if (!report.wakeRooms.includes('@coordinator')) lines.push('No @coordinator wake.')
  return lines.join(' ')
}

function formatMarkdown(report: Report): string {
  const c = report.workConservation
  const slo = report.recallSlo
  const state =
    c.kind === 'conserving'
      ? `work-conserving (${c.reason})`
      : `${c.kind} for ${c.ticks} tick(s) since ${c.since}`
  const occupancy = report.remoteWorkers
    .map(n => (n.online ? `\`${n.name}\` ${n.cpuOccupancyPct}%` : `\`${n.name}\` offline`))
    .join(', ')
  return [
    `**${report.verdict}**: ${state}.`,
    `Open backlog ${report.openBacklog}; ${report.admissibleNodes.length} admissible node(s)`,
    `(admission floor ${report.admissionFloorPct}% headroom); ${report.codingAdmitted} coding job(s) admitted.`,
    `CPU occupancy ${occupancy || 'none'}.`,
    `Merge-train depth ${report.trainDepth}. Active DAGs ${report.activeDags} with`,
    `${report.skippedUpstreamFailed} \`skipped-upstream-failed\` nodes. Active leases ${report.activeLeases}.`,
    report.suggestedAction,
    `Recall-First SLO **${slo.verdict}**:`,
    slo.alarms.length
      ? `${slo.alarms.map(formatRecallAlarm).join('; ')}.`
      : `${slo.outstandingRecall} P0 recall row(s) outstanding; last Canary-10 score ${slo.canaryScoredAt}.`,
    slo.action,
    formatDrainer(report.drainer),
    ...(report.unenqueuedCleanBranches.length
      ? [
          `UNENQUEUED_CLEAN_BRANCHES: ${report.unenqueuedCleanBranches
            .map(b => `\`${b.branch}\` (${b.ageMin} min)`)
            .join(', ')} sit ahead of origin/main with no train ticket and no live dispatcher;` +
            ' @coordinator should enqueue or drop them.',
        ]
      : []),
    ...(report.snapshotErrors.length
      ? [
          `Fleet snapshot section errors: ${report.snapshotErrors.map(e => `${e.section}: ${e.message}`).join('; ')}.`,
        ]
      : []),
    formatAlerts(report),
  ].join(' ')
}

/** `--report-file` (the hourly routine's `~/runs/fleet-saturation/last.md`): Markdown via a temp + rename. */
function writeReportFile(path: string, markdown: string): void {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, `${markdown}\n`)
  renameSync(tmp, path)
}

/** One check tick (the CLI entry below); `argv` excludes the node and script paths. */
export async function main(argv: readonly string[], deps: FleetCheckDeps): Promise<number> {
  const { env, stdout, stderr } = deps
  let options
  let sshTimeoutMs: number
  let snapshotTimeoutMs: number
  let cooldownMs: number
  let reportFile: string | null
  let repoArgs: string[]
  let unenqueuedAgeMs: number
  try {
    options = parseArgs({
      args: [...argv],
      options: {
        json: { type: 'boolean' },
        markdown: { type: 'boolean' },
        'exit-nonzero-on-underutilized': { type: 'boolean' },
        'ssh-timeout-ms': { type: 'string' },
        'snapshot-timeout-ms': { type: 'string' },
        'cooldown-sec': { type: 'string' },
        'no-dedup': { type: 'boolean' },
        'report-file': { type: 'string' },
        repo: { type: 'string' },
        'un-enqueued-age-min': { type: 'string' },
        help: { type: 'boolean', short: 'h' },
      },
    }).values
    if (options.json && options.markdown) throw new Error('choose either --json or --markdown')
    sshTimeoutMs = parseTimeoutMs(
      '--ssh-timeout-ms',
      options['ssh-timeout-ms'],
      DEFAULT_SSH_TIMEOUT_MS,
    )
    snapshotTimeoutMs = parseTimeoutMs(
      '--snapshot-timeout-ms',
      options['snapshot-timeout-ms'],
      DEFAULT_SNAPSHOT_TIMEOUT_MS,
    )
    cooldownMs = parseCooldownMs(options['cooldown-sec'], env.KOVO_SATURATION_COOLDOWN_SEC)
    const report = options['report-file']
    if (report === '') throw new Error('--report-file needs a path')
    reportFile = report === undefined ? null : resolve(report)
    if (options.repo === '') throw new Error('--repo needs a path')
    repoArgs = options.repo === undefined ? [] : ['--repo', resolve(options.repo)]
    const age = options['un-enqueued-age-min']
    if (age !== undefined && (!/^\d+$/.test(age) || !Number.isSafeInteger(Number(age))))
      throw new Error(`--un-enqueued-age-min must be whole minutes (got "${age}")`)
    unenqueuedAgeMs = age === undefined ? DEFAULT_UNENQUEUED_AGE_MS : Number(age) * MINUTE_MS
  } catch (err) {
    stderr.write(`fleet-saturation-check: ${(err as Error).message}\n${USAGE}`)
    return 2
  }
  if (options.help) {
    stdout.write(USAGE)
    return 0
  }

  const sourceTimeoutMs = sshTimeoutMs + SSH_KILL_GRACE_MS + SOURCE_STARTUP_MARGIN_MS
  try {
    // The registry (KOVO_COMPUTE_POOL, then compute-pool.json) is the one source of remote worker names.
    const remoteWorkerNames = loadPoolConfig({ env })
      .filter(node => !node.local)
      .map(node => node.name)
    const [status, snapshot] = await Promise.all([
      readSource<SchedulerStatus>(
        deps.runSource,
        'pool-scheduler.mjs',
        ['status', '--json', '--ssh-timeout-ms', String(sshTimeoutMs)],
        sourceTimeoutMs,
        (code, stdout) => (code === 0 ? (JSON.parse(stdout) as SchedulerStatus) : null),
      ),
      // --no-radar: the check never reads the bottleneck radar (a full scan of recent dispatch + merge logs).
      readSource<FleetSnapshot>(
        deps.runSource,
        'fleet-snapshot.mts',
        ['--json', '--no-radar', ...repoArgs],
        snapshotTimeoutMs,
        parseSnapshot,
        stdout =>
          (JSON.parse(stdout) as FleetSnapshot).errors
            .map(err => `${err.section}: ${err.message}`)
            .join('\n'),
      ),
    ])
    const wakeContract = options['exit-nonzero-on-underutilized'] === true
    const fleet = assessFleet(
      env,
      remoteWorkerNames,
      status,
      snapshot,
      sshTimeoutMs,
      unenqueuedAgeMs,
      repoArgs.length > 0,
    )
    const drainer = await drainerHealth(
      env,
      fleet.workConservation,
      snapshot.stateDir,
      wakeContract,
    )
    const anomalies: Anomaly[] = [
      ...fleet.recallSlo.alarms.map(alarm => alarm.kind),
      ...(drainer.kind === 'dead' ? (['DRAINER_DEAD'] as const) : []),
      ...(fleet.skippedUpstreamFailed > 0 ? (['DAG_BLOCKED'] as const) : []),
      ...(fleet.unenqueuedCleanBranches.length ? (['UNENQUEUED_CLEAN_BRANCHES'] as const) : []),
    ]
    const dedup: AlertDedup = !wakeContract
      ? { kind: 'disabled', reason: 'report_only' }
      : options['no-dedup']
        ? { kind: 'disabled', reason: 'no_dedup_flag' }
        : { kind: 'cooldown', cooldownMs }
    const routing = routeAlerts(anomalies, snapshot.stateDir, dedup, Date.now())
    const report: Report = {
      ...fleet,
      drainer,
      anomalies,
      ...routing,
    }
    const markdown = formatMarkdown(report)
    if (reportFile !== null) writeReportFile(reportFile, markdown)
    stdout.write(`${options.json ? JSON.stringify(report, null, 2) : markdown}\n`)
    // Exit 10 wakes @coordinator only: a Foundry-owned or cooldown-suppressed anomaly never re-wakes it.
    return wakeContract && routing.wakeRooms.includes('@coordinator') ? WAKE_EXIT : 0
  } catch (err) {
    stderr.write(`fleet-saturation-check: ${(err as Error).message}\n`)
    return 1
  }
}

if (import.meta.main) {
  const { env, stdout, stderr } = process
  const runSource = spawnSources(env, stderr)
  process.exitCode = await main(process.argv.slice(2), { env, stdout, stderr, runSource })
}
