#!/usr/bin/env node
/**
 * Merge-train liveness watchdog: one tick per run (a systemd timer runs it), so a frozen train is noticed by the
 * host instead of a chat session.
 *
 *   node scripts/merge-train-liveness.mts [--repo <primary checkout>] [--json]
 *
 * Each tick reads:
 *   - the progress clock: the newest mtime among `<gate state>/merge-logs/merge-batch-*`, the pool tip-plan logs
 *     (`<kovo tmp>/kovo-pool-tip-plan-*` `/plan.log`) and `<queue dir>/main-landings.jsonl`. The train owes progress
 *     only while it has work and a holder, so the idle time is measured from the latest of that clock, the merge-lock
 *     acquisition (`owner.json` `at`) and the oldest live ticket's enqueue (a ticket arriving on a quiet queue, or a
 *     holder that just took the lock, is not idle);
 *   - the queue: `queued` (not operator-held) + `in_flight` tickets of `merge-train-queue.json`;
 *   - the merge lock `<git-common-dir>/kovo-dispatch-merge.lock/owner.json` (a holder on another host, or a dead pid,
 *     is no holder: this host cannot see its process tree);
 *   - the process table (`/proc`, `ps` on macOS) and the parked runs of `merge-train-pressure.mts status`.
 *
 * States: `idle_queue` (no live tickets), `no_holder`, `orphaned_queue`, `progressing`, `stall`, `deadlock`.
 *   TRAIN_ORPHANED  live tickets and no live holder on this host (no lock, or a dead / recycled local owner) on two
 *                   consecutive ticks (one tick is a batch boundary; a holder on another host is never judged). On
 *                   entering the state, one `train_orphaned` row goes to the same `--status` ledger.
 *   TRAIN_STALL     live tickets, a live local holder, idle longer than the registered gate wall budget
 *                   (`MERGE_GATE_HANG_BUDGETS.remoteGateWallMs`; no new constant). On entering the state, one
 *                   `train_stall` row (holder pid, its descendant process tree, idle seconds) goes to
 *                   `<gate state>/dispatch-rejections.jsonl`, the `merge-queue-daemon.mjs --status` ledger.
 *   TRAIN_DEADLOCK  a descendant `kovo-dispatch` of the live holder whose `--stream` is parked: the holder waits on a
 *                   run that only a landing (which needs the holder's lock) would release. The stream is released at
 *                   once through `merge-train-pressure.mts` `release` (fail-safe: it only admits work the train
 *                   already asked for) and a `train_deadlock_released` row is written per release.
 * A stall, deadlock or orphaned queue seen on ESCALATION_TICKS consecutive ticks files one coord-backlog `pull` row per episode (the
 * coord-backlog helpers the orphan-repair escalation uses). The tick record `<gate state>/merge-train-liveness.json`
 * (last tick, state, idle seconds, streak) is what `--status` shows as `merge_train_liveness`.
 *
 * Every read and side effect is a port (`LivenessPorts`), so the tests drive whole ticks hermetically. A failed side
 * effect is printed and exits 1; the record is still written. The ledger row carries pids and script names only
 * (never argv values: prompt paths, model ids).
 */
import { readFileSync, readdirSync, renameSync, statSync, writeFileSync, mkdirSync } from 'node:fs'
import { hostname } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { resolveMergeGateHangBudget } from '../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import { addItem, defaultBacklogPath, mutateBacklog, validateInput } from './lib/coord-backlog.mts'
import { appendDispatchRejection } from './lib/dispatch-rejection-ledger.mts'
import { hostSystem, macWords, readMacCommands } from './lib/host-counters.mts'
import { resolveKovoStatePath, resolveMergeTrainQueueDir } from './lib/kovo-state-dir.mts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { mainLandingPathsIn } from './lib/main-landing-bus.mts'
import { ownerAlive, type BootIdentity } from './lib/boot-safe-lock.mts'
import { DISPATCH_SCRIPT_NAME } from './lib/merge-train-dispatch-owners.mts'
import { heldBranches } from './lib/merge-train-operator.mts'
import { release, status as pressureStatus, type Released } from './lib/merge-train-pressure.mts'
import { queuePath, readQueue } from './lib/merge-train-queue-store.mts'
import { mergeLockDir, readMergeLockOwner, type MergeLockOwner } from './lib/merge-train-stall.mts'
import { readStateRecord, type StateRecordRead } from './lib/state-record-read.mts'

/** Consecutive unhealthy ticks that file the backlog row (the brief's escalation rule; a decision threshold). */
export const ESCALATION_TICKS = 3
const RECORD_FILE = 'merge-train-liveness.json'
const MERGE_BATCH_LOG_PREFIX = 'merge-batch-'
const TIP_PLAN_DIR_PREFIX = 'kovo-pool-tip-plan-'
const STREAM_FLAG = '--stream'
const BACKLOG_FILES = ['scripts/merge-queue-daemon.mjs', 'scripts/merge-train-liveness.mts']

// ---------------------------------------------------------------------------------------------
// ADTs
// ---------------------------------------------------------------------------------------------

export interface ProcRow {
  readonly pid: number
  readonly ppid: number
  readonly argv: readonly string[]
}
export interface LiveTicket {
  readonly branch: string
  readonly enqueuedAtMs: number | null
}
/** One process of the holder's tree as the ledger keeps it: no argv values. */
interface TreeNode {
  readonly pid: number
  readonly ppid: number
  readonly cmd: string
  readonly script: string | null
}
export type LivenessState =
  | { readonly kind: 'idle_queue' }
  | { readonly kind: 'no_holder'; readonly liveTickets: number }
  /** Live tickets with no live holder (no lock, or a dead / recycled local owner) on consecutive ticks. */
  | {
      readonly kind: 'orphaned_queue'
      readonly liveTickets: number
      readonly ownerPid: number | null
    }
  | { readonly kind: 'progressing'; readonly holderPid: number; readonly idleMs: number }
  | {
      readonly kind: 'stall'
      readonly holderPid: number
      readonly idleMs: number
      readonly tree: readonly TreeNode[]
    }
  | {
      readonly kind: 'deadlock'
      readonly holderPid: number
      readonly idleMs: number
      readonly parked: readonly { readonly stream: string; readonly dispatchPid: number }[]
    }
export type LivenessKind = LivenessState['kind']

/** The persisted tick (`--status` `merge_train_liveness`). */
export interface LivenessRecord {
  readonly v: 1
  readonly at: string
  readonly state: LivenessKind
  readonly idleSeconds: number | null
  readonly holderPid: number | null
  /** Consecutive stall/deadlock/orphaned_queue ticks ending at this one (0 when healthy). */
  readonly streak: number
  /** First tick of the current stall/deadlock episode; null when healthy. */
  readonly episodeSince: string | null
  /** Backlog item filed for this episode, if any. */
  readonly backlog: string | null
}

export interface LivenessPorts {
  readonly nowMs: number
  readonly budgetMs: number
  readonly fs: {
    liveTickets(): readonly LiveTicket[]
    progressClockMs(): number | null
    mergeLockOwner(): MergeLockOwner | null
    readRecord(): LivenessRecord | null
    writeRecord(r: LivenessRecord): void
    /** Append one `--status` ledger row; null on success, else the write error. */
    appendLedger(row: object): string | null
  }
  readonly ps: {
    table(): readonly ProcRow[]
    /** Boot-safe owner probe (boot-safe-lock.mts `ownerAlive`): a recycled PID is no live holder. */
    alive(pid: number, owner: BootIdentity | null): boolean
    hostname: string
  }
  readonly pressure: {
    parked(): Promise<readonly string[]>
    release(stream: string): Released
  }
  /** File (or merge into) the episode's coord-backlog row; returns the item id. */
  readonly fileBacklog: (row: { summary: string; ref: string }) => string
  readonly say: (line: string) => void
}

export interface TickResult {
  readonly record: LivenessRecord
  readonly state: LivenessState
  readonly failures: readonly string[]
}

const assertNever = (x: never): never => {
  throw new Error(`unexpected liveness state: ${JSON.stringify(x)}`)
}
const errText = (err: unknown): string => String((err as Error)?.message ?? err)
const iso = (ms: number): string => new Date(ms).toISOString()
const unhealthy = (k: LivenessKind): boolean =>
  k === 'stall' || k === 'deadlock' || k === 'orphaned_queue'

// ---------------------------------------------------------------------------------------------
// Pure decision
// ---------------------------------------------------------------------------------------------

function descendants(root: number, table: readonly ProcRow[]): ProcRow[] {
  const byParent = new Map<number, ProcRow[]>()
  for (const p of table) byParent.set(p.ppid, [...(byParent.get(p.ppid) ?? []), p])
  const out: ProcRow[] = []
  const seen = new Set([root])
  for (const queue = [root]; queue.length > 0;) {
    for (const kid of byParent.get(queue.shift() as number) ?? []) {
      if (seen.has(kid.pid)) continue
      seen.add(kid.pid)
      out.push(kid)
      queue.push(kid.pid)
    }
  }
  return out
}

function streamFlags(argv: readonly string[]): string[] {
  const out: string[] = []
  argv.forEach((a, i) => {
    const next = argv[i + 1]
    if (a === STREAM_FLAG && next !== undefined) out.push(next)
    else if (a.startsWith(`${STREAM_FLAG}=`)) out.push(a.slice(STREAM_FLAG.length + 1))
  })
  return out
}

const treeNode = (p: ProcRow): TreeNode => {
  const script = p.argv.slice(1).find(a => !a.startsWith('-'))
  return {
    pid: p.pid,
    ppid: p.ppid,
    cmd: basename(p.argv[0] ?? '?'),
    script: script ? basename(script) : null,
  }
}

interface DecideInput {
  readonly nowMs: number
  readonly budgetMs: number
  readonly tickets: readonly LiveTicket[]
  readonly clockMs: number | null
  readonly holder: { readonly pid: number; readonly atMs: number | null } | null
  /** The lock names a holder on another host: this host cannot judge it, never an orphaned queue. */
  readonly remoteHolder: boolean
  /** A local lock owner that is not alive (dead or recycled pid); null when no local owner. */
  readonly deadOwnerPid: number | null
  readonly priorKind: LivenessKind | null
  readonly table: readonly ProcRow[]
  readonly parked: ReadonlySet<string>
}

const latest = (ts: readonly (number | null)[]): number | null =>
  ts.reduce<number | null>((m, t) => (t !== null && (m === null || t > m) ? t : m), null)

function decide(i: DecideInput): LivenessState {
  if (!i.holder) {
    if (i.tickets.length === 0) return { kind: 'idle_queue' }
    const liveTickets = i.tickets.length
    // One tick with no holder is a batch boundary; the same on the next tick means nobody will take the lock.
    const orphaned =
      !i.remoteHolder && (i.priorKind === 'no_holder' || i.priorKind === 'orphaned_queue')
    return orphaned
      ? { kind: 'orphaned_queue', liveTickets, ownerPid: i.deadOwnerPid }
      : { kind: 'no_holder', liveTickets }
  }
  const holderPid = i.holder.pid
  const tree = descendants(holderPid, i.table)
  // Idle since the latest of: train progress, the holder taking the lock, the oldest live ticket arriving.
  const enqueued = i.tickets.map(t => t.enqueuedAtMs).filter((t): t is number => t !== null)
  const oldest = enqueued.length > 0 ? Math.min(...enqueued) : null
  const anchor = latest([i.clockMs, i.holder.atMs, oldest])
  const idleMs = anchor === null ? 0 : Math.max(0, i.nowMs - anchor)
  const parked = tree.flatMap(p =>
    p.argv.some(a => a.endsWith(DISPATCH_SCRIPT_NAME))
      ? [...new Set(streamFlags(p.argv))]
          .filter(s => i.parked.has(s))
          .map(stream => ({ stream, dispatchPid: p.pid }))
      : [],
  )
  if (parked.length > 0) return { kind: 'deadlock', holderPid, idleMs, parked }
  if (i.tickets.length === 0) return { kind: 'idle_queue' }
  if (idleMs > i.budgetMs) return { kind: 'stall', holderPid, idleMs, tree: tree.map(treeNode) }
  return { kind: 'progressing', holderPid, idleMs }
}

const holderPidOf = (s: LivenessState): number | null => {
  switch (s.kind) {
    case 'idle_queue':
    case 'no_holder':
    case 'orphaned_queue':
      return null
    case 'progressing':
    case 'stall':
    case 'deadlock':
      return s.holderPid
    default:
      return assertNever(s)
  }
}
const idleMsOf = (s: LivenessState): number | null => {
  switch (s.kind) {
    case 'idle_queue':
    case 'no_holder':
    case 'orphaned_queue':
      return null
    case 'progressing':
    case 'stall':
    case 'deadlock':
      return s.idleMs
    default:
      return assertNever(s)
  }
}

// ---------------------------------------------------------------------------------------------
// Tick
// ---------------------------------------------------------------------------------------------

/** One watchdog tick: read every port, decide, act (release / ledger / backlog), persist the record. */
export async function runLivenessTick(ports: LivenessPorts): Promise<TickResult> {
  const { nowMs, fs, ps, say } = ports
  const at = iso(nowMs)
  const failures: string[] = []
  const fail = (what: string) => {
    failures.push(what)
    say(`MERGE_TRAIN_LIVENESS_ACTION_FAILED ${what}`)
  }
  const prior = fs.readRecord()
  const tickets = fs.liveTickets()
  const owner = fs.mergeLockOwner()
  const local = owner?.pid != null && (owner.host === null || owner.host === ps.hostname)
  const ownerLive = local && owner?.pid != null && ps.alive(owner.pid, owner.identity)
  const holder = ownerLive && owner?.pid != null ? { pid: owner.pid, atMs: owner.atMs } : null
  const parked = holder ? new Set(await ports.pressure.parked()) : new Set<string>()
  const state = decide({
    nowMs,
    budgetMs: ports.budgetMs,
    tickets,
    clockMs: fs.progressClockMs(),
    holder,
    remoteHolder: owner?.pid != null && !local,
    deadOwnerPid: local && !ownerLive ? (owner?.pid ?? null) : null,
    priorKind: prior?.state ?? null,
    table: holder ? ps.table() : [],
    parked,
  })
  const idleMs = idleMsOf(state)
  const idleSeconds = idleMs === null ? null : Math.round(idleMs / 1000)
  const priorUnhealthy = prior !== null && unhealthy(prior.state)
  const ledger = (row: object) => {
    const code = fs.appendLedger({ ts: at, pid: process.pid, ...row })
    if (code !== null) fail(`ledger_write error=${code}`)
  }
  switch (state.kind) {
    case 'idle_queue':
    case 'no_holder':
    case 'progressing':
      break
    case 'orphaned_queue':
      // One row per orphaned episode: the queue holds live tickets and no live process holds the merge lock.
      if (prior?.state !== 'orphaned_queue') {
        const owner =
          state.ownerPid === null ? 'no merge-lock owner' : `owner pid=${state.ownerPid} not alive`
        ledger({
          stream: '-',
          streams: [],
          reason: 'train_orphaned',
          message: `${state.liveTickets} live ticket(s) and no live merge-lock holder on consecutive ticks (${owner})`,
          ownerPid: state.ownerPid,
          liveTickets: state.liveTickets,
        })
        say(`TRAIN_ORPHANED tickets=${state.liveTickets} owner=${state.ownerPid ?? '-'}`)
      }
      break
    case 'stall':
      // One row per stall episode: entering the state, not every tick it persists.
      if (prior?.state !== 'stall') {
        ledger({
          stream: '-',
          streams: [],
          reason: 'train_stall',
          message: `merge train idle ${idleSeconds}s past the ${ports.budgetMs / 1000}s gate wall budget`,
          holderPid: state.holderPid,
          holderTree: state.tree,
          idleSeconds,
        })
        say(`TRAIN_STALL holder=${state.holderPid} idle_s=${idleSeconds} tree=${state.tree.length}`)
      }
      break
    case 'deadlock':
      for (const p of state.parked) {
        let result: string
        try {
          result = ports.pressure.release(p.stream).kind
        } catch (err) {
          result = 'release_failed'
          fail(`release stream=${p.stream} error=${errText(err)}`)
        }
        ledger({
          stream: p.stream,
          streams: [p.stream],
          reason: 'train_deadlock_released',
          message: `merge-lock holder ${state.holderPid} waits on parked dispatch ${p.dispatchPid}; release=${result}`,
          holderPid: state.holderPid,
          dispatchPid: p.dispatchPid,
          release: result,
          idleSeconds,
        })
        say(
          `TRAIN_DEADLOCK_RELEASED stream=${p.stream} holder=${state.holderPid} dispatch=${p.dispatchPid} release=${result}`,
        )
      }
      break
    default:
      assertNever(state)
  }
  const bad = unhealthy(state.kind)
  const streak = bad ? (priorUnhealthy ? prior.streak + 1 : 1) : 0
  const episodeSince = bad ? (priorUnhealthy ? (prior.episodeSince ?? prior.at) : at) : null
  let backlog = bad && priorUnhealthy ? prior.backlog : null
  if (bad && streak >= ESCALATION_TICKS && backlog === null) {
    const holderPid = holderPidOf(state)
    try {
      backlog = ports.fileBacklog({
        summary:
          `Merge train ${state.kind} for ${streak} consecutive liveness ticks since ${episodeSince}: ` +
          (state.kind === 'orphaned_queue'
            ? `${state.liveTickets} live ticket(s), no live merge-lock holder (owner pid=${state.ownerPid ?? '-'})`
            : `merge-lock holder pid=${holderPid} idle=${idleSeconds}s`) +
          ' (merge-train-liveness.mts)',
        ref: `merge-train-liveness:${episodeSince}`,
      })
      say(`MERGE_TRAIN_LIVENESS_ESCALATED state=${state.kind} streak=${streak} backlog=${backlog}`)
    } catch (err) {
      fail(`backlog error=${errText(err)}`)
    }
  }
  const record: LivenessRecord = {
    v: 1,
    at,
    state: state.kind,
    idleSeconds,
    holderPid: holderPidOf(state),
    streak,
    episodeSince,
    backlog,
  }
  fs.writeRecord(record)
  say(livenessLine(record))
  return { record, state, failures }
}

// ---------------------------------------------------------------------------------------------
// --status surface (merge-queue-daemon.mjs)
// ---------------------------------------------------------------------------------------------

const livenessLine = (r: LivenessRecord): string =>
  `MERGE_TRAIN_LIVENESS state=${r.state} idle_s=${r.idleSeconds ?? '-'} streak=${r.streak}` +
  (r.backlog ? ` backlog=${r.backlog}` : '')

const decodeLivenessRecord = (v: unknown): LivenessRecord | null => {
  const r = v as LivenessRecord | null
  return r?.v === 1 && typeof r.at === 'string' && typeof r.state === 'string' ? r : null
}

/**
 * The last tick record under `stateDir` (the gate state dir), through the shared state-record reader. The record has
 * no owner: a tick reads an unreadable one (torn by a host crash) as absent and rewrites it; `--status` reports it.
 */
function readLivenessRecord(stateDir: string): StateRecordRead<LivenessRecord> {
  return readStateRecord(join(stateDir, RECORD_FILE), decodeLivenessRecord)
}

/** The prior tick's record for the next tick: absent or unreadable both start a fresh streak (the tick rewrites it). */
function priorLivenessRecord(stateDir: string, say: (l: string) => void): LivenessRecord | null {
  const read = readLivenessRecord(stateDir)
  switch (read.kind) {
    case 'parsed':
      return read.value
    case 'absent':
      return null
    case 'unreadable':
      say(
        `MERGE_TRAIN_LIVENESS_RECORD_UNREADABLE why=${JSON.stringify(read.why)} (rewritten this tick)`,
      )
      return null
    default:
      return assertNever(read)
  }
}

/** `--status` view of the last tick: never recorded, the record, or why it could not be read. */
export type LivenessStatus =
  | { readonly kind: 'none' }
  | { readonly kind: 'ok'; readonly record: LivenessRecord }
  | { readonly kind: 'unreadable'; readonly error: string }

export function readLivenessStatus(stateDir: string): LivenessStatus {
  let read: StateRecordRead<LivenessRecord>
  try {
    read = readLivenessRecord(stateDir)
  } catch (err) {
    return { kind: 'unreadable', error: errText(err) }
  }
  switch (read.kind) {
    case 'parsed':
      return { kind: 'ok', record: read.value }
    case 'absent':
      return { kind: 'none' }
    case 'unreadable':
      return { kind: 'unreadable', error: `${join(stateDir, RECORD_FILE)}: ${read.why}` }
    default:
      return assertNever(read)
  }
}

/** The `--status` line: last tick, state, idle seconds (and the streak / backlog of an open episode). */
export function livenessStatusLine(s: LivenessStatus): string {
  const head = '  merge_train_liveness:'
  switch (s.kind) {
    case 'none':
      return `${head} - (no tick recorded)`
    case 'unreadable':
      return `${head} UNREADABLE ${s.error}`
    case 'ok': {
      const r = s.record
      const episode = r.streak > 0 ? ` streak=${r.streak} since=${r.episodeSince}` : ''
      const backlog = r.backlog ? ` backlog=${r.backlog}` : ''
      return `${head} last_tick=${r.at} state=${r.state} idle_s=${r.idleSeconds ?? '-'}${episode}${backlog}`
    }
    default:
      return assertNever(s)
  }
}

// ---------------------------------------------------------------------------------------------
// Live ports
// ---------------------------------------------------------------------------------------------

const mtimeMs = (path: string): number | null => {
  const st = statSync(path, { throwIfNoEntry: false })
  return st ? st.mtimeMs : null
}
const listDir = (dir: string): string[] => {
  try {
    return readdirSync(dir)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
}

/** Newest write among the merge-batch logs, the pool tip-plan logs and the landing bus (null: none exist). */
function progressClockMs(env: NodeJS.ProcessEnv): number | null {
  const logs = join(resolveKovoStatePath('gate', env), 'merge-logs')
  const tmp = resolveKovoTmpDir(env)
  const candidates = [
    ...listDir(logs)
      .filter(n => n.startsWith(MERGE_BATCH_LOG_PREFIX))
      .map(n => join(logs, n)),
    ...listDir(tmp)
      .filter(n => n.startsWith(TIP_PLAN_DIR_PREFIX))
      .map(n => join(tmp, n, 'plan.log')),
    mainLandingPathsIn(resolveMergeTrainQueueDir(env)).logPath,
  ]
  return latest(candidates.map(mtimeMs))
}

const PROC_GONE = new Set(['ENOENT', 'ESRCH', 'EACCES', 'EPERM'])
/**
 * `{ pid, ppid, argv }` of every process in `/proc` (one exiting mid-scan is skipped). macOS shows the arguments joined,
 * so there argv holds their words: flags, stream names and script names hold no space.
 */
function readProcTable(procRoot = '/proc'): ProcRow[] {
  if (hostSystem() === 'darwin')
    return [...readMacCommands()].map(([pid, p]) => ({ pid, ppid: p.ppid, argv: macWords(p.args) }))
  const out: ProcRow[] = []
  for (const name of readdirSync(procRoot)) {
    const pid = Number(name)
    if (!Number.isSafeInteger(pid) || pid <= 0) continue
    try {
      const stat = readFileSync(join(procRoot, name, 'stat'), 'utf8')
      const ppid = Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1])
      const argv = readFileSync(join(procRoot, name, 'cmdline'), 'utf8')
        .split('\0')
        .filter(Boolean)
      if (Number.isSafeInteger(ppid)) out.push({ pid, ppid, argv })
    } catch (err) {
      if (!PROC_GONE.has((err as NodeJS.ErrnoException).code ?? '')) throw err
    }
  }
  return out
}

function writeJsonAtomic(file: string, value: unknown): void {
  mkdirSync(resolve(file, '..'), { recursive: true, mode: 0o700 })
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(value)}\n`, { mode: 0o600 })
  renameSync(tmp, file)
}

export function liveLivenessPorts(
  repo: string,
  env: NodeJS.ProcessEnv,
  say: (l: string) => void,
): LivenessPorts {
  const gate = resolveKovoStatePath('gate', env)
  return {
    nowMs: Date.now(),
    budgetMs: resolveMergeGateHangBudget('remoteGateWallMs', env),
    fs: {
      liveTickets: () => {
        const q = readQueue(queuePath(env))
        const held = heldBranches(q)
        return q.entries
          .filter(e => e.state === 'in_flight' || (e.state === 'queued' && !held.has(e.branch)))
          .map(e => {
            const t = Date.parse(e.enqueuedAt ?? '')
            return { branch: e.branch, enqueuedAtMs: Number.isFinite(t) ? t : null }
          })
      },
      progressClockMs: () => progressClockMs(env),
      mergeLockOwner: () => readMergeLockOwner(mergeLockDir(repo)),
      readRecord: () => priorLivenessRecord(gate, say),
      writeRecord: r => writeJsonAtomic(join(gate, RECORD_FILE), r),
      appendLedger: row => appendDispatchRejection(gate, row),
    },
    ps: { table: () => readProcTable(), alive: ownerAlive, hostname: hostname() },
    pressure: {
      parked: async () => (await pressureStatus(env)).parked.map(p => p.stream),
      release: stream => release(stream, env),
    },
    fileBacklog: ({ summary, ref }) => {
      const row = { source: 'merge-train', track: 'infra', priority: 'p1', urgency: 'pull', ref }
      const input = validateInput({ ...row, files: BACKLOG_FILES, summary }, repo)
      return mutateBacklog(defaultBacklogPath(env), items => {
        const out = addItem(items, input, iso(Date.now()))
        return { items: out.items, result: out.item.id }
      })
    },
    say,
  }
}

async function main(argv: readonly string[]): Promise<number> {
  const { values } = parseArgs({
    args: [...argv],
    options: { repo: { type: 'string' }, json: { type: 'boolean', default: false } },
    strict: true,
  })
  const repo = resolve(values.repo ?? process.cwd())
  const say = (l: string) => process.stderr.write(`merge-train-liveness: ${l}\n`)
  const r = await runLivenessTick(liveLivenessPorts(repo, process.env, say))
  if (values.json)
    process.stdout.write(
      `${JSON.stringify({ record: r.record, state: r.state, failures: r.failures })}\n`,
    )
  return r.failures.length > 0 ? 1 : 0
}

if (import.meta.main) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(`merge-train-liveness: ${errText(err)}\n`)
      process.exitCode =
        (err as NodeJS.ErrnoException)?.code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION' ? 2 : 1
    },
  )
}
