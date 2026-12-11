/**
 * Merge train: auto-repair orphaned failed branches (single owner).
 *
 * A `failed` queue entry whose status is GATE_FAILED / CONFLICT_DEFERRED, idle for at least one train sweep
 * interval, with NO live owner (no process holding its per-stream repair claim and no live `kovo-dispatch`
 * whose `--stream` or `--dag`/`--batch` job list names the stream) gets exactly one detached repair dispatch
 * per branch: `kovo-dispatch.mjs --dag <one-node manifest> --auto-merge --auto-repair 1`. The node keeps
 * the ticket's recorded landing `lease` (globs + allowLedgers), so the repair lands through the same pre-landing
 * lease gate and post-run lease audit as the original DAG node; a ticket enqueued before leases were recorded
 * (no `lease` field) is never repaired unattended (ORPHAN_REPAIR_DEFERRED). The node runs `model: opus,
 * allowKernel` with `--kernel-review` when the branch diff touches a kernel-manifest file (or the diff is
 * unknown: fail closed to the kernel lane), else `model: sol` with `--pool local`.
 *
 * Ownership: the sweeper takes the stream's repair claim (proves no live owner and serializes concurrent
 * sweepers), records a `orphanRepairPendingSha` / `orphanRepairPendingAt` marker under the queue lock, then
 * releases the claim BEFORE spawning so the dispatch's own resume claim succeeds. Only a confirmed spawn (a
 * child pid) promotes the marker to `orphanRepairAt` / `orphanRepairSha` — the record that bounds attempts to
 * one per branch across shas (a repair always pushes new shas, so a per-sha bound re-dispatched an unfixable
 * branch forever); a live dispatch is visible in the process table thereafter. The budget resets when the
 * ticket lands (the sweep clears a landed entry's markers) or is removed from the queue. A spent branch that
 * fails again at a new sha is surfaced once per sha: `ORPHAN_REPAIR_EXHAUSTED branch=… sha=…` plus a ledger
 * record (`orphanRepairExhaustedSha` dedupes it), and is never re-dispatched unattended. Any failure between the
 * marker and the spawn (kernel diff, manifest read, brief write, spawn) clears the pending marker, prints
 * `ORPHAN_REPAIR_FAILED branch=… reason=…` and appends that record to `<state>/dispatch-rejections.jsonl`
 * (the `merge-queue-daemon.mjs --status` silent-failure ledger), so the next sweep retries. A pending marker
 * left by a sweeper that died mid-attempt goes stale after one sweep interval and is retried too.
 */
import { spawn } from 'node:child_process'
import {
  appendFileSync,
  closeSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  writeFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { acquireRepairClaim, type RepairClaim } from './kovo-dispatch-repair-claim.mts'
import { repairFailureFingerprint } from './kovo-dispatch-repair-brief.mts'
import { dispatchStreamOf, streamKeyOf } from './merge-train-stream-key.mts'
import { resolveStateDir } from './post-merge-review-ledger.mts'

type Env = Record<string, string | undefined>
type Say = (line: string) => void

/** One merge-train queue entry (the fields this sweep reads / writes). */
export interface QueueEntry {
  branch: string
  sha: string
  stream: string
  state: string
  status: string | null
  reason: string
  logPath: string | null
  updatedAt: string
  failedMainSha?: string | null
  failure?: { readonly summary?: string } | null
  /** Landing lease recorded at enqueue (null = unleased); absent on tickets enqueued before leases were recorded. */
  lease?: TicketLease | null
  orphanRepairAt?: string
  orphanRepairSha?: string
  orphanRepairPendingAt?: string
  orphanRepairPendingSha?: string
  /** Newest failing sha already surfaced as ORPHAN_REPAIR_EXHAUSTED (the branch's repair budget was spent). */
  orphanRepairExhaustedSha?: string
}
/** merge-train-queue `ticketLease`: a leased DAG node's globs + effective ledger exemption. */
export interface TicketLease {
  readonly globs: readonly string[]
  readonly allowLedgers: boolean
}
interface Queue {
  entries: QueueEntry[]
}
export interface ProcessRow {
  readonly pid: number
  readonly argv: readonly string[]
  readonly cwd: string
}

const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { queuePath, queueStateDir, readQueue, withQueue } = (await import(
  sibling('./merge-train-queue.mjs')
)) as {
  queuePath(env: Env): string
  queueStateDir(env: Env): string
  readQueue(file: string): Queue
  withQueue<T>(file: string, mutate: (q: Queue) => T): T
}
const { readDispatchManifest } = (await import(sibling('./dispatch-title-why.mjs'))) as {
  readDispatchManifest(
    file: string,
    o: { cwd: string; readFile: (p: string) => string; UsageError: ErrorConstructor },
  ): { list: unknown }
}
const kernelReview = (await import(sibling('./kovo-dispatch-kernel-review.mjs'))) as {
  branchChangedFiles(repo: string, branch: string): string[] | null
  kernelLaneFilesTouched(changed: string[], kernel: Set<string>): string[]
  loadKernelManifest(repo: string): Set<string>
}

/** Failure statuses an unattended repair dispatch can fix (DROPPED / HELD_DECISION / BLOCKED_KERNEL_REVIEW /
 *  MAIN_RED need a human or the main-red lane). */
export const ORPHAN_REPAIR_STATUSES: readonly string[] = Object.freeze([
  'GATE_FAILED',
  'CONFLICT_DEFERRED',
])
const LOG_TAIL_LINES = 60
/** `DISPATCH_REJECTIONS_FILE` of merge-queue-silent-failures.mts (that module imports this one: no import back). */
const FAILURE_LEDGER_FILE = 'dispatch-rejections.jsonl'
const DISPATCH_SCRIPT_NAME = 'kovo-dispatch.mjs'
const PROC_GONE = new Set(['ENOENT', 'ESRCH', 'EACCES', 'EPERM'])
const errCode = (err: unknown) => (err as NodeJS.ErrnoException).code ?? ''
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

/** Live `kovo-dispatch` processes as `{ pid, argv, cwd }` from /proc (one exiting mid-scan is skipped). */
export function readProcessTable(procRoot = '/proc'): ProcessRow[] {
  const out: ProcessRow[] = []
  for (const name of readdirSync(procRoot)) {
    if (!/^\d+$/.test(name)) continue
    try {
      const argv = readFileSync(join(procRoot, name, 'cmdline'), 'utf8')
        .split('\0')
        .filter(Boolean)
      if (!argv.some(a => a.endsWith(DISPATCH_SCRIPT_NAME))) continue
      out.push({ pid: Number(name), argv, cwd: readlinkSync(join(procRoot, name, 'cwd')) })
    } catch (err) {
      if (!PROC_GONE.has(errCode(err))) throw err
    }
  }
  return out
}

function flagValues(argv: readonly string[], names: readonly string[]): string[] {
  const vals: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    for (const n of names) {
      if (a === n && i + 1 < argv.length) vals.push(argv[i + 1])
      else if (a.startsWith(`${n}=`)) vals.push(a.slice(n.length + 1))
    }
  }
  return vals
}

function manifestStreams(file: string, cwd: string): string[] {
  const { list } = readDispatchManifest(file, {
    cwd,
    readFile: f => readFileSync(f, 'utf8'),
    UsageError: Error,
  })
  if (!Array.isArray(list)) throw new Error('job list is not an array')
  return list.flatMap(j => {
    const s: unknown = j && typeof j === 'object' ? (j as { stream?: unknown }).stream : undefined
    return typeof s === 'string' ? [s] : []
  })
}

/**
 * Streams owned by live `kovo-dispatch` processes. A DAG manifest that cannot be read makes its dispatcher an
 * `unknown` owner (fail closed: the sweep then dispatches nothing).
 */
export function liveDispatchStreams(table: readonly ProcessRow[], self = process.pid) {
  const streams = new Set<string>()
  const unknown: { pid: number; error: string }[] = []
  for (const p of table) {
    if (p.pid === self) continue
    const at = p.argv.findIndex(a => a.endsWith(DISPATCH_SCRIPT_NAME))
    if (at < 0) continue
    const args = p.argv.slice(at + 1)
    for (const s of flagValues(args, ['--stream'])) streams.add(s)
    for (const file of flagValues(args, ['--dag', '--batch'])) {
      try {
        for (const s of manifestStreams(file, p.cwd)) streams.add(s)
      } catch (err) {
        unknown.push({ pid: p.pid, error: errText(err) })
      }
    }
  }
  return { streams, unknown }
}

function logTail(logPath: string | null): string {
  if (!logPath) return ''
  try {
    return readFileSync(logPath, 'utf8').split('\n').slice(-LOG_TAIL_LINES).join('\n').trim()
  } catch (err) {
    return `(merge log unreadable: ${errCode(err) || errText(err)})`
  }
}

/** Repair brief for one orphaned failure record (status, reason, failing tests, conflict files, log tail). */
export function buildOrphanRepairBrief(
  entry: QueueEntry,
  { tail, kernelFiles }: { tail: string; kernelFiles: readonly string[] },
): string {
  const summary = entry.failure?.summary || entry.reason || ''
  const fp = repairFailureFingerprint({
    detail: entry.status,
    merge: { line: summary, summary: tail },
  })
  const list = (label: string, xs: readonly string[]) =>
    xs.length ? [`${label}:`, ...xs.map(x => `- ${x}`), ''] : []
  return [
    `# Orphan auto-repair: ${entry.branch} (stream ${entry.stream}) @ ${entry.sha}`,
    '',
    `The merge train marked this branch \`${entry.status}\` and no live dispatcher owns the stream.`,
    `Reason: ${summary || '(none recorded)'}`,
    `Failed on main: ${entry.failedMainSha || '(unknown)'}; merge log: ${entry.logPath || '(none)'}`,
    '',
    ...list('Failing checks', fp.checks),
    ...list('Failing tests', fp.tests),
    ...list('Conflict files', fp.conflicts),
    ...list('Kernel files in diff (R3-05 lane)', kernelFiles),
    'Merge log tail:',
    '```',
    tail || '(no log captured)',
    '```',
    '',
    `Merge \`main\` into ${entry.branch}, fix ONLY what this failure needs (keep the stream's intent and`,
    'file lease), re-run the targeted checks locally, then commit. Do not push or merge.',
  ].join('\n')
}

/** Kernel-lane paths touched by `branch` vs main (manifest entries ∪ `src/server/kernel/**` ∪ the manifest);
 *  null when the diff is unavailable. */
export function kernelDiff(repo: string, branch: string): string[] | null {
  const changed = kernelReview.branchChangedFiles(repo, branch)
  if (!changed) return null
  return kernelReview.kernelLaneFilesTouched(changed, kernelReview.loadKernelManifest(repo))
}

/** The repair's one-node `--dag` job list: the brief, the kernel-lane route and the ticket's landing lease. */
export function orphanDispatchManifest(o: {
  stream: string
  promptFile: string
  kernel: boolean
  lease: TicketLease | null
}) {
  const route = o.kernel ? { model: 'opus', allowKernel: true } : { model: 'sol' }
  const lease = o.lease ? { lease: [...o.lease.globs], allowLedgers: o.lease.allowLedgers } : {}
  return { jobs: [{ stream: o.stream, promptFile: o.promptFile, ...route, ...lease }] }
}

/** kovo-dispatch argv (after the script path) for one orphan repair's `manifestFile`. */
export function orphanDispatchArgs(o: { manifestFile: string; kernel: boolean }): string[] {
  const route = o.kernel ? ['--kernel-review'] : ['--pool', 'local']
  return ['--dag', o.manifestFile, '--auto-merge', '--auto-repair', '1', ...route]
}

/** The ticket's recorded lease; a malformed record throws (the attempt fails loudly, never runs unleased). */
function recordedLease(entry: QueueEntry): TicketLease | null {
  const l = entry.lease
  if (l === null) return null
  const globsOk =
    Array.isArray(l?.globs) && l.globs.length > 0 && l.globs.every(g => typeof g === 'string' && g)
  if (!globsOk || typeof l?.allowLedgers !== 'boolean')
    throw new Error(`malformed ticket lease ${JSON.stringify(l)}`)
  return l
}

export interface DispatchLaunch {
  readonly repo: string
  readonly args: readonly string[]
  readonly logFile: string
  readonly say: Say
}

/** Detached `node <repo>/scripts/kovo-dispatch.mjs ...` with output to `logFile`; returns its pid. */
function spawnDetachedDispatch({ repo, args, logFile, say }: DispatchLaunch): number | undefined {
  const fd = openSync(logFile, 'a')
  try {
    const script = join(repo, 'scripts', DISPATCH_SCRIPT_NAME)
    const child = spawn(process.execPath, [script, ...args], {
      cwd: repo,
      detached: true,
      stdio: ['ignore', fd, fd],
    })
    // A failed exec surfaces asynchronously as 'error' (pid undefined, already recorded as a failed attempt).
    child.once('error', err => say(`merge-train: ORPHAN_REPAIR_SPAWN_ERROR ${errText(err)}`))
    child.unref()
    return child.pid
  } finally {
    closeSync(fd)
  }
}

const pendingFresh = (e: QueueEntry, nowMs: number, intervalMs: number) =>
  e.orphanRepairPendingSha === e.sha &&
  nowMs - Date.parse(e.orphanRepairPendingAt ?? '') < intervalMs

/** Test-and-set the (branch, sha) pending marker under the queue lock; false when no longer eligible. */
function markOrphanRepairPending(
  file: string,
  entry: QueueEntry,
  { nowMs, intervalMs }: { nowMs: number; intervalMs: number },
): boolean {
  return withQueue(file, q => {
    const e = q.entries.find(x => x.branch === entry.branch)
    if (!e || e.sha !== entry.sha || e.state !== 'failed' || repairBudgetSpent(e)) return false
    if (pendingFresh(e, nowMs, intervalMs)) return false
    Object.assign(e, {
      orphanRepairPendingAt: new Date(nowMs).toISOString(),
      orphanRepairPendingSha: e.sha,
    })
    return true
  })
}

/** Promote (spawned) or clear (failed) this sweep's pending marker; a newer sha's state is never touched. */
function settleOrphanRepair(file: string, entry: QueueEntry, spawnedAt: string | null): void {
  withQueue(file, q => {
    const e = q.entries.find(x => x.branch === entry.branch)
    if (!e || e.orphanRepairPendingSha !== entry.sha) return
    delete e.orphanRepairPendingAt
    delete e.orphanRepairPendingSha
    if (spawnedAt !== null && e.sha === entry.sha)
      Object.assign(e, { orphanRepairAt: spawnedAt, orphanRepairSha: e.sha })
  })
}

/** Append one ORPHAN_REPAIR_FAILED record to the --status silent-failure ledger (a write failure is printed). */
function recordOrphanRepairFailure(env: Env, rec: Record<string, unknown>, say: Say): void {
  const dir = resolveStateDir(env as NodeJS.ProcessEnv)
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    appendFileSync(join(dir, FAILURE_LEDGER_FILE), `${JSON.stringify(rec)}\n`, { mode: 0o600 })
  } catch (err) {
    say(
      `merge-train: ORPHAN_REPAIR_LEDGER_WRITE_FAILED dir=${dir} error=${errCode(err) || errText(err)}`,
    )
  }
}

/** The branch's one unattended repair was dispatched (at any sha) and the ticket has not landed since. */
const repairBudgetSpent = (e: QueueEntry) => e.orphanRepairSha !== undefined
const REPAIR_MARKERS = [
  'orphanRepairAt',
  'orphanRepairSha',
  'orphanRepairPendingAt',
  'orphanRepairPendingSha',
  'orphanRepairExhaustedSha',
] as const
const hasRepairMarker = (e: QueueEntry) => REPAIR_MARKERS.some(k => e[k] !== undefined)
/** An idle failed orphan in a repairable status (the budget is checked by the callers). */
const idleRepairableFailure = (e: QueueEntry, nowMs: number, intervalMs: number) =>
  e.state === 'failed' &&
  ORPHAN_REPAIR_STATUSES.includes(String(e.status)) &&
  nowMs - Date.parse(e.updatedAt) >= intervalMs

/** Failed entries eligible by status, age and per-branch repair budget (ownership is checked separately). */
export function orphanCandidates(
  queue: Queue,
  { intervalMs, nowMs }: { intervalMs: number; nowMs: number },
): QueueEntry[] {
  return queue.entries.filter(
    e =>
      idleRepairableFailure(e, nowMs, intervalMs) &&
      !repairBudgetSpent(e) &&
      !pendingFresh(e, nowMs, intervalMs),
  )
}

/** Spent-budget orphans failing at a sha not yet surfaced as ORPHAN_REPAIR_EXHAUSTED. */
function exhaustedOrphans(queue: Queue, nowMs: number, intervalMs: number): QueueEntry[] {
  return queue.entries.filter(
    e =>
      idleRepairableFailure(e, nowMs, intervalMs) &&
      repairBudgetSpent(e) &&
      e.orphanRepairSha !== e.sha &&
      e.orphanRepairExhaustedSha !== e.sha,
  )
}

/** A landed ticket earns a fresh repair budget: clear its markers (no write when none are set). */
function resetLandedRepairBudgets(file: string, queue: Queue): void {
  if (!queue.entries.some(e => e.state === 'landed' && hasRepairMarker(e))) return
  withQueue(file, q => {
    for (const e of q.entries) if (e.state === 'landed') for (const k of REPAIR_MARKERS) delete e[k]
  })
}

/** Surface each spent-budget orphan once per failing sha (print + --status ledger) instead of re-dispatching. */
function surfaceExhaustedOrphans(
  file: string,
  env: Env,
  { nowMs, intervalMs, say }: { nowMs: number; intervalMs: number; say: Say },
): void {
  const fresh = withQueue(file, q =>
    exhaustedOrphans(q, nowMs, intervalMs).map(e => {
      e.orphanRepairExhaustedSha = e.sha
      return { ...e }
    }),
  )
  for (const e of fresh) {
    const stream = streamKeyOf(e.stream || e.branch)
    const message =
      `orphan auto-repair budget spent (repair dispatched at ${String(e.orphanRepairSha).slice(0, 12)}); ` +
      `${e.status} again at ${e.sha.slice(0, 12)} — needs an owner`
    say(
      `merge-train: ORPHAN_REPAIR_EXHAUSTED branch=${e.branch} sha=${e.sha.slice(0, 12)} status=${e.status}`,
    )
    recordOrphanRepairFailure(
      env,
      {
        ts: new Date(nowMs).toISOString(),
        stream,
        streams: [stream],
        reason: 'ORPHAN_REPAIR_EXHAUSTED',
        message,
        branch: e.branch,
        sha: e.sha,
        pid: process.pid,
      },
      say,
    )
  }
}

export interface OrphanSweepDeps {
  readonly repo: string
  readonly intervalMs: number
  readonly env?: Env
  readonly file?: string
  readonly now?: () => number
  readonly say?: Say
  readonly processTable?: () => readonly ProcessRow[]
  readonly acquireClaim?: (stream: string) => Pick<RepairClaim, 'release'> | null
  readonly kernelDiff?: (branch: string) => string[] | null
  readonly spawnDispatch?: (launch: DispatchLaunch) => number | undefined
}
export interface OrphanRepairJob {
  readonly stream: string
  readonly branch: string
  readonly sha: string
  readonly kernel: boolean
  readonly args: readonly string[]
  readonly promptFile: string
  readonly pid: number
}

/** One sweep: dispatch a repair for every unowned orphan (injectable deps for tests). */
export function sweepOrphanRepairs(deps: OrphanSweepDeps): OrphanRepairJob[] {
  const { repo, intervalMs, env = process.env, file = queuePath(env) } = deps
  if (!Number.isFinite(intervalMs) || intervalMs < 0)
    throw new Error(
      `sweepOrphanRepairs: intervalMs must be a non-negative number (got ${intervalMs})`,
    )
  const say = deps.say ?? ((line: string) => process.stderr.write(`${line}\n`))
  const nowMs = (deps.now ?? Date.now)()
  const queue = readQueue(file)
  resetLandedRepairBudgets(file, queue)
  if (exhaustedOrphans(queue, nowMs, intervalMs).length)
    surfaceExhaustedOrphans(file, env, { nowMs, intervalMs, say })
  const candidates = orphanCandidates(queue, { intervalMs, nowMs })
  if (candidates.length === 0) return []
  const live = liveDispatchStreams((deps.processTable ?? readProcessTable)())
  if (live.unknown.length) {
    const who = live.unknown.map(u => `${u.pid}(${u.error})`).join(',')
    say(`merge-train: ORPHAN_REPAIR_DEFERRED unreadable dispatcher manifest(s): ${who}`)
    return []
  }
  const acquireClaim = deps.acquireClaim ?? ((s: string) => acquireRepairClaim(s, { env, say }))
  const diff = deps.kernelDiff ?? ((branch: string) => kernelDiff(repo, branch))
  const launch = deps.spawnDispatch ?? spawnDetachedDispatch
  const dir = join(queueStateDir(env), 'orphan-repairs')
  const out: OrphanRepairJob[] = []
  for (const stored of candidates) {
    const entry = { ...stored, stream: streamKeyOf(stored.stream || stored.branch) } // legacy `agents/<x>` keys
    if (live.streams.has(entry.stream)) continue
    if (entry.lease === undefined) {
      say(
        `merge-train: ORPHAN_REPAIR_DEFERRED branch=${entry.branch} reason=lease_unrecorded (re-enqueue to repair)`,
      )
      continue
    }
    const claim = acquireClaim(entry.stream)
    if (!claim) continue
    let marked = false
    try {
      let job: Omit<OrphanRepairJob, 'pid'>
      try {
        marked = markOrphanRepairPending(file, entry, { nowMs, intervalMs })
        if (!marked) continue
        job = prepareJob(entry, dir, diff(entry.branch))
      } finally {
        claim.release() // before spawn: the dispatch takes the claim itself
      }
      out.push({ ...job, pid: spawnJob(entry, job) })
    } catch (err) {
      if (!marked) throw err // queue lock / claim failure: nothing pending, the caller logs ORPHAN_SWEEP_FAILED
      failed(entry, err)
    }
  }
  return out

  function spawnJob(entry: QueueEntry, job: Omit<OrphanRepairJob, 'pid'>): number {
    const pid = launch({ repo, args: job.args, logFile: join(dir, `${job.stream}.log`), say })
    if (typeof pid !== 'number') throw new Error('dispatch spawn returned no pid')
    settleOrphanRepair(file, entry, new Date(nowMs).toISOString())
    say(
      `merge-train: ORPHAN_REPAIR stream=${job.stream} branch=${job.branch} sha=${job.sha.slice(0, 12)} ` +
        `status=${entry.status} route=${routeLabel(job)} pid=${pid}`,
    )
    return pid
  }

  function failed(entry: QueueEntry, err: unknown): void {
    const reason = errText(err)
    say(`merge-train: ORPHAN_REPAIR_FAILED branch=${entry.branch} reason=${JSON.stringify(reason)}`)
    const at = new Date(nowMs).toISOString()
    recordOrphanRepairFailure(
      env,
      {
        ts: at,
        stream: entry.stream,
        streams: [entry.stream],
        reason: 'ORPHAN_REPAIR_FAILED',
        message: reason,
        branch: entry.branch,
        sha: entry.sha,
        pid: process.pid,
      },
      say,
    )
    settleOrphanRepair(file, entry, null) // next sweep retries this (branch, sha)
  }
}

/** Brief + argv for one marked orphan (kernel diff unknown => kernel lane). */
function prepareJob(
  entry: QueueEntry,
  dir: string,
  kernelFiles: string[] | null,
): Omit<OrphanRepairJob, 'pid'> {
  // A ticket kovo-dispatch would reject (or repair on another branch) fails loudly here, never as a doomed spawn.
  const target = dispatchStreamOf(entry)
  if (!target.ok) throw new Error(`undispatchable orphan: ${target.reason}`)
  const lease = recordedLease(entry)
  const kernel = kernelFiles === null || kernelFiles.length > 0
  mkdirSync(dir, { recursive: true })
  const fileStem = target.stream
  const promptFile = resolve(dir, `${fileStem}-${entry.sha.slice(0, 12)}.md`)
  const brief = buildOrphanRepairBrief(entry, {
    tail: logTail(entry.logPath),
    kernelFiles: kernelFiles ?? [],
  })
  writeFileSync(promptFile, brief)
  const manifestFile = resolve(dir, `${fileStem}-${entry.sha.slice(0, 12)}.dag.json`)
  const manifest = orphanDispatchManifest({ stream: target.stream, promptFile, kernel, lease })
  writeFileSync(manifestFile, `${JSON.stringify(manifest, null, 2)}\n`)
  const args = orphanDispatchArgs({ manifestFile, kernel })
  return { stream: target.stream, branch: entry.branch, sha: entry.sha, kernel, args, promptFile }
}

const routeLabel = (job: { kernel: boolean }) => (job.kernel ? 'opus+kernel' : 'sol/local')
