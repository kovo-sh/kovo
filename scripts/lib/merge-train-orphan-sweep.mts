/**
 * Merge train: auto-repair orphaned failed branches (single owner).
 *
 * A `failed` queue entry whose status is GATE_FAILED / CONFLICT_DEFERRED, idle for at least one train sweep
 * interval, with NO live owner (no process holding its per-stream repair claim and no live `kovo-dispatch`
 * whose `--stream` or `--dag`/`--batch` job list names the stream) gets exactly one detached repair dispatch
 * per (branch, sha): `kovo-dispatch.mjs --stream <s> --prompt-file <brief> --auto-merge --auto-repair 1`,
 * routed to `--model opus --allow-kernel --kernel-review` when the branch diff touches a kernel-manifest
 * file (or the diff is unknown: fail closed to the kernel lane), else `--model sol --pool local`.
 *
 * Ownership: the sweeper takes the stream's repair claim (proves no live owner and serializes concurrent
 * sweepers), records `orphanRepairAt` / `orphanRepairSha` under the queue lock, then releases the claim
 * BEFORE spawning so the dispatch's own resume claim succeeds. The sha record — not the claim — is what
 * bounds attempts to one per (branch, sha); a live dispatch is visible in the process table thereafter.
 */
import { spawn } from 'node:child_process'
import {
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
  orphanRepairAt?: string
  orphanRepairSha?: string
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
  kernelFilesTouched(changed: string[], kernel: Set<string>): string[]
  loadKernelManifest(repo: string): Set<string>
}

/** Failure statuses an unattended repair dispatch can fix (DROPPED / HELD_DECISION / BLOCKED_KERNEL_REVIEW /
 *  MAIN_RED need a human or the main-red lane). */
export const ORPHAN_REPAIR_STATUSES: readonly string[] = Object.freeze([
  'GATE_FAILED',
  'CONFLICT_DEFERRED',
])
const LOG_TAIL_LINES = 60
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

/** Kernel files touched by `branch` vs main; null when the diff is unavailable. */
function kernelDiff(repo: string, branch: string): string[] | null {
  const changed = kernelReview.branchChangedFiles(repo, branch)
  if (!changed) return null
  return kernelReview.kernelFilesTouched(changed, kernelReview.loadKernelManifest(repo))
}

/** kovo-dispatch argv (after the script path) for one orphan repair. */
export function orphanDispatchArgs(o: {
  stream: string
  promptFile: string
  kernel: boolean
}): string[] {
  const route = o.kernel
    ? ['--model', 'opus', '--allow-kernel', '--kernel-review']
    : ['--model', 'sol', '--pool', 'local']
  const base = ['--stream', o.stream, '--prompt-file', o.promptFile, '--auto-merge']
  return [...base, '--auto-repair', '1', ...route]
}

export interface DispatchLaunch {
  readonly repo: string
  readonly args: readonly string[]
  readonly logFile: string
}

/** Detached `node <repo>/scripts/kovo-dispatch.mjs ...` with output to `logFile`; returns its pid. */
function spawnDetachedDispatch({ repo, args, logFile }: DispatchLaunch): number | undefined {
  const fd = openSync(logFile, 'a')
  try {
    const script = join(repo, 'scripts', DISPATCH_SCRIPT_NAME)
    const child = spawn(process.execPath, [script, ...args], {
      cwd: repo,
      detached: true,
      stdio: ['ignore', fd, fd],
    })
    child.unref()
    return child.pid
  } finally {
    closeSync(fd)
  }
}

/** Test-and-set the (branch, sha) attempt marker under the queue lock; false when no longer eligible. */
function markOrphanRepair(file: string, entry: QueueEntry, at: string): boolean {
  return withQueue(file, q => {
    const e = q.entries.find(x => x.branch === entry.branch)
    if (!e || e.sha !== entry.sha || e.state !== 'failed' || e.orphanRepairSha === e.sha)
      return false
    Object.assign(e, { orphanRepairAt: at, orphanRepairSha: e.sha })
    return true
  })
}

/** Failed entries eligible by status, age and attempt marker (ownership is checked separately). */
export function orphanCandidates(
  queue: Queue,
  { intervalMs, nowMs }: { intervalMs: number; nowMs: number },
): QueueEntry[] {
  return queue.entries.filter(
    e =>
      e.state === 'failed' &&
      ORPHAN_REPAIR_STATUSES.includes(String(e.status)) &&
      e.orphanRepairSha !== e.sha &&
      nowMs - Date.parse(e.updatedAt) >= intervalMs,
  )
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
  readonly pid: number | undefined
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
  const candidates = orphanCandidates(readQueue(file), { intervalMs, nowMs })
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
  for (const entry of candidates) {
    if (live.streams.has(entry.stream)) continue
    const claim = acquireClaim(entry.stream)
    if (!claim) continue
    let job: Omit<OrphanRepairJob, 'pid'>
    try {
      if (!markOrphanRepair(file, entry, new Date(nowMs).toISOString())) continue
      const kernelFiles = diff(entry.branch)
      const kernel = kernelFiles === null || kernelFiles.length > 0
      mkdirSync(dir, { recursive: true })
      const promptFile = resolve(dir, `${entry.stream}-${entry.sha.slice(0, 12)}.md`)
      const brief = buildOrphanRepairBrief(entry, {
        tail: logTail(entry.logPath),
        kernelFiles: kernelFiles ?? [],
      })
      writeFileSync(promptFile, brief)
      const args = orphanDispatchArgs({ stream: entry.stream, promptFile, kernel })
      job = { stream: entry.stream, branch: entry.branch, sha: entry.sha, kernel, args, promptFile }
    } finally {
      claim.release() // before spawn: the dispatch takes the claim itself
    }
    const pid = launch({ repo, args: job.args, logFile: join(dir, `${entry.stream}.log`) })
    out.push({ ...job, pid })
    say(
      `merge-train: ORPHAN_REPAIR stream=${job.stream} branch=${job.branch} sha=${job.sha.slice(0, 12)} ` +
        `status=${entry.status} route=${routeLabel(job)} pid=${pid}`,
    )
  }
  return out
}

const routeLabel = (job: { kernel: boolean }) => (job.kernel ? 'opus+kernel' : 'sol/local')
