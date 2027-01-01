#!/usr/bin/env node
// @coord-callable: fail-closed GC of idle worktrees / merged agents/* branches + telemetry log rotation and retention
/**
 * kovo-housekeeping — the ONE periodic host cleanup (kovo-dispatch triggers `--apply` detached every 6h through
 * lib/housekeeping-throttle.mts; operators run it directly):
 *
 *   node scripts/kovo-housekeeping.mts [--dry-run | --apply] [--json] [--repo <any checkout of the repo>]
 *        [--worktrees-dir <dir>] [--prune-stale-unmerged] [--rotate-bytes <n>] [--log-max-age-days <d>]
 *
 * Default is `--dry-run` (plan only). `--apply` takes `<state>/housekeeping.lock` (flock, non-blocking: a second run
 * reports `lock-busy` and exits 0). `--repo` defaults to the cwd's checkout (normalized to its primary checkout);
 * the worktrees root is `--worktrees-dir`, else kovo-dispatch's rule (`$KOVO_WORKTREES_DIR`, else `worktrees/` beside
 * the primary checkout); state comes from the canonical resolvers (KOVO_STATE_DIR, KOVO_GATE_STATE_DIR,
 * KOVO_DISPATCH_LOG_DIR).
 *
 * Live holders (any unreadable source keeps EVERY worktree and branch, with the exact error in the report):
 *   worker-registry.json rows (fleet-gc), unsettled merge-train-queue.json tickets (not landed / superseded /
 *   dropped), `dispatch-jobs/<stream>.json` records still `running` or whose dispatcher pid is alive (an unreadable
 *   record holds only its own stream's branch, and nothing once the dispatcher it names is dead), and every
 *   node stream / afterBranch of a `dag-runs/<run>/meta.json` whose runner pid is alive; plus a scan of the live processes
 *   (`/proc`; `ps` and `lsof` on macOS).
 *
 * Sections:
 *   worktrees  fleet-gc.mts `runWorktreeGc` (the one worktree GC) with a 24h idle floor and the holders above: only
 *              a clean, unlocked, idle worktree under the worktrees root is removed, and only when no commit is
 *              lost: its HEAD is merged into origin/main (rule `merged`), or it is unmerged, idle >= 72h and HEAD is
 *              exactly the tip of its checked-out local branch (rule `idle-on-branch`). A detached unmerged one is
 *              always kept. Re-verified right before `git worktree remove`, then `git worktree prune`; removing a
 *              worktree never deletes its branch, and the report names the rule of every removal.
 *   branches   local `agents/*` branches merged into origin/main, idle >= 24h (max of tip commit time and the ref's
 *              newest reflog entry), not checked out in any worktree, not a held branch, not named by any holder
 *              or live process argv. `--prune-stale-unmerged` also takes unmerged ones idle >= 7d. `--apply`
 *              re-plans, then deletes by compare-and-swap (`git update-ref -d <ref> <planned sha>`); every
 *              deleted sha is reported, so a branch is recoverable with `git branch <name> <sha>`.
 *   rotation   `<gate>/dispatch-rejections.jsonl` over `--rotate-bytes` (default 25 MiB) rotates by rename keeping 2
 *              archives (lib/jsonl-rotation.mts: zero torn lines; its reader also reads `.1`). Other oversized
 *              `*.jsonl` under the state / gate dirs are REPORTED only: they are correctness ledgers (landing bus,
 *              review / flake ledgers) whose readers would fail open on a rotation.
 *   logs       regular files under `<gate>/merge-logs` and the worker-logs dir older than `--log-max-age-days`
 *              (default 14) are deleted (symlinks are never followed).
 *
 * Exit: 0 ok (or lock busy), 1 a probe / removal failed (surfaced in the report), 2 usage error.
 */
import { lstatSync, readdirSync, realpathSync, existsSync, unlinkSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  type GcAction,
  type ProcessScan,
  type RunResult,
  type Runner,
  type WorktreeSection,
  isHeldBranch,
  parseWorktreePorcelain,
  readLiveRegistry,
  runWorktreeGc,
  scanProcesses,
  spawnRunner,
} from './fleet-gc.mts'
import { workerLogsDir } from './lib/housekeeping-throttle.mts'
import { type JsonlRotation, rotateJsonl } from './lib/jsonl-rotation.mts'
import { DISPATCH_REJECTIONS_FILE } from './lib/dispatch-rejection-ledger.mts'
import { type BootIdentity, ownerAlive, parseBootIdentity } from './lib/boot-safe-lock.mts'
import { readDagRuns } from './lib/dag-run-dir-reap.mts'
import { assertNever } from './lib/merge-infra-verdict.mts'
import { judgeUnreadableOwner, readStateRecord, recordOwnerLive } from './lib/state-record-read.mts'
import {
  resolveKovoStateDir,
  resolveKovoStatePath,
  resolveMergeTrainQueueDir,
} from './lib/kovo-state-dir.mts'
import { acquireQueueLock, readQueue } from './lib/merge-train-queue-store.mts'
import { STREAM_BRANCH_PREFIX, streamKeyOf } from './lib/merge-train-stream-key.mts'

type Env = Record<string, string | undefined>

const HOUR_MS = 3_600_000
const DAY_MS = 24 * HOUR_MS
const IDLE_FLOOR_MS = DAY_MS
const STALE_UNMERGED_MS = 7 * DAY_MS
const ROTATE_BYTES_DEFAULT = 25 * 1024 * 1024
const ROTATE_KEEP = 2
/** Log retention window (operator-approved policy, `--log-max-age-days` overrides). */
const LOG_RETENTION_MS = 14 * DAY_MS
const MERGE_BASE_REF = 'origin/main'
const BRANCH_REF_PREFIX = `refs/heads/${STREAM_BRANCH_PREFIX}`
const LOCK_FILE = 'housekeeping.lock'
/** Queue ticket states that no longer hold their branch (merge-train-queue.mjs settlement). */
const SETTLED_TICKET_STATES: ReadonlySet<string> = new Set(['landed', 'superseded', 'dropped'])

// ---------------------------------------------------------------------------------------------- live holders

/** One live reference to a worktree and / or branch (the fleet-gc registry row shape). */
interface Holder {
  key: string
  worktree: string | null
  branch: string | null
}

interface StatePaths {
  stateRoot: string
  gateDir: string
  queueDir: string
  workerLogs: string
}

const canonicalPath = (p: string): string => (existsSync(p) ? realpathSync(p) : resolve(p))
const errText = (err: unknown): string => String((err as Error)?.message ?? err).split('\n')[0]

/** Directory entries, `[]` when the directory does not exist (any other read error throws). */
function listDir(dir: string): string[] {
  try {
    return readdirSync(dir)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
}

function queueHolders(queueDir: string): Holder[] {
  return readQueue(join(queueDir, 'merge-train-queue.json'))
    .entries.filter(e => !SETTLED_TICKET_STATES.has(e.state))
    .map(e => ({ key: `queue:${e.branch}`, worktree: null, branch: e.branch }))
}

/** The fields of a `dispatch-jobs/<stream>.json` record a holder needs. */
interface DispatchJobHold {
  readonly branch: string
  readonly worktreePath: string
  readonly pid: number
  readonly owner: BootIdentity | null
  readonly running: boolean
}

function decodeDispatchJob(v: unknown): DispatchJobHold | null {
  const r = v as Record<string, unknown> | null
  const state = r?.state as { kind?: unknown } | undefined
  const shaped =
    typeof r?.branch === 'string' &&
    typeof r.worktreePath === 'string' &&
    Number.isInteger(r.pid) &&
    typeof state?.kind === 'string'
  if (!shaped) return null
  const { branch, worktreePath, pid } = r as { branch: string; worktreePath: string; pid: number }
  return {
    branch,
    worktreePath,
    pid,
    owner: parseBootIdentity(r?.owner),
    running: state?.kind === 'running',
  }
}

/**
 * `dispatch-jobs/<stream>.json` (kovo-dispatch-resume.mts), read through the shared state-record reader: a running
 * record or a live dispatcher holds (boot-safe owner; a reused PID never holds). An unreadable record (torn by a host
 * crash) holds nothing once the dispatcher it still names is dead (kovo-dispatch-resume reads it as gone too); while
 * that dispatcher may be live, or it names none, it holds its own stream's branch (fail closed for that one record).
 */
function dispatchJobHolders(stateRoot: string): Holder[] {
  const dir = join(stateRoot, 'dispatch-jobs')
  const out: Holder[] = []
  for (const name of listDir(dir)) {
    if (name.startsWith('.') || !name.endsWith('.json')) continue
    const key = `dispatch-job:${name}`
    const read = readStateRecord(join(dir, name), decodeDispatchJob)
    switch (read.kind) {
      case 'absent':
        break
      case 'unreadable': {
        const owner = judgeUnreadableOwner(read.text, { kind: 'none' }, ownerAlive)
        if (owner.kind === 'dead') break
        const branch = `${STREAM_BRANCH_PREFIX}${name.slice(0, -'.json'.length)}`
        out.push({ key: `${key}(${read.why};owner=${owner.kind})`, worktree: null, branch })
        break
      }
      case 'parsed': {
        const r = read.value
        if (!r.running && !recordOwnerLive(r.pid, r.owner, ownerAlive)) break
        out.push({ key, worktree: canonicalPath(r.worktreePath), branch: r.branch })
        break
      }
      default:
        assertNever(read)
    }
  }
  return out
}

/** `dag-runs/<run>` (dag-run-dir-reap.mts `readDagRuns`): every stream / afterBranch of a live run holds (boot-safe
 * owner; a reused PID never holds). An abandoned run dir holds nothing; one whose owner may be live throws. */
function dagRunHolders(stateRoot: string): Holder[] {
  const out: Holder[] = []
  for (const e of readDagRuns(join(stateRoot, 'dag-runs'), ownerAlive)) {
    const name = e.name
    if (e.kind === 'unjudgeable') throw new Error(`dag-runs/${name}: ${e.why} (owner=${e.source})`)
    if (e.kind !== 'readable' || !e.ownerLive) continue
    for (const n of e.meta.nodes) {
      const branches = [...(n.afterBranches ?? [])]
      if (n.stream) branches.push(`${STREAM_BRANCH_PREFIX}${n.stream}`)
      for (const branch of branches) out.push({ key: `dag-run:${name}`, worktree: null, branch })
    }
  }
  return out
}

/** Every live holder; throws when any source is unreadable (callers keep everything). */
function readHolders(paths: StatePaths): Holder[] {
  return [
    ...readLiveRegistry(join(paths.stateRoot, 'worker-registry.json')),
    ...queueHolders(paths.queueDir),
    ...dispatchJobHolders(paths.stateRoot),
    ...dagRunHolders(paths.stateRoot),
  ]
}

// ---------------------------------------------------------------------------------------------- branch GC

interface BranchPlanEntry {
  branch: string
  sha: string
  merged: boolean
  action: GcAction
  reasons: string[]
}

interface BranchSection {
  skipped: string | null
  plan: BranchPlanEntry[]
  deleted: Array<{ branch: string; sha: string }>
  failed: Array<{ branch: string; error: string }>
}

interface Ctx {
  run: Runner
  now: number
  apply: boolean
  primaryRepo: string
  pruneStaleUnmerged: boolean
  paths: StatePaths
  errors: string[]
}

const describeFailure = (args: readonly string[], r: RunResult): string =>
  `git ${args.join(' ')}: ${r.errorCode ?? (r.stderr.trim() || `exit ${r.status}`)}`

/** `git -C <primary> <args>` stdout, or null with the exact failure recorded. */
function git(ctx: Ctx, args: readonly string[]): string | null {
  const full = ['-C', ctx.primaryRepo, ...args]
  const r = ctx.run('git', full)
  if (r.status === 0) return r.stdout
  ctx.errors.push(describeFailure(full, r))
  return null
}

/** True when a live process argv token names the branch or its stream (bare, or as a `--flag=<value>` value). */
function argvNames(argv: readonly string[], branch: string): boolean {
  const key = streamKeyOf(branch)
  return argv.some(
    t => t === branch || t === key || t.endsWith(`=${branch}`) || t.endsWith(`=${key}`),
  )
}

/** Newest activity of a branch: max(tip commit time, newest reflog entry); null when the ref cannot be read. */
function branchActivityMs(ctx: Ctx, ref: string, commitMs: number): number | null {
  const args = ['-C', ctx.primaryRepo, 'log', '-g', '-1', '--date=unix', '--format=%gd', ref]
  const r = ctx.run('git', args)
  if (r.status !== 0) return null
  const m = /@\{(\d+)\}$/.exec(r.stdout.trim())
  // An empty reflog (expired or never written) leaves the tip commit time as the only activity evidence.
  return m ? Math.max(commitMs, Number(m[1]) * 1000) : commitMs
}

function planBranches(ctx: Ctx): BranchPlanEntry[] | string {
  if (git(ctx, ['rev-parse', '--verify', '--quiet', `${MERGE_BASE_REF}^{commit}`]) === null)
    return `${MERGE_BASE_REF} not resolvable in ${ctx.primaryRepo}`
  const fmt = '--format=%(refname)%00%(objectname)%00%(committerdate:unix)'
  const all = git(ctx, ['for-each-ref', fmt, BRANCH_REF_PREFIX])
  const mergedOut = git(ctx, [
    'for-each-ref',
    `--merged=${MERGE_BASE_REF}`,
    '--format=%(refname)',
    BRANCH_REF_PREFIX,
  ])
  const listed = git(ctx, ['worktree', 'list', '--porcelain'])
  if (all === null || mergedOut === null || listed === null)
    return 'branch / worktree listing failed'
  const merged = new Set(mergedOut.split('\n').filter(Boolean))
  const checkedOut = new Set(parseWorktreePorcelain(listed).map(w => w.branch))
  let holders: Holder[] | null = null
  let scan: ProcessScan | null = null
  try {
    holders = readHolders(ctx.paths)
  } catch (err) {
    ctx.errors.push(`live holders unreadable (keeping every branch): ${errText(err)}`)
  }
  try {
    scan = scanProcesses()
  } catch (err) {
    ctx.errors.push(`process scan unavailable (keeping every branch): ${errText(err)}`)
  }
  const plan: BranchPlanEntry[] = []
  for (const line of all.split('\n').filter(Boolean)) {
    const [ref, sha, ct] = line.split('\0')
    const branch = ref.slice('refs/heads/'.length)
    const isMerged = merged.has(ref)
    const reasons: string[] = []
    if (isHeldBranch(branch)) reasons.push('held-branch')
    if (checkedOut.has(branch)) reasons.push('checked-out')
    if (holders === null || scan === null) reasons.push('liveness-unknown')
    else {
      if (holders.some(h => h.branch === branch)) reasons.push('live-holder')
      const procs = scan.processes.filter(p => argvNames(p.argv, branch))
      if (procs.length > 0) reasons.push(`live-process:${procs.map(p => p.pid).join(',')}`)
    }
    if (!isMerged && !ctx.pruneStaleUnmerged) reasons.push('not-merged')
    if (reasons.length === 0) {
      // The reflog probe runs only for otherwise-prunable branches (one git call each).
      const activity = /^\d+$/.test(ct) ? branchActivityMs(ctx, ref, Number(ct) * 1000) : null
      const floor = isMerged ? IDLE_FLOOR_MS : STALE_UNMERGED_MS
      if (activity === null) reasons.push('age-unknown')
      else if (ctx.now - activity < floor) reasons.push('recent-activity')
    }
    plan.push({ branch, sha, merged: isMerged, action: reasons.length ? 'keep' : 'prune', reasons })
  }
  return plan
}

function runBranchGc(ctx: Ctx): BranchSection {
  const section: BranchSection = { skipped: null, plan: [], deleted: [], failed: [] }
  const first = planBranches(ctx)
  if (typeof first === 'string') return { ...section, skipped: first }
  section.plan = first
  const candidates = first.filter(e => e.action === 'prune')
  if (!ctx.apply || candidates.length === 0) return section
  // Re-plan right before deleting: a worker may have checked out, enqueued or advanced a branch meanwhile.
  const second = planBranches(ctx)
  const fresh = new Map(typeof second === 'string' ? [] : second.map(e => [e.branch, e]))
  for (const c of candidates) {
    const now = fresh.get(c.branch)
    if (!now || now.action !== 'prune' || now.sha !== c.sha) {
      const why = now ? now.reasons.join(',') || 'sha-moved' : 'vanished'
      section.failed.push({ branch: c.branch, error: `re-verification kept it: ${why}` })
      continue
    }
    const args = ['-C', ctx.primaryRepo, 'update-ref', '-d', `refs/heads/${c.branch}`, c.sha]
    const r = ctx.run('git', args)
    if (r.status === 0) section.deleted.push({ branch: c.branch, sha: c.sha })
    else section.failed.push({ branch: c.branch, error: describeFailure(args, r) })
  }
  return section
}

// ---------------------------------------------------------------------------------------------- logs

interface LogDirSection {
  dir: string
  /** Files older than the retention window (deleted under --apply). */
  expired: number
  bytes: number
  failed: Array<{ path: string; error: string }>
}

interface RotationSection {
  rotation: JsonlRotation | null
  oversizedUnrotated: Array<{ file: string; bytes: number }>
}

function pruneOldLogs(dir: string, cutoffMs: number, apply: boolean): LogDirSection {
  const section: LogDirSection = { dir, expired: 0, bytes: 0, failed: [] }
  const walk = (d: string): void => {
    for (const name of listDir(d)) {
      const p = join(d, name)
      const st = lstatSync(p)
      if (st.isDirectory()) walk(p)
      else if (st.isFile() && st.mtimeMs < cutoffMs) {
        section.expired += 1
        section.bytes += st.size
        if (!apply) continue
        try {
          unlinkSync(p)
        } catch (err) {
          section.failed.push({ path: p, error: errText(err) })
        }
      }
    }
  }
  walk(dir)
  return section
}

function runRotation(ctx: Ctx, maxBytes: number): RotationSection {
  const target = join(ctx.paths.gateDir, DISPATCH_REJECTIONS_FILE)
  const section: RotationSection = { rotation: null, oversizedUnrotated: [] }
  try {
    section.rotation = rotateJsonl(target, { maxBytes, keep: ROTATE_KEEP, apply: ctx.apply })
  } catch (err) {
    ctx.errors.push(`rotate ${target}: ${errText(err)}`)
  }
  const dirs = [...new Set([ctx.paths.stateRoot, ctx.paths.gateDir])]
  for (const dir of dirs)
    for (const name of listDir(dir)) {
      const file = join(dir, name)
      if (!name.endsWith('.jsonl') || file === target) continue
      const st = lstatSync(file)
      if (st.isFile() && st.size > maxBytes)
        section.oversizedUnrotated.push({ file, bytes: st.size })
    }
  return section
}

// ---------------------------------------------------------------------------------------------- run

interface Report {
  mode: 'dry-run' | 'apply'
  skipped: 'lock-busy' | null
  primaryRepo: string
  worktreesRoot: string
  worktrees: WorktreeSection | null
  branches: BranchSection | null
  rotation: RotationSection | null
  logs: LogDirSection[]
  errors: string[]
}

interface Cli {
  apply: boolean
  json: boolean
  repo: string
  worktreesDir: string | null
  pruneStaleUnmerged: boolean
  rotateBytes: number
  logRetentionMs: number
}

class UsageError extends Error {}

function parseArgs(argv: readonly string[], env: Env): Cli {
  let apply = false
  let json = false
  let pruneStaleUnmerged = false
  let repo: string | null = null
  let worktrees: string | null = null
  let rotateBytes = ROTATE_BYTES_DEFAULT
  let logRetentionMs = LOG_RETENTION_MS
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const value = (): string => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--')) throw new UsageError(`${a} needs a value`)
      return v
    }
    const positive = (): number => {
      const raw = value()
      const n = Number(raw)
      if (!Number.isFinite(n) || n <= 0)
        throw new UsageError(`${a} must be a number > 0, got ${raw}`)
      return n
    }
    if (a === '--apply') apply = true
    else if (a === '--dry-run') apply = false
    else if (a === '--json') json = true
    else if (a === '--prune-stale-unmerged') pruneStaleUnmerged = true
    else if (a === '--repo') repo = value()
    else if (a === '--worktrees-dir') worktrees = value()
    else if (a === '--rotate-bytes') rotateBytes = positive()
    else if (a === '--log-max-age-days') logRetentionMs = positive() * DAY_MS
    else throw new UsageError(`unknown argument: ${a}`)
  }
  return {
    apply,
    json,
    pruneStaleUnmerged,
    rotateBytes,
    logRetentionMs,
    repo: canonicalPath(repo ?? process.cwd()),
    worktreesDir: worktrees ?? (env.KOVO_WORKTREES_DIR?.trim() || null),
  }
}

/** The primary checkout (first `git worktree list` entry) of any checkout of the repo. */
function primaryCheckout(run: Runner, repo: string): string | string[] {
  const args = ['-C', repo, 'worktree', 'list', '--porcelain']
  const r = run('git', args)
  const first = r.status === 0 ? parseWorktreePorcelain(r.stdout)[0] : undefined
  return first ? canonicalPath(first.path) : [describeFailure(args, r)]
}

function runHousekeeping(cli: Cli, env: Env): Report {
  const errors: string[] = []
  const paths: StatePaths = {
    stateRoot: resolveKovoStateDir(env),
    gateDir: resolveKovoStatePath('gate', env),
    queueDir: resolveMergeTrainQueueDir(env),
    workerLogs: workerLogsDir(env),
  }
  const report: Report = {
    mode: cli.apply ? 'apply' : 'dry-run',
    skipped: null,
    primaryRepo: cli.repo,
    worktreesRoot: cli.worktreesDir ?? '',
    worktrees: null,
    branches: null,
    rotation: null,
    logs: [],
    errors,
  }
  const lock = cli.apply ? acquireQueueLock(join(paths.stateRoot, LOCK_FILE), 0) : null
  if (cli.apply && !lock) return { ...report, skipped: 'lock-busy' }
  try {
    const primary = primaryCheckout(spawnRunner, cli.repo)
    const primaryRepo = typeof primary === 'string' ? primary : cli.repo
    // kovo-dispatch resolveRepoContext: `$KOVO_WORKTREES_DIR`, else `worktrees/` beside the primary checkout.
    const worktreesRoot = canonicalPath(cli.worktreesDir ?? join(dirname(primaryRepo), 'worktrees'))
    const ctx: Ctx = {
      run: spawnRunner,
      now: Date.now(),
      apply: cli.apply,
      primaryRepo,
      pruneStaleUnmerged: cli.pruneStaleUnmerged,
      paths,
      errors,
    }
    report.primaryRepo = primaryRepo
    report.worktreesRoot = worktreesRoot
    if (typeof primary !== 'string') errors.push(...primary)
    else {
      const gcDeps = {
        run: ctx.run,
        now: Date.now,
        readRegistry: () => readHolders(paths),
        scanProcesses,
      }
      const gcOpts = {
        apply: cli.apply,
        minAgeMs: IDLE_FLOOR_MS,
        primaryRepo: primary,
        worktreesRoot,
      }
      report.worktrees = runWorktreeGc(gcDeps, gcOpts, errors)
      report.branches = runBranchGc(ctx)
    }
    report.rotation = runRotation(ctx, cli.rotateBytes)
    const cutoff = ctx.now - cli.logRetentionMs
    for (const dir of [join(paths.gateDir, 'merge-logs'), paths.workerLogs]) {
      try {
        report.logs.push(pruneOldLogs(dir, cutoff, cli.apply))
      } catch (err) {
        errors.push(`log retention ${dir}: ${errText(err)}`)
      }
    }
    return report
  } finally {
    lock?.release()
  }
}

function exitCode(r: Report): number {
  const failed =
    (r.worktrees?.failed.length ?? 0) +
    (r.branches?.failed.length ?? 0) +
    r.logs.reduce((n, l) => n + l.failed.length, 0)
  return r.errors.length > 0 || failed > 0 ? 1 : 0
}

function tally(reasons: readonly string[][]): string {
  const counts = new Map<string, number>()
  for (const rs of reasons)
    for (const why of rs) {
      const k = why.split(':')[0]
      counts.set(k, (counts.get(k) ?? 0) + 1)
    }
  return [...counts].map(([k, n]) => `${k}=${n}`).join(' ') || 'none'
}

function renderText(r: Report): string {
  const lines = [`kovo-housekeeping (${r.mode}) repo=${r.primaryRepo} worktrees=${r.worktreesRoot}`]
  if (r.skipped) lines.push(`skipped: ${r.skipped} (another housekeeping run holds the lock)`)
  const wt = r.worktrees
  if (wt?.skipped) lines.push(`worktrees: skipped (${wt.skipped})`)
  else if (wt) {
    const kept = wt.plan.filter(e => e.action === 'keep')
    const prune = wt.plan.filter(e => e.action === 'prune')
    lines.push(
      `worktrees: prune=${prune.length} (${tally(prune.map(e => [e.rule]))}) ` +
        `kept=${kept.length} (${tally(kept.map(e => e.reasons))})`,
    )
    for (const e of prune) lines.push(`  prune   ${e.path} [${e.branch ?? 'detached'}] ${e.rule}`)
    for (const w of wt.removed) lines.push(`  removed ${w.path} (${w.rule})`)
    for (const f of wt.failed) lines.push(`  FAILED  ${f.path}: ${f.error}`)
  }
  const br = r.branches
  if (br?.skipped) lines.push(`branches: skipped (${br.skipped})`)
  else if (br) {
    const kept = br.plan.filter(e => e.action === 'keep')
    lines.push(
      `branches: prune=${br.plan.length - kept.length} kept=${kept.length} (${tally(kept.map(e => e.reasons))})`,
    )
    for (const e of br.plan.filter(x => x.action === 'prune'))
      lines.push(`  prune   ${e.branch} ${e.sha}${e.merged ? '' : ' (stale unmerged)'}`)
    for (const d of br.deleted) lines.push(`  deleted ${d.branch} ${d.sha}`)
    for (const f of br.failed) lines.push(`  FAILED  ${f.branch}: ${f.error}`)
  }
  const rot = r.rotation?.rotation
  if (rot)
    lines.push(`rotation: ${rot.kind} ${rot.file}${'bytes' in rot ? ` bytes=${rot.bytes}` : ''}`)
  for (const o of r.rotation?.oversizedUnrotated ?? [])
    lines.push(`  oversized (ledger, not rotated) ${o.file} bytes=${o.bytes}`)
  for (const l of r.logs) {
    lines.push(`logs: ${l.dir} expired=${l.expired} bytes=${l.bytes}`)
    for (const f of l.failed) lines.push(`  FAILED  ${f.path}: ${f.error}`)
  }
  for (const e of r.errors) lines.push(`error: ${e}`)
  return `${lines.join('\n')}\n`
}

function main(argv: readonly string[] = process.argv.slice(2), env: Env = process.env): number {
  let cli: Cli
  try {
    cli = parseArgs(argv, env)
  } catch (err) {
    if (!(err instanceof UsageError)) throw err
    process.stderr.write(`kovo-housekeeping: ${err.message}\n`)
    return 2
  }
  const report = runHousekeeping(cli, env)
  process.stdout.write(cli.json ? `${JSON.stringify(report, null, 2)}\n` : renderText(report))
  return exitCode(report)
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = main()
}
