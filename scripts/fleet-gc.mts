#!/usr/bin/env node
/**
 * fleet-gc — fail-closed, $0 garbage collector for idle worktrees whose commits are safe elsewhere (merged, or kept
 * by their branch) and stale orphan `kovo-org-sim-*_scratch` Docker volumes, so abandoned worktrees never hold leases.
 *
 *   node scripts/fleet-gc.mts [--dry-run | --apply] [--json] [--min-age-hours <h>]
 *                             [--repo <primary checkout>] [--worktrees-dir <dir>] [--state-dir <dir>]
 *
 * Default is `--dry-run` (plan only). A worktree is removed ONLY when EVERY invariant holds:
 *   (a) it lives strictly under the worktrees root, is not the primary checkout, and its branch is not held
 *       (`agents/exp-*`, `agents/c*-cutover`, `agents/pino-*`);
 *   (b) no live `worker-registry.json` row names its path / branch / key and no live process has its cwd or an
 *       argv token inside it (an unreadable registry or unavailable process scan keeps EVERY worktree);
 *   (c) it is clean (no dirty / untracked files, no merge / rebase / cherry-pick in progress, not locked), and its
 *       last activity is older than `--min-age-hours` (default 2);
 *   (d) removing it loses no commit, by one of two rules (the report's `rule`):
 *       `merged`          `git merge-base --is-ancestor HEAD origin/main` succeeds;
 *       `idle-on-branch`  not merged, but a local branch is checked out, HEAD is exactly that branch's tip, and the
 *                         last activity is at least 72h old. A detached unmerged worktree is always kept.
 * `--apply` re-gathers each candidate's facts (including HEAD = branch tip) right before
 * `git worktree remove --force`, then runs one `git worktree prune`. Branches are never deleted.
 *
 * A Docker volume is removed ONLY when its name matches `^kovo-org-sim-[^/]+_scratch$`, it has 0 attached
 * containers (running or stopped), and it was created more than 24h ago. A missing `docker` binary skips the
 * volume section; any other failed probe keeps every volume and exits 1 with the exact stderr.
 *
 * Exit: 0 ok, 1 a probe or removal failed (surfaced in the report), 2 usage error.
 */
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  realpathSync,
  statSync,
} from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { ownerAlive, parseBootIdentity } from './lib/boot-safe-lock.mts'
import { hostSystem, macWords, readMacCommands, readMacCwds } from './lib/host-counters.mts'
import { resolveLocalPath } from './lib/kovo-paths.mts'

const HOUR_MS = 3_600_000
const WORKTREE_MIN_AGE_FALLBACK_MS = 2 * HOUR_MS
/** An unmerged worktree whose branch keeps its commits must be idle for at least this long before it is removed. */
const UNMERGED_IDLE_MS = 72 * HOUR_MS
/** Orphan sim volumes must be strictly older than this before they are pruned. */
export const VOLUME_MIN_AGE_MS = 24 * HOUR_MS
const SUBPROCESS_TIMEOUT_MS = 30_000
const MERGE_BASE_REF = 'origin/main'
export const SIM_SCRATCH_VOLUME_RE = /^kovo-org-sim-[^/]+_scratch$/
export const HELD_BRANCH_RES: readonly RegExp[] = Object.freeze([
  /^agents\/exp-/,
  /^agents\/c[^/]*-cutover$/,
  /^agents\/pino-/,
])
/** Registry statuses whose worker has finished; any other status (running, handoff, unknown) holds the worktree. */
const TERMINAL_REGISTRY_STATUSES = new Set(['done', 'failed', 'oom', 'exited (stale pid)'])
const IN_PROGRESS_MARKERS = [
  'MERGE_HEAD',
  'CHERRY_PICK_HEAD',
  'REVERT_HEAD',
  'rebase-merge',
  'rebase-apply',
]

// ---------------------------------------------------------------------------------------------- pure planning

export type GcAction = 'prune' | 'keep'

/** Facts about one `git worktree list` entry; `null` means the probe failed (always fails closed). */
export interface WorktreeFacts {
  path: string
  branch: string | null
  head: string | null
  isPrimary: boolean
  locked: boolean
  /** `merge-base --is-ancestor HEAD origin/main`: true merged, false not, null probe failed. */
  merged: boolean | null
  /** Commit of the checked-out local branch; null when detached, unresolvable or not probed (never "on its tip"). */
  branchTip: string | null
  dirty: boolean | null
  operationInProgress: boolean | null
  /** Epoch ms of the most recent activity (HEAD commit, index / HEAD / dir mtime), null if unknown. */
  lastActivityMs: number | null
}

export interface LiveHolders {
  /** Live registry rows (non-terminal status or live pid). */
  registry: ReadonlyArray<{ key: string; worktree: string | null; branch: string | null }>
  /** Live processes (cwd + argv). */
  processes: ReadonlyArray<{ pid: number; cwd: string | null; argv: readonly string[] }>
}

/** Why removing a worktree loses no commit: HEAD is in origin/main, or its idle branch keeps it. */
export type WorktreePruneRule = 'merged' | 'idle-on-branch'

export type WorktreePlanEntry = {
  path: string
  branch: string | null
  head: string | null
  reasons: string[]
} & ({ action: 'prune'; rule: WorktreePruneRule } | { action: 'keep'; rule: null })

export interface WorktreeGcInput {
  worktrees: readonly WorktreeFacts[]
  worktreesRoot: string
  primaryRepo: string
  /** null = the registry or process scan is unavailable: every worktree is kept. */
  holders: LiveHolders | null
  now: number
  minAgeMs: number
}

const within = (p: string, root: string): boolean => p === root || p.startsWith(`${root}/`)

/** True when `token` names `path` or a path inside it (also as the value of `--flag=<path>`). */
function tokenReferences(token: string, path: string): boolean {
  let at = token.indexOf(path)
  while (at >= 0) {
    const next = token[at + path.length]
    if (next === undefined || next === '/') return true
    at = token.indexOf(path, at + 1)
  }
  return false
}

export function isHeldBranch(branch: string | null): boolean {
  return branch != null && HELD_BRANCH_RES.some(re => re.test(branch))
}

/** The rule that makes removal lose no commit, or null (`merged === null` is a failed probe: never safe). */
function pruneRule(wt: WorktreeFacts, now: number): WorktreePruneRule | null {
  if (wt.merged === null) return null
  if (wt.merged) return 'merged'
  const onBranchTip = wt.branch !== null && wt.head !== null && wt.branchTip === wt.head
  const idle = wt.lastActivityMs !== null && now - wt.lastActivityMs >= UNMERGED_IDLE_MS
  return onBranchTip && idle ? 'idle-on-branch' : null
}

/** Pure: classify every worktree as prune / keep with the reasons that keep it. */
export function planWorktreeGc(input: WorktreeGcInput): WorktreePlanEntry[] {
  const { worktreesRoot, primaryRepo, holders, now, minAgeMs } = input
  return input.worktrees.map(wt => {
    const reasons: string[] = []
    if (wt.isPrimary || wt.path === primaryRepo || within(primaryRepo, wt.path))
      reasons.push('primary-repo')
    if (wt.path === worktreesRoot || !within(wt.path, worktreesRoot))
      reasons.push('outside-worktrees-root')
    if (isHeldBranch(wt.branch)) reasons.push('held-branch')
    if (wt.locked) reasons.push('locked')
    if (holders === null) reasons.push('liveness-unknown')
    else {
      const wtKey = basename(wt.path)
      const inRegistry = holders.registry.some(
        r =>
          (r.worktree != null && within(r.worktree, wt.path)) ||
          (r.branch != null && wt.branch != null && r.branch === wt.branch) ||
          r.key === wtKey,
      )
      if (inRegistry) reasons.push('live-registry')
      const procs = holders.processes.filter(
        p =>
          (p.cwd != null && within(p.cwd, wt.path)) ||
          p.argv.some(t => tokenReferences(t, wt.path)),
      )
      if (procs.length > 0) reasons.push(`live-process:${procs.map(p => p.pid).join(',')}`)
    }
    if (wt.head == null) reasons.push('head-unknown')
    const rule = pruneRule(wt, now)
    if (rule === null) reasons.push(wt.merged === null ? 'merge-check-failed' : 'not-merged')
    if (wt.dirty === null) reasons.push('status-failed')
    else if (wt.dirty) reasons.push('dirty')
    if (wt.operationInProgress !== false) reasons.push('operation-in-progress')
    if (wt.lastActivityMs === null) reasons.push('age-unknown')
    else if (now - wt.lastActivityMs < minAgeMs) reasons.push('recent-activity')
    const entry = { path: wt.path, branch: wt.branch, head: wt.head, reasons }
    return rule !== null && reasons.length === 0
      ? { ...entry, action: 'prune', rule }
      : { ...entry, action: 'keep', rule: null }
  })
}

export interface VolumeFacts {
  name: string
  /** Docker `CreatedAt`, raw. */
  createdAt: string | null
  /** Containers (running or stopped) referencing the volume; null = probe failed. */
  attachedContainers: number | null
}

export interface VolumePlanEntry {
  name: string
  action: GcAction
  reasons: string[]
}

/** Pure: only strictly-matching, detached, >24h-old sim scratch volumes are pruned. */
export function planVolumeGc(input: {
  volumes: readonly VolumeFacts[]
  now: number
  minAgeMs?: number
}): VolumePlanEntry[] {
  const minAgeMs = input.minAgeMs ?? VOLUME_MIN_AGE_MS
  return input.volumes.map(v => {
    if (!SIM_SCRATCH_VOLUME_RE.test(v.name))
      return { name: v.name, action: 'keep', reasons: ['not-sim-scratch'] }
    const reasons: string[] = []
    if (v.attachedContainers === null) reasons.push('container-check-failed')
    else if (v.attachedContainers > 0) reasons.push(`attached:${v.attachedContainers}`)
    const created = v.createdAt ? Date.parse(v.createdAt) : Number.NaN
    if (!Number.isFinite(created)) reasons.push('created-unknown')
    else if (!(input.now - created > minAgeMs)) reasons.push('too-new')
    return { name: v.name, action: reasons.length === 0 ? 'prune' : 'keep', reasons }
  })
}

// ---------------------------------------------------------------------------------------------- host probes

export interface RunResult {
  status: number | null
  stdout: string
  stderr: string
  /** Spawn failure code (e.g. ENOENT when the binary is missing). */
  errorCode: string | null
}
export type Runner = (cmd: string, args: readonly string[]) => RunResult

export const spawnRunner: Runner = (cmd, args) => {
  const r = spawnSync(cmd, args, { encoding: 'utf8', timeout: SUBPROCESS_TIMEOUT_MS })
  const errorCode = r.error ? ((r.error as NodeJS.ErrnoException).code ?? r.error.message) : null
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '', errorCode }
}

function describeFailure(cmd: string, args: readonly string[], r: RunResult): string {
  const detail = r.errorCode ?? (r.stderr.trim() || `exit ${r.status}`)
  return `${cmd} ${args.join(' ')}: ${detail}`
}

interface ListedWorktree {
  path: string
  head: string | null
  branch: string | null
  locked: boolean
  prunable: boolean
}

export function parseWorktreePorcelain(text: string): ListedWorktree[] {
  const out: ListedWorktree[] = []
  for (const block of text.split(/\n\n+/)) {
    const lines = block.split('\n').filter(Boolean)
    const pathLine = lines.find(l => l.startsWith('worktree '))
    if (!pathLine) continue
    const headLine = lines.find(l => l.startsWith('HEAD '))
    const branchLine = lines.find(l => l.startsWith('branch '))
    out.push({
      path: pathLine.slice('worktree '.length),
      head: headLine ? headLine.slice('HEAD '.length) : null,
      branch: branchLine ? branchLine.slice('branch '.length).replace(/^refs\/heads\//, '') : null,
      locked: lines.some(l => l === 'locked' || l.startsWith('locked ')),
      prunable: lines.some(l => l === 'prunable' || l.startsWith('prunable ')),
    })
  }
  return out
}

function canonicalPath(p: string): string {
  return existsSync(p) ? realpathSync(p) : resolve(p)
}

function mtimeMs(p: string): number | null {
  return existsSync(p) ? statSync(p).mtimeMs : null
}

/** Facts for one listed worktree; every failed probe becomes `null` (fail closed). */
function worktreeFacts(
  run: Runner,
  primaryRepo: string,
  wt: ListedWorktree,
  isPrimary: boolean,
): WorktreeFacts {
  const path = canonicalPath(wt.path)
  const base: WorktreeFacts = {
    path,
    branch: wt.branch,
    head: wt.head,
    isPrimary,
    locked: wt.locked,
    merged: null,
    branchTip: null,
    dirty: null,
    operationInProgress: null,
    lastActivityMs: null,
  }
  if (isPrimary || wt.prunable || !existsSync(path) || wt.head == null) return base
  const gitDirRun = run('git', ['-C', path, 'rev-parse', '--absolute-git-dir'])
  const gitDir = gitDirRun.status === 0 ? gitDirRun.stdout.trim() : null
  // mtimes are read BEFORE `git status` (which runs with --no-optional-locks, so it never rewrites the index).
  const stamps = [mtimeMs(path)]
  if (gitDir) stamps.push(mtimeMs(join(gitDir, 'index')), mtimeMs(join(gitDir, 'HEAD')))
  const anc = run('git', [
    '-C',
    primaryRepo,
    'merge-base',
    '--is-ancestor',
    wt.head,
    MERGE_BASE_REF,
  ])
  const merged = anc.status === 0 ? true : anc.status === 1 ? false : null
  // Only an unmerged worktree needs its branch to keep the commits (one git call each).
  const tipArgs = ['rev-parse', '--verify', '--quiet', `refs/heads/${wt.branch}^{commit}`]
  const tip =
    merged === false && wt.branch !== null ? run('git', ['-C', primaryRepo, ...tipArgs]) : null
  const branchTip = tip?.status === 0 ? tip.stdout.trim() : null
  const statusArgs = [
    '--no-optional-locks',
    '-C',
    path,
    'status',
    '--porcelain=v1',
    '--untracked-files=normal',
  ]
  const status = run('git', statusArgs)
  const dirty = status.status === 0 ? status.stdout.trim().length > 0 : null
  const operationInProgress = gitDir
    ? IN_PROGRESS_MARKERS.some(m => existsSync(join(gitDir, m)))
    : null
  const ct = run('git', ['-C', path, 'log', '-1', '--format=%ct', wt.head])
  const commitMs =
    ct.status === 0 && /^\d+$/.test(ct.stdout.trim()) ? Number(ct.stdout.trim()) * 1000 : null
  stamps.push(commitMs)
  const known = stamps.filter((s): s is number => s !== null)
  // Without a commit time the remaining mtimes alone are not trusted as "idle" evidence.
  const lastActivityMs = commitMs === null || known.length === 0 ? null : Math.max(...known)
  return { ...base, merged, branchTip, dirty, operationInProgress, lastActivityMs }
}

interface RegistryRow {
  key: string
  worktree: string | null
  branch: string | null
}

/**
 * Live registry rows; throws on an unreadable / malformed registry (callers keep every worktree). A terminal row
 * still holds its worktree while its worker PID is the live process it registered (boot-safe `ownerAlive` over the
 * row's `owner`: a PID recycled after a reboot, or reused on this boot, frees it).
 */
export function readLiveRegistry(path: string): RegistryRow[] {
  if (!existsSync(path)) return []
  const doc = JSON.parse(readFileSync(path, 'utf8')) as { workers?: unknown }
  if (!doc || typeof doc !== 'object' || !doc.workers || typeof doc.workers !== 'object')
    throw new Error(`${path}: missing "workers" object`)
  const rows: RegistryRow[] = []
  for (const [key, raw] of Object.entries(doc.workers as Record<string, unknown>)) {
    const e = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>
    const terminal = typeof e.status === 'string' && TERMINAL_REGISTRY_STATUSES.has(e.status)
    if (terminal && !ownerAlive(e.pid, parseBootIdentity(e.owner))) continue
    const str = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim() : null)
    const wt = str(e.worktree)
    rows.push({
      key,
      worktree: wt ? canonicalPath(wt) : null,
      branch: str(e.branch) ?? str(e.checkoutBranch),
    })
  }
  return rows
}

export interface ProcessScan {
  processes: LiveHolders['processes']
  /** Processes whose cwd / cmdline could not be read (other users, races); telemetry only. */
  uninspectable: number
}

/**
 * `scanProcesses` on macOS, from `ps` and `lsof`. The arguments come joined, so argv holds the whole text and its words.
 * An own process whose folder lsof did not name counts as uninspectable, like one Linux does not let us read.
 */
function scanMacProcesses(): ProcessScan {
  const cwds = readMacCwds()
  const commands = readMacCommands()
  const pids = new Set([...commands.keys(), ...cwds.keys()])
  return {
    processes: [...pids].map(pid => {
      const args = commands.get(pid)?.args ?? ''
      return { pid, cwd: cwds.get(pid) ?? null, argv: args === '' ? [] : [args, ...macWords(args)] }
    }),
    uninspectable: [...commands].filter(([pid, p]) => p.own && !cwds.has(pid)).length,
  }
}

/** Every live process's cwd + argv, from `/proc` or the macOS tools; throws when they cannot be read. */
export function scanProcesses(): ProcessScan {
  return hostSystem() === 'darwin' ? scanMacProcesses() : scanProcfs('/proc')
}

function scanProcfs(procRoot: string): ProcessScan {
  const processes: Array<{ pid: number; cwd: string | null; argv: string[] }> = []
  let uninspectable = 0
  for (const name of readdirSync(procRoot)) {
    if (!/^\d+$/.test(name)) continue
    let cwd: string | null = null
    let argv: string[] = []
    try {
      cwd = readlinkSync(join(procRoot, name, 'cwd'))
    } catch (err) {
      uninspectable += (err as NodeJS.ErrnoException).code === 'ENOENT' ? 0 : 1
    }
    try {
      argv = readFileSync(join(procRoot, name, 'cmdline'), 'utf8')
        .split('\0')
        .filter(Boolean)
    } catch (err) {
      uninspectable += (err as NodeJS.ErrnoException).code === 'ENOENT' ? 0 : 1
    }
    if (cwd !== null || argv.length > 0) processes.push({ pid: Number(name), cwd, argv })
  }
  return { processes, uninspectable }
}

export interface GcDeps {
  run: Runner
  now: () => number
  readRegistry: () => RegistryRow[]
  scanProcesses: () => ProcessScan
}

export interface GcOptions {
  apply: boolean
  minAgeMs: number
  primaryRepo: string
  worktreesRoot: string
}

export interface WorktreeSection {
  skipped: string | null
  plan: WorktreePlanEntry[]
  removed: Array<{ path: string; rule: WorktreePruneRule }>
  failed: Array<{ path: string; error: string }>
  pruned: boolean
  uninspectableProcesses: number
}

export interface VolumeSection {
  skipped: string | null
  plan: VolumePlanEntry[]
  removed: string[]
  failed: Array<{ name: string; error: string }>
}

export interface GcReport {
  mode: 'dry-run' | 'apply'
  primaryRepo: string
  worktreesRoot: string
  minAgeHours: number
  worktrees: WorktreeSection
  volumes: VolumeSection
  errors: string[]
}

function gatherHolders(
  deps: GcDeps,
  errors: string[],
): { holders: LiveHolders | null; uninspectable: number } {
  let registry: RegistryRow[] | null = null
  let scan: ProcessScan | null = null
  try {
    registry = deps.readRegistry()
  } catch (err) {
    errors.push(`worker registry unreadable (keeping every worktree): ${(err as Error).message}`)
  }
  try {
    scan = deps.scanProcesses()
  } catch (err) {
    errors.push(`process scan unavailable (keeping every worktree): ${(err as Error).message}`)
  }
  if (!registry || !scan) return { holders: null, uninspectable: scan?.uninspectable ?? 0 }
  return { holders: { registry, processes: scan.processes }, uninspectable: scan.uninspectable }
}

/** Facts for every listed worktree, or only the one at canonical path `only` (a pre-removal re-verification). */
function listWorktrees(
  deps: GcDeps,
  opts: GcOptions,
  errors: string[],
  only: string | null,
): WorktreeFacts[] | null {
  const args = ['-C', opts.primaryRepo, 'worktree', 'list', '--porcelain']
  const listed = deps.run('git', args)
  if (listed.status !== 0) {
    errors.push(describeFailure('git', args, listed))
    return null
  }
  return parseWorktreePorcelain(listed.stdout)
    .map((wt, i) => ({ wt, isPrimary: i === 0 }))
    .filter(({ wt }) => only === null || canonicalPath(wt.path) === only)
    .map(({ wt, isPrimary }) => worktreeFacts(deps.run, opts.primaryRepo, wt, isPrimary))
}

export function runWorktreeGc(deps: GcDeps, opts: GcOptions, errors: string[]): WorktreeSection {
  const section: WorktreeSection = {
    skipped: null,
    plan: [],
    removed: [],
    failed: [],
    pruned: false,
    uninspectableProcesses: 0,
  }
  if (!existsSync(opts.primaryRepo)) {
    section.skipped = `primary repo not found: ${opts.primaryRepo}`
    return section
  }
  // Without the merge base nothing can be proven merged: skip the section with the exact cause.
  const baseArgs = [
    '-C',
    opts.primaryRepo,
    'rev-parse',
    '--verify',
    '--quiet',
    `${MERGE_BASE_REF}^{commit}`,
  ]
  const baseRef = deps.run('git', baseArgs)
  if (baseRef.status !== 0) {
    section.skipped = `${MERGE_BASE_REF} not resolvable in ${opts.primaryRepo} (${describeFailure('git', baseArgs, baseRef)})`
    return section
  }
  const plan = (only: string | null): WorktreePlanEntry[] | null => {
    const facts = listWorktrees(deps, opts, errors, only)
    if (!facts) return null
    const { holders, uninspectable } = gatherHolders(deps, errors)
    section.uninspectableProcesses = uninspectable
    return planWorktreeGc({
      worktrees: facts,
      worktreesRoot: opts.worktreesRoot,
      primaryRepo: opts.primaryRepo,
      holders,
      now: deps.now(),
      minAgeMs: opts.minAgeMs,
    })
  }
  const first = plan(null)
  if (!first) {
    section.skipped = 'worktree listing failed'
    return section
  }
  section.plan = first
  if (!opts.apply) return section
  for (const candidate of first.filter(e => e.action === 'prune')) {
    // Re-verify right before removal: a worker may have claimed the worktree since the first plan.
    const fresh = plan(candidate.path)?.find(e => e.path === candidate.path)
    if (!fresh || fresh.action !== 'prune' || fresh.head !== candidate.head) {
      const why = fresh ? fresh.reasons.join(',') || 'head-moved' : 'vanished'
      section.failed.push({ path: candidate.path, error: `re-verification kept it: ${why}` })
      continue
    }
    const args = ['-C', opts.primaryRepo, 'worktree', 'remove', '--force', candidate.path]
    const r = deps.run('git', args)
    if (r.status === 0) section.removed.push({ path: candidate.path, rule: fresh.rule })
    else section.failed.push({ path: candidate.path, error: describeFailure('git', args, r) })
  }
  const pruneArgs = ['-C', opts.primaryRepo, 'worktree', 'prune']
  const pr = deps.run('git', pruneArgs)
  section.pruned = pr.status === 0
  if (pr.status !== 0) errors.push(describeFailure('git', pruneArgs, pr))
  return section
}

function dockerFailed(r: RunResult): boolean {
  return r.status !== 0
}

export function runVolumeGc(
  deps: GcDeps,
  opts: Pick<GcOptions, 'apply'>,
  errors: string[],
): VolumeSection {
  const section: VolumeSection = { skipped: null, plan: [], removed: [], failed: [] }
  const lsArgs = ['volume', 'ls', '--format', '{{.Name}}']
  const ls = deps.run('docker', lsArgs)
  if (ls.errorCode === 'ENOENT') {
    section.skipped = 'docker binary not found'
    return section
  }
  if (dockerFailed(ls)) {
    section.skipped = 'docker volume listing failed'
    errors.push(describeFailure('docker', lsArgs, ls))
    return section
  }
  const names = ls.stdout
    .split('\n')
    .map(s => s.trim())
    .filter(Boolean)
  // Only sim scratch names are inspected; everything else is reported as kept without any probe.
  const volumes: VolumeFacts[] = names.map(name => {
    if (!SIM_SCRATCH_VOLUME_RE.test(name))
      return { name, createdAt: null, attachedContainers: null }
    const inspectArgs = ['volume', 'inspect', '--format', '{{.CreatedAt}}', name]
    const ins = deps.run('docker', inspectArgs)
    if (dockerFailed(ins)) errors.push(describeFailure('docker', inspectArgs, ins))
    const psArgs = ['ps', '-a', '-q', '--no-trunc', '--filter', `volume=${name}`]
    const ps = deps.run('docker', psArgs)
    if (dockerFailed(ps)) errors.push(describeFailure('docker', psArgs, ps))
    return {
      name,
      createdAt: dockerFailed(ins) ? null : ins.stdout.trim() || null,
      attachedContainers: dockerFailed(ps)
        ? null
        : ps.stdout.split('\n').filter(l => l.trim()).length,
    }
  })
  section.plan = planVolumeGc({ volumes, now: deps.now() })
  if (!opts.apply) return section
  for (const v of section.plan.filter(e => e.action === 'prune')) {
    const args = ['volume', 'rm', v.name]
    const r = deps.run('docker', args)
    if (r.status === 0) section.removed.push(v.name)
    else section.failed.push({ name: v.name, error: describeFailure('docker', args, r) })
  }
  return section
}

export function runFleetGc(deps: GcDeps, opts: GcOptions): GcReport {
  const errors: string[] = []
  const worktrees = runWorktreeGc(deps, opts, errors)
  const volumes = runVolumeGc(deps, opts, errors)
  return {
    mode: opts.apply ? 'apply' : 'dry-run',
    primaryRepo: opts.primaryRepo,
    worktreesRoot: opts.worktreesRoot,
    minAgeHours: opts.minAgeMs / HOUR_MS,
    worktrees,
    volumes,
    errors,
  }
}

export function reportExitCode(report: GcReport): number {
  const failed = report.worktrees.failed.length + report.volumes.failed.length
  return report.errors.length > 0 || failed > 0 ? 1 : 0
}

// ---------------------------------------------------------------------------------------------- CLI

interface Cli extends GcOptions {
  json: boolean
  stateDir: string
}

class UsageError extends Error {}

export function parseArgs(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Cli {
  let apply = false
  let json = false
  let minAgeMs = WORKTREE_MIN_AGE_FALLBACK_MS
  let repo: string | null = null
  let worktrees: string | null = null
  let state: string | null = null
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const value = (): string => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--')) throw new UsageError(`${a} needs a value`)
      return v
    }
    if (a === '--apply') apply = true
    else if (a === '--dry-run') apply = false
    else if (a === '--json') json = true
    else if (a === '--min-age-hours') {
      const raw = value()
      const h = Number(raw)
      if (!Number.isFinite(h) || h < 0)
        throw new UsageError(`--min-age-hours must be a number >= 0, got ${raw}`)
      minAgeMs = h * HOUR_MS
    } else if (a === '--repo') repo = value()
    else if (a === '--worktrees-dir') worktrees = value()
    else if (a === '--state-dir') state = value()
    else throw new UsageError(`unknown argument: ${a}`)
  }
  return {
    apply,
    json,
    minAgeMs,
    primaryRepo: canonicalPath(resolveLocalPath('repo', { flag: repo, node: null, env })),
    worktreesRoot: canonicalPath(
      resolveLocalPath('worktrees', { flag: worktrees, node: null, env }),
    ),
    stateDir: resolveLocalPath('state', { flag: state, node: null, env }),
  }
}

function renderText(r: GcReport): string {
  const lines = [`fleet-gc (${r.mode}) repo=${r.primaryRepo} worktrees=${r.worktreesRoot}`]
  if (r.worktrees.skipped) lines.push(`worktrees: skipped (${r.worktrees.skipped})`)
  for (const e of r.worktrees.plan)
    lines.push(
      `  ${e.action.padEnd(5)} ${e.path} [${e.branch ?? 'detached'}] ${e.rule ?? e.reasons.join(',')}`,
    )
  for (const w of r.worktrees.removed) lines.push(`  removed ${w.path} (${w.rule})`)
  for (const f of r.worktrees.failed) lines.push(`  FAILED  ${f.path}: ${f.error}`)
  if (r.volumes.skipped) lines.push(`volumes: skipped (${r.volumes.skipped})`)
  for (const e of r.volumes.plan)
    if (e.action === 'prune' || SIM_SCRATCH_VOLUME_RE.test(e.name))
      lines.push(`  ${e.action.padEnd(5)} volume ${e.name} ${e.reasons.join(',')}`)
  for (const n of r.volumes.removed) lines.push(`  removed volume ${n}`)
  for (const f of r.volumes.failed) lines.push(`  FAILED  volume ${f.name}: ${f.error}`)
  for (const e of r.errors) lines.push(`error: ${e}`)
  return `${lines.join('\n')}\n`
}

export function main(argv: readonly string[] = process.argv.slice(2), env = process.env): number {
  let cli: Cli
  try {
    cli = parseArgs(argv, env)
  } catch (err) {
    if (!(err instanceof UsageError)) throw err
    process.stderr.write(`fleet-gc: ${err.message}\n`)
    return 2
  }
  const registryPath = join(cli.stateDir, 'worker-registry.json')
  const report = runFleetGc(
    {
      run: spawnRunner,
      now: Date.now,
      readRegistry: () => readLiveRegistry(registryPath),
      scanProcesses: () => scanProcesses(),
    },
    cli,
  )
  process.stdout.write(cli.json ? `${JSON.stringify(report, null, 2)}\n` : renderText(report))
  return reportExitCode(report)
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = main()
}
