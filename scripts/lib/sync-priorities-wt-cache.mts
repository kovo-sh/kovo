/**
 * sync-priorities-wt-cache: the bounded, cached worktree fan-out behind `scripts/sync-priorities.mjs`.
 *
 * 1. `worktreeDirtyStates` runs at most `defaultWorktreeConcurrency()` (<= 8) `git status` subprocesses at once, and
 *    skips a worktree entirely when its `HEAD` + `index` + root-dir stats and branch tip SHA match the JSON cache
 *    (`<state>/sync-priorities-wt-cache.json`). `git status` runs with `--no-optional-locks`, so it never rewrites the
 *    index (no index.lock contention with a live worker, no self-invalidated fingerprint). Stats are read BEFORE the
 *    probe, so an edit racing the probe always invalidates the next tick. A tracked-file edit touches neither `HEAD`
 *    nor `index`, so each entry also expires after a jittered `WT_CACHE_MAX_AGE_MS` (spread re-probes, no
 *    synchronized storm). Entries for worktrees that vanished are dropped on every write.
 * 2. `gcStaleAgentWorktrees` removes at most `maxRemovals` merged, clean, idle `agents/*` worktrees per call. Every
 *    invariant is decided by fleet-gc's planner (`planWorktreeGc`: under the worktrees root, not primary, not held,
 *    not locked, no live registry row / process cwd / argv inside, merged into origin/main, clean, no operation in
 *    progress, idle >= minAge); an unreadable registry or `/proc` keeps every worktree. Candidates are prefiltered
 *    with one `for-each-ref --merged` call, so only merged `agents/*` worktrees are ever probed, and each prune is
 *    re-verified (fresh facts + fresh holders) right before a non-forced `git worktree remove`.
 */
import { existsSync, mkdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { cpus } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { atomicWriteJsonSync } from './atomic-json.mts'
import {
  isHeldBranch,
  parseWorktreePorcelain,
  planWorktreeGc,
  type GcDeps,
  type LiveHolders,
  type ProcessScan,
  type RunResult,
  type Runner,
  type WorktreeFacts,
  type WorktreePlanEntry,
} from '../fleet-gc.mts'

export const WT_CACHE_FILE = 'sync-priorities-wt-cache.json'
/** Upper bound on cache trust: catches tracked-file edits that change neither HEAD nor index. Jittered 50-100%. */
export const WT_CACHE_MAX_AGE_MS = 30 * 60_000
export const MAX_WORKTREE_CONCURRENCY = 8
/** fleet-gc parity: a worktree idle for less than this is never removed. */
export const STALE_GC_MIN_AGE_MS = 2 * 3_600_000
/** Per-invocation removal bound so one timer tick never turns into an I/O spike. */
export const STALE_GC_MAX_REMOVALS = 50 // kovo-cap: physical:SYNC_PRIORITIES_GC_IO_BURST
/** Each removal slot may probe this many merged candidates (dirty / busy ones are kept and cost a probe). */
const STALE_GC_PROBES_PER_REMOVAL = 4

/** At most 8 concurrent subprocesses, at least 2, otherwise a quarter of the cores. */
export function defaultWorktreeConcurrency(cpuCount: number = cpus().length): number {
  return Math.min(MAX_WORKTREE_CONCURRENCY, Math.max(2, Math.floor(cpuCount / 4)))
}

/** `Promise.all(items.map(fn))` with at most `limit` calls in flight; results keep input order. */
export async function mapBounded<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (!Number.isInteger(limit) || limit < 1)
    throw new RangeError(`mapBounded: limit must be >= 1, got ${limit}`)
  const out = new Array<R>(items.length)
  let next = 0
  const lane = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++
      out[i] = await fn(items[i] as T, i)
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, lane))
  return out
}

export interface WtFingerprint {
  branch: string
  headSha: string | null
  headMtimeMs: number
  headSize: number
  indexMtimeMs: number | null
  indexSize: number | null
  rootMtimeMs: number
}
export interface WtCacheEntry extends WtFingerprint {
  dirty: boolean
  expiresAt: number
}
export type WtCache = Record<string, WtCacheEntry>

/** The worktree's own gitdir: `.git` directory, or the `gitdir:` target of a `.git` pointer file. */
export function resolveGitDir(worktree: string): string | null {
  const dotGit = join(worktree, '.git')
  const st = statSync(dotGit, { throwIfNoEntry: false })
  if (!st) return null
  if (st.isDirectory()) return dotGit
  const target = /^gitdir:\s*(.+?)\s*$/m.exec(readFileSync(dotGit, 'utf8'))?.[1]
  if (!target) return null
  return isAbsolute(target) ? target : resolve(worktree, target)
}

/** Stat fingerprint of one worktree; null when its gitdir or HEAD cannot be stat-ed (never cached). */
export function worktreeFingerprint(
  worktree: string,
  ref: { branch: string; headSha: string | null },
): WtFingerprint | null {
  const gitDir = resolveGitDir(worktree)
  if (!gitDir) return null
  const head = statSync(join(gitDir, 'HEAD'), { throwIfNoEntry: false })
  const root = statSync(worktree, { throwIfNoEntry: false })
  if (!head || !root) return null
  const index = statSync(join(gitDir, 'index'), { throwIfNoEntry: false })
  return {
    branch: ref.branch,
    headSha: ref.headSha,
    headMtimeMs: head.mtimeMs,
    headSize: head.size,
    indexMtimeMs: index?.mtimeMs ?? null,
    indexSize: index?.size ?? null,
    rootMtimeMs: root.mtimeMs,
  }
}

const FINGERPRINT_KEYS = [
  'branch',
  'headSha',
  'headMtimeMs',
  'headSize',
  'indexMtimeMs',
  'indexSize',
  'rootMtimeMs',
] as const satisfies ReadonlyArray<keyof WtFingerprint>

export function fingerprintMatches(
  entry: WtCacheEntry | undefined,
  fp: WtFingerprint,
  now: number,
): boolean {
  return (
    entry !== undefined && now < entry.expiresAt && FINGERPRINT_KEYS.every(k => entry[k] === fp[k])
  )
}

/** Read the cache; a missing file is empty, a corrupt one is empty plus an `error` the caller surfaces. */
export function readWtCache(path: string): { entries: WtCache; error: string | null } {
  if (!existsSync(path)) return { entries: {}, error: null }
  try {
    const doc = JSON.parse(readFileSync(path, 'utf8')) as { entries?: unknown }
    if (
      !doc ||
      typeof doc.entries !== 'object' ||
      doc.entries === null ||
      Array.isArray(doc.entries)
    )
      return { entries: {}, error: `${path}: missing "entries" object (rebuilding)` }
    return { entries: doc.entries as WtCache, error: null }
  } catch (err) {
    return { entries: {}, error: `${path}: ${(err as Error).message} (rebuilding)` }
  }
}

export interface DirtyStateInput {
  path: string
  branch: string
  /** Branch tip SHA (from `for-each-ref`); null when unknown, which still fingerprints but never matches a SHA. */
  sha: string | null
}
export interface DirtyStateOptions {
  /** null disables caching (every worktree is probed). */
  cachePath: string | null
  concurrency?: number
  now?: number
  random?: () => number
  /** Resolves to `git status --porcelain` stdout, or null when the probe failed. */
  status: (worktree: string) => Promise<string | null>
  warn: (message: string) => void
}
export interface DirtyStateResult {
  /** Per input worktree: true dirty, false clean, null probe failed. */
  dirty: Array<boolean | null>
  probed: number
  reused: number
  concurrency: number
}

/** Dirty state for every worktree with bounded `git status` fan-out and the HEAD/index fingerprint cache. */
export async function worktreeDirtyStates(
  worktrees: readonly DirtyStateInput[],
  opts: DirtyStateOptions,
): Promise<DirtyStateResult> {
  const now = opts.now ?? Date.now()
  const random = opts.random ?? Math.random
  const concurrency = opts.concurrency ?? defaultWorktreeConcurrency()
  const loaded = opts.cachePath ? readWtCache(opts.cachePath) : { entries: {}, error: null }
  if (loaded.error) opts.warn(`worktree status cache unreadable: ${loaded.error}`)
  const next: WtCache = {}
  let probed = 0
  let reused = 0
  const dirty = await mapBounded(worktrees, concurrency, async w => {
    const fp = opts.cachePath
      ? worktreeFingerprint(w.path, { branch: w.branch, headSha: w.sha })
      : null
    const hit = fp ? loaded.entries[w.path] : undefined
    if (fp && hit && fingerprintMatches(hit, fp, now)) {
      reused++
      next[w.path] = hit
      return hit.dirty
    }
    probed++
    const out = await opts.status(w.path)
    const state = out == null ? null : out.length > 0
    if (fp && state !== null)
      next[w.path] = {
        ...fp,
        dirty: state,
        expiresAt: now + WT_CACHE_MAX_AGE_MS * (0.5 + 0.5 * random()),
      }
    return state
  })
  const dropped = Object.keys(loaded.entries).some(k => !(k in next))
  if (opts.cachePath && (probed > 0 || dropped || loaded.error)) {
    try {
      mkdirSync(dirname(opts.cachePath), { recursive: true, mode: 0o700 })
      atomicWriteJsonSync(opts.cachePath, { version: 1, entries: next })
    } catch (err) {
      opts.warn(`worktree status cache not written: ${(err as Error).message}`)
    }
  }
  return { dirty, probed, reused, concurrency }
}

// ---------------------------------------------------------------------------------------------- stale GC

const MERGE_BASE_REF = 'origin/main'
const IN_PROGRESS_MARKERS = [
  'MERGE_HEAD',
  'CHERRY_PICK_HEAD',
  'REVERT_HEAD',
  'rebase-merge',
  'rebase-apply',
]

const within = (p: string, root: string): boolean => p === root || p.startsWith(`${root}/`)
const canonical = (p: string): string => (existsSync(p) ? realpathSync(p) : resolve(p))
const failure = (args: readonly string[], r: RunResult): string =>
  `git ${args.join(' ')}: ${r.errorCode ?? (r.stderr.trim() || `exit ${r.status}`)}`
const mtime = (p: string): number | null => statSync(p, { throwIfNoEntry: false })?.mtimeMs ?? null

/** fleet-gc `WorktreeFacts` for one non-primary worktree; every failed probe is null (the planner keeps it). */
export function probeWorktreeFacts(
  run: Runner,
  primaryRepo: string,
  wt: { path: string; branch: string | null; head: string; locked: boolean },
): WorktreeFacts {
  const path = canonical(wt.path)
  const gitDir = existsSync(path) ? resolveGitDir(path) : null
  // mtimes BEFORE status (which never rewrites the index under --no-optional-locks).
  const stamps = [
    mtime(path),
    gitDir ? mtime(join(gitDir, 'index')) : null,
    gitDir ? mtime(join(gitDir, 'HEAD')) : null,
  ]
  const anc = run('git', [
    '-C',
    primaryRepo,
    'merge-base',
    '--is-ancestor',
    wt.head,
    MERGE_BASE_REF,
  ])
  const st = run('git', [
    '--no-optional-locks',
    '-C',
    path,
    'status',
    '--porcelain=v1',
    '--untracked-files=normal',
  ])
  const ct = run('git', ['-C', primaryRepo, 'log', '-1', '--format=%ct', wt.head])
  const commitMs =
    ct.status === 0 && /^\d+$/.test(ct.stdout.trim()) ? Number(ct.stdout.trim()) * 1000 : null
  const known = [...stamps, commitMs].filter((s): s is number => s !== null)
  return {
    path,
    branch: wt.branch,
    head: wt.head,
    isPrimary: false,
    locked: wt.locked,
    merged: anc.status === 0 ? true : anc.status === 1 ? false : null,
    // This collector removes merged worktrees only: without a tip the planner keeps every unmerged one.
    branchTip: null,
    dirty: st.status === 0 ? st.stdout.trim().length > 0 : null,
    operationInProgress: gitDir ? IN_PROGRESS_MARKERS.some(m => existsSync(join(gitDir, m))) : null,
    lastActivityMs: commitMs === null ? null : Math.max(...known),
  }
}

export interface StaleGcOptions {
  primaryRepo: string
  worktreesRoot: string
  apply: boolean
  maxRemovals?: number
  minAgeMs?: number
}
export interface StaleGcReport {
  skipped: string | null
  /** Merged, non-held `agents/*` worktrees under the root that were eligible for a probe. */
  candidates: number
  probed: number
  /** Prune-planned paths (dry run) or paths removed (apply). */
  pruned: string[]
  kept: WorktreePlanEntry[]
  failed: Array<{ path: string; error: string }>
  errors: string[]
}

function holdersOrNull(deps: GcDeps, errors: string[]): LiveHolders | null {
  try {
    const registry = deps.readRegistry()
    const scan: ProcessScan = deps.scanProcesses()
    return { registry, processes: scan.processes }
  } catch (err) {
    errors.push(`liveness unavailable (keeping every worktree): ${(err as Error).message}`)
    return null
  }
}

/** Bounded, fail-closed removal of merged + clean + idle `agents/*` worktrees (see module doc). */
export function gcStaleAgentWorktrees(deps: GcDeps, opts: StaleGcOptions): StaleGcReport {
  const maxRemovals = opts.maxRemovals ?? STALE_GC_MAX_REMOVALS
  const minAgeMs = opts.minAgeMs ?? STALE_GC_MIN_AGE_MS
  const primaryRepo = canonical(opts.primaryRepo)
  const worktreesRoot = canonical(opts.worktreesRoot)
  const report: StaleGcReport = {
    skipped: null,
    candidates: 0,
    probed: 0,
    pruned: [],
    kept: [],
    failed: [],
    errors: [],
  }
  const git = (args: string[]): RunResult => deps.run('git', ['-C', primaryRepo, ...args])
  const baseArgs = ['rev-parse', '--verify', '--quiet', `${MERGE_BASE_REF}^{commit}`]
  const base = git(baseArgs)
  if (base.status !== 0)
    return { ...report, skipped: `${MERGE_BASE_REF} unresolvable: ${failure(baseArgs, base)}` }
  const listArgs = ['worktree', 'list', '--porcelain']
  const listed = git(listArgs)
  if (listed.status !== 0) return { ...report, skipped: failure(listArgs, listed) }
  const mergedArgs = [
    'for-each-ref',
    '--merged',
    MERGE_BASE_REF,
    '--format=%(refname:short)',
    'refs/heads/agents',
  ]
  const mergedRun = git(mergedArgs)
  if (mergedRun.status !== 0) return { ...report, skipped: failure(mergedArgs, mergedRun) }
  const merged = new Set(mergedRun.stdout.split('\n').filter(Boolean))
  const candidates = parseWorktreePorcelain(listed.stdout).filter(
    (wt, i) =>
      i > 0 &&
      !wt.prunable &&
      !wt.locked &&
      wt.head !== null &&
      wt.branch !== null &&
      wt.branch.startsWith('agents/') &&
      !isHeldBranch(wt.branch) &&
      merged.has(wt.branch) &&
      existsSync(wt.path) &&
      within(canonical(wt.path), worktreesRoot) &&
      canonical(wt.path) !== worktreesRoot,
  )
  report.candidates = candidates.length
  if (candidates.length === 0 || maxRemovals < 1) return report
  const holders = holdersOrNull(deps, report.errors)
  if (!holders) return { ...report, skipped: 'liveness unavailable' }
  const plan = (wt: (typeof candidates)[number], h: LiveHolders): WorktreePlanEntry => {
    const facts = probeWorktreeFacts(deps.run, primaryRepo, { ...wt, head: wt.head as string })
    return planWorktreeGc({
      worktrees: [facts],
      worktreesRoot,
      primaryRepo,
      holders: h,
      now: deps.now(),
      minAgeMs,
    })[0]!
  }
  for (const wt of candidates) {
    if (
      report.pruned.length >= maxRemovals ||
      report.probed >= maxRemovals * STALE_GC_PROBES_PER_REMOVAL
    )
      break
    report.probed++
    const first = plan(wt, holders)
    if (first.action !== 'prune') {
      report.kept.push(first)
      continue
    }
    if (!opts.apply) {
      report.pruned.push(first.path)
      continue
    }
    // Re-verify with fresh liveness + facts right before removal: a worker may have claimed it meanwhile.
    const freshHolders = holdersOrNull(deps, report.errors)
    const fresh = freshHolders ? plan(wt, freshHolders) : null
    if (!fresh || fresh.action !== 'prune' || fresh.head !== first.head) {
      report.failed.push({
        path: first.path,
        error: `re-verification kept it: ${fresh?.reasons.join(',') || 'liveness'}`,
      })
      continue
    }
    // Never --force: git itself refuses a worktree that turned dirty or locked after the probe.
    const rmArgs = ['worktree', 'remove', first.path]
    const rm = git(rmArgs)
    if (rm.status === 0) report.pruned.push(first.path)
    else report.failed.push({ path: first.path, error: failure(rmArgs, rm) })
  }
  if (opts.apply && report.pruned.length > 0) {
    const pr = git(['worktree', 'prune'])
    if (pr.status !== 0) report.errors.push(failure(['worktree', 'prune'], pr))
  }
  return report
}
