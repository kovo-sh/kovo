/**
 * REPO-SYNC-DESIGN (a): automatic, bounded shallow re-sync of a project's linked GitHub repos at scan
 * start (before threat model / discovery / code audit), pinning the exact scanned HEAD SHA on the run.
 *
 * - Reuses the single authoritative `resyncProjectRepo` primitive (shallow `historyDepth: 1`, spec
 *   invalidation on SHA change, spec re-extraction skipped when HEAD is unchanged).
 * - "Linked GitHub repo" = a mounted `<owner>/<repo>` checkout created by the GitHub sync (its single `.git`
 *   origin URL path ends in `/<owner>/<repo>(.git)`). Benchmark / local-lab copies (no `.git` or a foreign
 *   origin) are never touched.
 * - Never fails a scan: sync errors (offline, rate limit, expired PAT, timeout) fall back to the cached
 *   clone with a `repo.scan_sync_warning` (no record when the sync left no clone); a missing credential emits a quiet `repo.scan_sync_notice`.
 *   Only a run-level abort propagates.
 * - Opt-out: `KOVO_SKIP_SCAN_REPO_SYNC=1`.
 */
import { execFile } from 'node:child_process'
import { existsSync, lstatSync } from 'node:fs'
import { join } from 'node:path'
import { runtimeConfigEnv } from '../core/config/index.ts'
import { type FixedOrHidden, hiddenText, type HiddenText, hideSecrets, type RunEventWriter } from '../core/redact/hidden-text.ts'
import { resolveBoundedBudgetCap, resolveStartupConcurrency, runBoundedParallel, settledValuesOrThrow } from '../run-safety-budgets.ts'
import { hasGithubPat } from '../github-auth.ts'
import { listMountedRepos, projectReposDir } from './github-repo-sync.ts'
import { readGitConfigFileValues } from './github-repo-sync-git.ts'
import type { GithubSyncOptions } from './github-repo-sync.ts'
import { isErr, type Result } from '../core/fx/result.ts'
import { repoRestoreError, type RepoRestoreFailed } from './github-repo-sync-types.ts'
import { resyncProjectRepo } from './project-repo-resync.ts'
import type { ProjectRepoResyncOptions, ProjectRepoResyncResult, ProjectRepoResyncStore } from './project-repo-resync.ts'

const PER_REPO_TIMEOUT_DEFAULT = 30_000
const TOTAL_TIMEOUT_DEFAULT = 60_000
const TIMEOUT_HARD_CEILING = 600_000
/** Extra grace after the abort signal fires before a non-cooperative sync is abandoned. */
const ABANDON_GRACE = 2_000
const RECORDED_EVENT_KINDS = ['repo.scan_synced', 'repo.scan_sync_notice'] as const

export type ScanStartRepoSyncStore = ProjectRepoResyncStore & {
  readonly client: { prepare(sql: string): { get(...params: string[]): unknown } }
}

export type ScanStartResyncFn = (
  projectId: string,
  fullName: string,
  options: ProjectRepoResyncOptions,
) => Promise<Result<
  Pick<ProjectRepoResyncResult, 'fullName' | 'commitSha' | 'defaultBranch' | 'warnings' | 'specsUnchanged'>,
  RepoRestoreFailed
>>

export interface ScanStartRepoSyncOptions {
  /** The first `max` characters of an error, without the secrets the run holds when it comes. */
  shownError: (error: unknown, max: number) => HiddenText
  signal?: AbortSignal
  env?: Readonly<Record<string, string | undefined>>
  /** Forwarded to the GitHub sync (credential path, git base URL, …). */
  syncOptions?: GithubSyncOptions
  /** Injectable syncer (defaults to `resyncProjectRepo` against `store`). */
  resync?: ScanStartResyncFn
  /** Injectable credential probe (defaults to `hasGithubPat`). */
  hasCredential?: () => boolean
  perRepoTimeoutMs?: number
  totalTimeoutMs?: number
  /** Linked repos synced in parallel (default `DEFAULT_REPO_SYNC_CONCURRENCY`; env `KOVO_REPO_SYNC_CONCURRENCY`). */
  concurrency?: number
}

export interface ScanStartRepoRecord {
  fullName: string
  commitSha: string | null
  branch: string | null
  warningsCount: number
  source: 'synced' | 'cached'
  specsUnchanged?: boolean
}

export interface ScanStartSyncWarning {
  fullName: string | null
  reasonCode: 'timeout' | 'total_budget_exhausted' | 'auth' | 'rate_limited' | 'network' | 'restore_failed' | 'error'
  reason: HiddenText
  fallbackCommitSha: string | null
}

export interface ScanStartRepoSyncOutcome {
  status: 'skipped_opt_out' | 'already_recorded' | 'skipped_no_repos' | 'skipped_no_credential' | 'synced' | 'failed_open'
  repos: ScanStartRepoRecord[]
  warnings: ScanStartSyncWarning[]
  elapsedMs: number
}

interface LinkedRepo { fullName: string; dir: string }

function optedOut(env: Readonly<Record<string, string | undefined>>): boolean {
  return /^(?:1|true|yes|on)$/i.test((env.KOVO_SKIP_SCAN_REPO_SYNC ?? '').trim())
}

/** Local git reads (HEAD + config) are bounded by the same per-child timeout. */
const GIT_READ_TIMEOUT_MS = 5_000

/** Distinct `remote.origin.url` values, parsed by git itself (quotes, escapes, comments) — never by a local INI reader. */
function readOriginUrls(repoDir: string): string[] {
  const gitDir = join(repoDir, '.git')
  const configPath = join(gitDir, 'config')
  try {
    if (!lstatSync(gitDir).isDirectory() || !existsSync(configPath) || !lstatSync(configPath).isFile()) return []
  } catch {
    return [] // missing / unreadable `.git` ⇒ not a sync-created checkout
  }
  try {
    return [...new Set(readGitConfigFileValues(configPath, 'remote.origin.url', GIT_READ_TIMEOUT_MS))]
  } catch (error) {
    console.warn(`[scan-start-repo-sync] treating ${repoDir} as unlinked: ${error instanceof Error ? error.message : String(error)}`)
    return []
  }
}

/** True when the origin URL's last two pathname segments are `<owner>/<repo>` (optional `.git`, case-insensitive). */
function originMatchesRepo(origin: string, fullName: string): boolean {
  let segments: string[]
  try {
    segments = new URL(origin).pathname.split('/').filter(Boolean).map(segment => decodeURIComponent(segment))
  } catch {
    return false // scp-style / bare path / malformed escapes: never a sync-created origin
  }
  const repoSegment = segments.at(-1) ?? ''
  const repo = repoSegment.toLowerCase().endsWith('.git') ? repoSegment.slice(0, -'.git'.length) : repoSegment
  return segments.length >= 2 && `${segments.at(-2)}/${repo}`.toLowerCase() === fullName.toLowerCase()
}

/** Mounted checkouts created by the GitHub sync (exactly one origin whose path matches `<owner>/<repo>`). */
function listLinkedGithubRepos(dataDir: string, projectId: string): LinkedRepo[] {
  const reposDir = projectReposDir(dataDir, projectId)
  const linked: LinkedRepo[] = []
  for (const mountPath of listMountedRepos(reposDir)) {
    const fullName = mountPath.slice('/repos/'.length)
    const dir = join(reposDir, fullName)
    const origins = readOriginUrls(dir)
    if (origins.length === 1 && originMatchesRepo(origins[0]!, fullName)) linked.push({ fullName, dir })
  }
  return linked
}

/** The server env minus every inherited `GIT_*`: a hook / worktree / `rebase --exec` `GIT_DIR` must never redirect the HEAD pin. */
function gitReadEnv(): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(runtimeConfigEnv()).filter(([key]) => !key.startsWith('GIT_')))
}

function readCachedHead(repoDir: string): Promise<{ commitSha: string | null; branch: string | null }> {
  const git = (args: string[]) => new Promise<string | null>(resolve => {
    execFile('git', [
      '-C', repoDir,
      '-c', 'safe.directory=*',
      '-c', 'core.fsmonitor=false',
      '-c', 'core.hooksPath=/dev/null',
      '-c', 'protocol.file.allow=never',
      '-c', 'protocol.ext.allow=never',
      ...args,
    ], { encoding: 'utf8', timeout: GIT_READ_TIMEOUT_MS, env: gitReadEnv() }, (err, stdout) => resolve(err ? null : stdout.trim() || null))
  })
  if (!existsSync(join(repoDir, '.git'))) return Promise.resolve({ commitSha: null, branch: null })
  return Promise.all([git(['rev-parse', '--short', 'HEAD']), git(['rev-parse', '--abbrev-ref', 'HEAD'])])
    .then(([commitSha, branch]) => ({ commitSha, branch: branch === 'HEAD' ? null : branch }))
}

/** Node/undici system error codes (`error.code`) that mean the remote was unreachable. */
const NETWORK_ERROR_CODES: Readonly<Record<string, true>> = {
  ENOTFOUND: true, EAI_AGAIN: true, ECONNREFUSED: true, ECONNRESET: true, ETIMEDOUT: true, ENETUNREACH: true,
  EHOSTUNREACH: true, UND_ERR_CONNECT_TIMEOUT: true, UND_ERR_SOCKET: true,
}

/**
 * Classify a sync failure from typed fields on the error and its `cause` chain (HTTP `status`, system `code`), never from
 * the message prose; anything untyped is `error` and its message, secrets hidden, stays the human-facing `reason`.
 */
function classifyFailure(error: unknown, timedOut: boolean): ScanStartSyncWarning['reasonCode'] {
  if (timedOut) return 'timeout'
  const seen = new Set<unknown>()
  for (let cur: unknown = error; cur && typeof cur === 'object' && !seen.has(cur); cur = (cur as { cause?: unknown }).cause) {
    seen.add(cur)
    const { status, code } = cur as { status?: unknown; code?: unknown }
    if (status === 429) return 'rate_limited'
    if (status === 401 || status === 403) return 'auth'
    if (typeof code === 'string' && Object.hasOwn(NETWORK_ERROR_CODES, code)) return 'network'
  }
  return 'error'
}

/** Characters of an error that a warning shows. */
const REASON_CHARS = 240

function alreadyRecorded(store: ScanStartRepoSyncStore, runId: string): boolean {
  try {
    return Boolean(store.client
      .prepare(`SELECT 1 FROM events WHERE run_id = ? AND kind IN (${RECORDED_EVENT_KINDS.map(() => '?').join(', ')}) LIMIT 1`)
      .get(runId, ...RECORDED_EVENT_KINDS))
  } catch {
    return false // unreadable event log ⇒ re-sync (idempotent) rather than skip pinning the SHA
  }
}

function emit<const M extends string>(
  store: RunEventWriter, runId: string, kind: string, message: FixedOrHidden<M>, detail: Record<string, unknown>,
): void {
  try {
    store.event(runId, kind, message, detail)
  } catch (error) {
    // Telemetry must never fail a scan; surface the write failure on stderr instead of dropping it.
    console.warn(`[scan-start-repo-sync] failed to record ${kind}: ${error instanceof Error ? error.message : String(error)}`)
  }
}

async function syncOneBounded(
  resync: ScanStartResyncFn,
  projectId: string,
  repo: LinkedRepo,
  previousCommitSha: string | null,
  timeoutMs: number,
  timeout: AbortSignal,
  runSignal: AbortSignal | undefined,
  syncOptions: GithubSyncOptions,
): Promise<Awaited<ReturnType<ScanStartResyncFn>>> {
  const signal = runSignal ? AbortSignal.any([runSignal, timeout]) : timeout
  let abandonTimer: NodeJS.Timeout | undefined
  const abandoned = new Promise<never>((_, reject) => {
    abandonTimer = setTimeout(() => reject(new Error(`Repo sync exceeded ${timeoutMs}ms.`)), timeoutMs + ABANDON_GRACE)
    abandonTimer.unref?.()
  })
  try {
    return await Promise.race([
      resync(projectId, repo.fullName, {
        ...syncOptions,
        signal,
        cloneTimeoutMs: Math.min(syncOptions.cloneTimeoutMs ?? timeoutMs, timeoutMs),
        previousCommitSha,
        skipSpecsIfUnchanged: true,
      }),
      abandoned,
    ])
  } finally {
    clearTimeout(abandonTimer)
  }
}

/**
 * Refresh every linked GitHub repo for `run.projectId` at scan start and pin the scanned HEAD SHAs on
 * the run (`repo.scan_synced`). Idempotent per run (resumes do not re-sync). Throws only on run abort;
 * any other unexpected failure is recorded as a structured `repo.scan_sync_warning` and the scan proceeds.
 */
export async function syncLinkedReposAtScanStart(
  store: ScanStartRepoSyncStore,
  run: { id: string; projectId: string },
  options: ScanStartRepoSyncOptions,
): Promise<ScanStartRepoSyncOutcome> {
  const startedAt = Date.now()
  try {
    return await syncLinkedReposUnguarded(store, run, options, startedAt)
  } catch (error) {
    if (options.signal?.aborted) throw options.signal.reason ?? error
    const warning: ScanStartSyncWarning = {
      fullName: null,
      reasonCode: 'error',
      reason: options.shownError(error, REASON_CHARS),
      fallbackCommitSha: null,
    }
    emit(store, run.id, 'repo.scan_sync_warning', hiddenText`Scan-start repo sync failed open: ${warning.reason}`, { ...warning })
    return { status: 'failed_open', repos: [], warnings: [warning], elapsedMs: Date.now() - startedAt }
  }
}

async function syncLinkedReposUnguarded(
  store: ScanStartRepoSyncStore,
  run: { id: string; projectId: string },
  options: ScanStartRepoSyncOptions,
  startedAt: number,
): Promise<ScanStartRepoSyncOutcome> {
  const env = options.env ?? process.env
  const outcome = (status: ScanStartRepoSyncOutcome['status'], repos: ScanStartRepoRecord[] = [], warnings: ScanStartSyncWarning[] = []): ScanStartRepoSyncOutcome =>
    ({ status, repos, warnings, elapsedMs: Date.now() - startedAt })
  if (optedOut(env)) return outcome('skipped_opt_out')
  if (alreadyRecorded(store, run.id)) return outcome('already_recorded')

  const linked = listLinkedGithubRepos(store.directory, run.projectId)
  if (linked.length === 0) return outcome('skipped_no_repos')

  const syncOptions = options.syncOptions ?? {}
  const hasCredential = options.hasCredential
    ?? (() => hasGithubPat({ dataDir: store.directory, ...(syncOptions.patPath !== undefined ? { patPath: syncOptions.patPath } : {}) }))
  if (!hasCredential()) {
    const cached: ScanStartRepoRecord[] = []
    for (const repo of linked) {
      const head = await readCachedHead(repo.dir)
      cached.push({ fullName: repo.fullName, ...head, warningsCount: 0, source: 'cached' })
    }
    emit(store, run.id, 'repo.scan_sync_notice',
      hiddenText`GitHub is not connected; scanning ${cached.length} cached ${cached.length === 1 ? 'repo' : 'repos'} without refresh.`,
      { reason: 'no_github_credential', repos: cached, elapsedMs: Date.now() - startedAt })
    return outcome('skipped_no_credential', cached)
  }

  const resync: ScanStartResyncFn = options.resync ?? ((projectId, fullName, opts) => resyncProjectRepo(store, projectId, fullName, opts))
  const perRepoMs = resolveBoundedBudgetCap(options.perRepoTimeoutMs, 'KOVO_SCAN_REPO_SYNC_PER_REPO_TIMEOUT_MS', PER_REPO_TIMEOUT_DEFAULT, TIMEOUT_HARD_CEILING, env)
  const totalMs = resolveBoundedBudgetCap(options.totalTimeoutMs, 'KOVO_SCAN_REPO_SYNC_TOTAL_TIMEOUT_MS', TOTAL_TIMEOUT_DEFAULT, TIMEOUT_HARD_CEILING, env)
  const deadline = startedAt + totalMs
  const concurrency = resolveStartupConcurrency('repoSyncConcurrency', {
    ...(options.concurrency !== undefined ? { explicit: options.concurrency } : {}),
    env,
  })

  // Bounded parallel fan-out (SPEEDUP-DYAD d): each repo is independent (own clone dir + repo
  // operation lock; the project disk-quota commit is serialized inside the GitHub sync), and
  // records/warnings are re-assembled in linked order so pinned output stays deterministic.
  const settled = await runBoundedParallel(linked, concurrency, async (repo): Promise<{
    record?: ScanStartRepoRecord
    warning?: ScanStartSyncWarning
  }> => {
    options.signal?.throwIfAborted()
    const name = hideSecrets(repo.fullName, [])
    const before = await readCachedHead(repo.dir)
    const remaining = deadline - Date.now()
    const attemptStartedAt = Date.now()
    const budgetMs = Math.min(perRepoMs, remaining)
    let timeout: AbortSignal | undefined
    try {
      if (remaining <= 0) throw new Error(`Scan-start repo sync total budget (${totalMs}ms) exhausted.`)
      timeout = AbortSignal.timeout(budgetMs)
      const resynced = await syncOneBounded(resync, run.projectId, repo, before.commitSha, budgetMs, timeout, options.signal, syncOptions)
      if (isErr(resynced)) {
        // Also said when the run stops meanwhile: nothing else names the last copy.
        const { backupDir } = resynced.error
        const kept = hideSecrets(backupDir, [])
        const warning: ScanStartSyncWarning = {
          fullName: repo.fullName, reasonCode: resynced.error.kind,
          reason: options.shownError(repoRestoreError(resynced.error), REASON_CHARS),
          fallbackCommitSha: null,
        }
        emit(store, run.id, 'repo.scan_sync_warning',
          hiddenText`Could not refresh ${name}, and its source is not scanned: the old clone could not be put back and is kept in ${kept}.`,
          { ...warning, backupDir })
        return { warning }
      }
      const synced = resynced.value
      return {
        record: {
          fullName: synced.fullName,
          commitSha: synced.commitSha,
          branch: synced.defaultBranch,
          warningsCount: synced.warnings.length,
          source: 'synced',
          specsUnchanged: synced.specsUnchanged,
        },
      }
    } catch (error) {
      if (options.signal?.aborted) throw options.signal.reason ?? error
      // The per-repo timeout signal is authoritative: libuv's monotonic timer and the wall clock truncate
      // to ms at different phases, so the abort can fire at 79ms wall-clock for an 80ms budget. The
      // wall-clock check is kept only for syncers that fail on their own (e.g. git child timeout) a tick
      // before the signal timer lands.
      const timedOut = remaining > 0 && (timeout?.aborted === true || Date.now() - attemptStartedAt >= budgetMs)
      const fallback = await readCachedHead(repo.dir)
      const at = fallback.commitSha ? hiddenText` at ${hideSecrets(fallback.commitSha, [])}` : ''
      const warning: ScanStartSyncWarning = {
        fullName: repo.fullName,
        reasonCode: remaining <= 0 ? 'total_budget_exhausted' : classifyFailure(error, timedOut),
        reason: options.shownError(error, REASON_CHARS),
        fallbackCommitSha: fallback.commitSha,
      }
      emit(store, run.id, 'repo.scan_sync_warning',
        hiddenText`Could not refresh ${name} (${warning.reasonCode}); scanning cached clone${at}.`,
        { ...warning })
      return { record: { fullName: repo.fullName, ...fallback, warningsCount: 0, source: 'cached' }, warning }
    }
  }, options.signal ? { signal: options.signal } : {})
  options.signal?.throwIfAborted()
  // Only an abort escapes a per-repo task (every other failure falls back to the cached clone).
  const perRepo = settledValuesOrThrow(settled)
  const repos: ScanStartRepoRecord[] = perRepo.flatMap(entry => entry.record ? [entry.record] : [])
  const warnings: ScanStartSyncWarning[] = perRepo.flatMap(entry => entry.warning ? [entry.warning] : [])

  const elapsedMs = Date.now() - startedAt
  const pinned = hideSecrets(repos.map(r => [r.fullName, r.commitSha].filter(Boolean).join('@')).join(', '), [])
  const linkedRepos = repos.length === 1 ? 'repo' : 'repos'
  emit(store, run.id, 'repo.scan_synced', hiddenText`Scan pinned ${repos.length} linked ${linkedRepos}: ${pinned}.`, {
    repos,
    warningsCount: warnings.length,
    elapsedMs,
  })
  return { status: 'synced', repos, warnings, elapsedMs }
}
