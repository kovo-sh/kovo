/**
 * TURN-KILLER-AUTOMATIONS b: `$0` wait until named branches have landed on `<remote>/main`.
 *
 * DAG jobs declaring `"waitForMergedBranch": "agents/<branch>"` (or an array) block here before starting:
 * pure git reads + a periodic `git fetch`, zero LLM calls. "Landed" is the ONE landed-on-main primitive
 * (landed-on-main.mts, QA 77b38ef76): own commits past the fork point AND the tip reachable from `<remote>/main` (merge
 * or fast-forward; a fresh cut with no own commits never counts), or a merge-train MERGED record naming this branch
 * AND this tip. A tip this checker saw off main earlier stays bound after the ref is deleted; a bare merge subject
 * never counts. Stream names are reused (QA 05f8bdf44): a landed tip committed before the checker's `registeredAt`
 * (and never seen off main by it) is a past use of the name, so the wait goes on. Fails closed: timeout, abort, and a missing (never pushed or deleted) unmerged branch never report
 * landed.
 * Progress lines: `WAIT_MERGED_<TAG> <json>` (START, BRANCH_LANDED, FETCH_FAILED, SATISFIED, MISSING,
 * TIMEOUT, ABORTED). `pollMs` / `timeoutMs` are operator budgets: required, no built-in defaults.
 */
import { execFile } from 'node:child_process'
import {
  type LandingRecord,
  landedOnMain,
  readTrainLandingRecords,
  spawnGitRun,
  trainQueueFile,
} from './landed-on-main.mts'

export type MergeCheck =
  | { kind: 'merged'; via: 'ancestry' | 'landing-record'; tip: string }
  | { kind: 'pending'; tip: string }
  | { kind: 'missing' }

/** `round` increments once per poll, so a checker can refresh (fetch) once per round, not per branch. */
export type CheckMerged = (branch: string, round: number) => MergeCheck | Promise<MergeCheck>

export type WaitMergedResult =
  | { status: 'satisfied'; branches: string[]; rounds: number; elapsedMs: number }
  | { status: 'timeout'; pending: string[]; rounds: number; elapsedMs: number }
  | { status: 'missing'; branch: string; rounds: number; elapsedMs: number }
  | { status: 'aborted'; pending: string[]; rounds: number; elapsedMs: number }

export interface WaitMergedOptions {
  branches: string | readonly string[]
  repoDir: string
  pollMs: number
  timeoutMs: number
  signal?: AbortSignal
  /** Injected for tests; defaults to `createGitMergeChecker({ repoDir, remote, registeredAt: <start> })`. */
  checkMerged?: CheckMerged
  remote?: string
  now?: () => number
  sleep?: (ms: number, signal: AbortSignal | undefined) => Promise<void>
  log?: (line: string) => void
}

export class WaitMergedUsageError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'WaitMergedUsageError'
  }
}

/** Stdout ceiling per git read; overflow is a git failure surfaced to the caller (fail closed). */
const WAIT_MERGED_GIT_MAX_BUFFER_BYTES = 64 * 1024 * 1024

export const formatWaitMergedLine = (tag: string, fields: Record<string, unknown>): string =>
  `WAIT_MERGED_${tag} ${JSON.stringify(fields)}`

export function normalizeWaitBranches(raw: unknown): string[] {
  const list = typeof raw === 'string' ? [raw] : raw
  if (!Array.isArray(list) || list.length === 0)
    throw new WaitMergedUsageError('waitForMergedBranch must be a branch name or a non-empty array')
  const out: string[] = []
  for (const b of list) {
    if (typeof b !== 'string' || !b.trim() || b !== b.trim() || b.startsWith('-'))
      throw new WaitMergedUsageError(
        `waitForMergedBranch: invalid branch name ${JSON.stringify(b)}`,
      )
    if (!out.includes(b)) out.push(b)
  }
  return out
}

function abortableSleep(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise(resolve => {
    if (signal?.aborted) return resolve()
    const done = () => {
      clearTimeout(timer)
      signal?.removeEventListener('abort', done)
      resolve()
    }
    const timer = setTimeout(done, ms)
    signal?.addEventListener('abort', done, { once: true })
  })
}

export async function waitForMergedBranches(opts: WaitMergedOptions): Promise<WaitMergedResult> {
  const branches = normalizeWaitBranches(opts.branches)
  const { pollMs, timeoutMs, signal } = opts
  if (!Number.isFinite(pollMs) || pollMs <= 0)
    throw new WaitMergedUsageError(`pollMs must be a positive number (got ${pollMs})`)
  if (!Number.isFinite(timeoutMs) || timeoutMs < 0)
    throw new WaitMergedUsageError(`timeoutMs must be a non-negative number (got ${timeoutMs})`)
  const now = opts.now ?? Date.now
  const sleep = opts.sleep ?? abortableSleep
  const log = opts.log ?? ((line: string) => void process.stderr.write(`${line}\n`))
  const start = now()
  const checkMerged =
    opts.checkMerged ??
    createGitMergeChecker({
      repoDir: opts.repoDir,
      remote: opts.remote,
      registeredAt: new Date(start).toISOString(),
      log,
    })

  const elapsed = () => now() - start
  const pending = [...branches]
  let rounds = 0
  log(formatWaitMergedLine('START', { branches, pollMs, timeoutMs }))
  const aborted = (): WaitMergedResult => {
    const r = { status: 'aborted' as const, pending: [...pending], rounds, elapsedMs: elapsed() }
    log(formatWaitMergedLine('ABORTED', { pending: r.pending, rounds, elapsedMs: r.elapsedMs }))
    return r
  }

  for (;;) {
    if (signal?.aborted) return aborted()
    rounds += 1
    for (const branch of [...pending]) {
      const check = await checkMerged(branch, rounds)
      if (signal?.aborted) return aborted()
      if (check.kind === 'merged') {
        pending.splice(pending.indexOf(branch), 1)
        log(
          formatWaitMergedLine('BRANCH_LANDED', { branch, via: check.via, tip: check.tip, rounds }),
        )
      } else if (check.kind === 'missing') {
        const r = { status: 'missing' as const, branch, rounds, elapsedMs: elapsed() }
        log(formatWaitMergedLine('MISSING', { branch, rounds, elapsedMs: r.elapsedMs }))
        return r
      } else if (check.kind !== 'pending') {
        const never: never = check
        throw new Error(`unknown merge check ${JSON.stringify(never)}`)
      }
    }
    if (pending.length === 0) {
      const r = { status: 'satisfied' as const, branches, rounds, elapsedMs: elapsed() }
      log(formatWaitMergedLine('SATISFIED', { branches, rounds, elapsedMs: r.elapsedMs }))
      return r
    }
    const spent = elapsed()
    if (spent >= timeoutMs) {
      log(formatWaitMergedLine('TIMEOUT', { pending, rounds, elapsedMs: spent, timeoutMs }))
      return { status: 'timeout', pending: [...pending], rounds, elapsedMs: spent }
    }
    await sleep(Math.min(pollMs, timeoutMs - spent), signal)
  }
}

interface GitResult {
  code: number
  stdout: string
  stderr: string
}

function runGit(repoDir: string, args: readonly string[]): Promise<GitResult> {
  return new Promise(resolve => {
    execFile(
      'git',
      ['-C', repoDir, ...args],
      { encoding: 'utf8', maxBuffer: WAIT_MERGED_GIT_MAX_BUFFER_BYTES },
      (err, stdout, stderr) => {
        const e = err as (Error & { code?: unknown }) | null
        const code = e === null ? 0 : typeof e.code === 'number' ? e.code : -1
        const errText = String(stderr ?? '').trim() || (e?.message ?? '')
        resolve({ code, stdout: String(stdout ?? ''), stderr: errText })
      },
    )
  })
}

const firstLine = (s: string) => s.split(/\r?\n/)[0] ?? ''

export class WaitMergedGitError extends Error {
  constructor(args: readonly string[], r: GitResult) {
    super(`git ${args.join(' ')} exited ${r.code}: ${firstLine(r.stderr)}`)
    this.name = 'WaitMergedGitError'
  }
}

export const isLandingSubject = (subject: string, branch: string): boolean =>
  subject === `Merge ${branch} (merge batch)` ||
  subject === `Merge branch '${branch}'` ||
  subject.startsWith(`Merge branch '${branch}' into `)

/**
 * Real git checker. Each round: one `git fetch --prune <remote>` (failure is logged as FETCH_FAILED and the round
 * reads the last fetched refs) and one read of the merge-train landing records, then per branch the landed-on-main
 * primitive over `refs/remotes/<remote>/<b>` (else `refs/heads/<b>`) vs `<remote>/main`. Any git failure other than
 * "not an ancestor" / "ref absent" throws (fail closed, never "merged").
 */
export function createGitMergeChecker(opts: {
  repoDir: string
  remote?: string
  mainBranch?: string
  fetch?: boolean
  /** ISO-8601 instant the wait was registered: the landing freshness anchor (see header). */
  registeredAt: string
  /** Merge-train MERGED records; default: the train queue file (merge-train-queue-store.mts queuePath()). */
  landingRecords?: () => Promise<readonly LandingRecord[]>
  log: (line: string) => void
}): CheckMerged {
  const { repoDir, log } = opts
  const remote = opts.remote ?? 'origin'
  const mainRef = `refs/remotes/${remote}/${opts.mainBranch ?? 'main'}`
  const loadRecords =
    opts.landingRecords ?? (async () => readTrainLandingRecords(await trainQueueFile(process.env)))
  const git = spawnGitRun(repoDir)
  let fetchedRound = 0
  let records: readonly LandingRecord[] = []
  /** Per branch: a tip seen NOT on main (own commits proven then); binds a later fast-forward / deleted ref. */
  const witnessed = new Map<string, string>()

  return async (branch, round) => {
    if (fetchedRound !== round) {
      fetchedRound = round
      if (opts.fetch !== false) {
        const r = await runGit(repoDir, ['fetch', '--quiet', '--prune', '--no-tags', remote])
        if (r.code !== 0)
          log(
            formatWaitMergedLine('FETCH_FAILED', {
              remote,
              code: r.code,
              error: firstLine(r.stderr),
            }),
          )
      }
      records = await loadRecords()
    }
    const v = landedOnMain(
      {
        branch,
        tipRefs: [`refs/remotes/${remote}/${branch}`, `refs/heads/${branch}`],
        mainRefs: [mainRef],
        landingRecords: records,
        witnessedTip: witnessed.get(branch) ?? null,
        freshness: { kind: 'committed-since', since: opts.registeredAt },
      },
      git,
    )
    switch (v.kind) {
      case 'landed':
        return {
          kind: 'merged',
          via: v.via === 'landing-record' ? 'landing-record' : 'ancestry',
          tip: v.tip,
        }
      case 'main_absent':
        throw new WaitMergedGitError(['rev-parse', mainRef], {
          code: 1,
          stdout: '',
          stderr: 'main ref absent',
        })
      case 'pending':
        if (v.reason === 'not_on_main') witnessed.set(branch, v.tip)
        return { kind: 'pending', tip: v.tip }
      case 'no_own_commits':
        return { kind: 'pending', tip: v.tip }
      case 'missing':
        return { kind: 'missing' }
      default: {
        const never: never = v
        throw new Error(`unknown landing verdict ${JSON.stringify(never)}`)
      }
    }
  }
}
