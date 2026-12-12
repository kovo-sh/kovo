/**
 * TURN-KILLER-AUTOMATIONS b: `$0` wait until named branches have landed on `<remote>/main`.
 *
 * DAG jobs declaring `"waitForMergedBranch": "agents/<branch>"` (or an array) block here before starting:
 * pure git reads + a periodic `git fetch`, zero LLM calls. A branch counts as landed when
 *   1. ancestry: its tip is an ancestor of the main ref AND is not on main's first-parent chain (a freshly
 *      cut branch with no own commits is trivially an ancestor; that is NOT a landing), or
 *   2. merge subject: main's first-parent history carries `Merge <branch> (merge batch)` (the
 *      `scripts/merge-batch.mjs` landing subject) or git's default `Merge branch '<branch>'` — this covers
 *      squashed / rebased / deleted-after-merge branches.
 * Fails closed: timeout, abort, and a missing (never pushed or deleted) unmerged branch never report landed.
 * Progress lines: `WAIT_MERGED_<TAG> <json>` (START, BRANCH_LANDED, FETCH_FAILED, SATISFIED, MISSING,
 * TIMEOUT, ABORTED). `pollMs` / `timeoutMs` are operator budgets: required, no built-in defaults.
 */
import { execFile } from 'node:child_process'

export type MergeCheck =
  | { kind: 'merged'; via: 'ancestry' | 'merge-subject'; tip: string | null }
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
  /** Injected for tests; defaults to `createGitMergeChecker({ repoDir, remote })`. */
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
  const checkMerged =
    opts.checkMerged ?? createGitMergeChecker({ repoDir: opts.repoDir, remote: opts.remote, log })

  const start = now()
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

async function mustGit(repoDir: string, args: readonly string[]): Promise<string> {
  const r = await runGit(repoDir, args)
  if (r.code !== 0) throw new WaitMergedGitError(args, r)
  return r.stdout
}

export const isLandingSubject = (subject: string, branch: string): boolean =>
  subject === `Merge ${branch} (merge batch)` ||
  subject === `Merge branch '${branch}'` ||
  subject.startsWith(`Merge branch '${branch}' into `)

/**
 * Real git checker. Each round: one `git fetch --prune <remote>` (failure is logged as FETCH_FAILED and
 * the round reads the last fetched refs), then per branch: resolve `refs/remotes/<remote>/<b>` (else
 * `refs/heads/<b>`), ancestry vs `<remote>/main`, then the first-parent landing-subject fallback.
 * Any git failure other than "not an ancestor" / "ref absent" throws (fail closed, never "merged").
 */
export function createGitMergeChecker(opts: {
  repoDir: string
  remote?: string
  mainBranch?: string
  fetch?: boolean
  log: (line: string) => void
}): CheckMerged {
  const { repoDir, log } = opts
  const remote = opts.remote ?? 'origin'
  const mainRef = `refs/remotes/${remote}/${opts.mainBranch ?? 'main'}`
  let fetchedRound = 0

  const resolveRef = async (ref: string): Promise<string | null> => {
    const r = await runGit(repoDir, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
    if (r.code === 0) return r.stdout.trim()
    if (r.code === 1) return null
    throw new WaitMergedGitError(['rev-parse', '--verify', '--quiet', ref], r)
  }

  const isAncestor = async (a: string, b: string): Promise<boolean> => {
    const args = ['merge-base', '--is-ancestor', a, b]
    const r = await runGit(repoDir, args)
    if (r.code === 0 || r.code === 1) return r.code === 0
    throw new WaitMergedGitError(args, r)
  }

  /** True when `tip` sits on main's first-parent chain (fresh cut or fast-forward: ambiguous). */
  const onFirstParentChain = async (tip: string, main: string): Promise<boolean> => {
    const out = await mustGit(repoDir, [
      'rev-list',
      '--first-parent',
      '--parents',
      `${tip}..${main}`,
    ])
    const lines = out.trim().split('\n').filter(Boolean)
    if (lines.length === 0) return true
    return lines[lines.length - 1]!.split(' ')[1] === tip
  }

  const hasLandingSubject = async (branch: string, main: string): Promise<boolean> => {
    const subjects = await mustGit(repoDir, [
      'log',
      '--first-parent',
      '--fixed-strings',
      `--grep=${branch}`,
      '--format=%s',
      main,
    ])
    return subjects.split('\n').some(s => isLandingSubject(s, branch))
  }

  return async (branch, round) => {
    if (opts.fetch !== false && fetchedRound !== round) {
      fetchedRound = round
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
    const main = await resolveRef(mainRef)
    if (main === null)
      throw new WaitMergedGitError(['rev-parse', mainRef], {
        code: 1,
        stdout: '',
        stderr: 'main ref absent',
      })
    const tip =
      (await resolveRef(`refs/remotes/${remote}/${branch}`)) ??
      (await resolveRef(`refs/heads/${branch}`))
    if (tip !== null && (await isAncestor(tip, main)) && !(await onFirstParentChain(tip, main)))
      return { kind: 'merged', via: 'ancestry', tip }
    if (await hasLandingSubject(branch, main)) return { kind: 'merged', via: 'merge-subject', tip }
    return tip === null ? { kind: 'missing' } : { kind: 'pending', tip }
  }
}
