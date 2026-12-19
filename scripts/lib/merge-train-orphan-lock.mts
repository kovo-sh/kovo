/**
 * The merge-train orphan sweep's shared git readers and its one --status ledger writer.
 *
 * Orphan repairs take no cross-bot subsystem lock (subsystem-bot-lock.mts) and never wait on one: each repair edits
 * only its own `agents/<stream>` branch, so a post-merge P0 fix-forward, the coord-backlog drainer or another orphan
 * repair holding the same files never defers it. A real clash with another landing is caught where it lands (the
 * merge gate and the train's conflict check), and a conflict re-arms the repair by data
 * (merge-train-orphan-budget.mts). The per-stream repair claim (kovo-dispatch-repair-claim.mts) still keeps
 * one owner per branch.
 */
import { appendDispatchRejection } from './dispatch-rejections.mts'
import {
  type LandedOnMain,
  LandedOnMainGitError,
  type LandedOnMainQuery,
  landedOnMain,
  spawnGitRun,
} from './landed-on-main.mts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { resolveStateDir } from './post-merge-review-ledger.mts'

type Env = Record<string, string | undefined>
type Say = (line: string) => void

/**
 * Trimmed stdout of a git read that exited 0; null on any other end (a non-zero exit, kill or spawn fault: callers
 * treat it as unreadable, never as an answer).
 */
export function git(repo: string, args: readonly string[]): string | null {
  const r = gitVerdict(trainGit(repo, args, process.env), `git ${args[0] ?? ''}`, [0])
  return r.kind === 'verdict' ? r.stdout.trim() : null
}

/** `a` is an ancestor of `b` (exit 0 / 1); null: git named no verdict (fault or another exit). */
export function ancestry(repo: string, a: string, b: string): boolean | null {
  const run = trainGit(repo, ['merge-base', '--is-ancestor', a, b], process.env)
  const r = gitVerdict(run, 'git merge-base --is-ancestor', [0, 1])
  return r.kind === 'verdict' ? r.code === 0 : null
}

/** Sorted paths `head` changed against its fork point with `base` (null: unreadable). */
export function changedFiles(repo: string, base: string, head: string): string[] | null {
  const out = git(repo, ['diff', '--name-only', '-z', '--no-renames', `${base}...${head}`])
  return out === null ? null : out.split('\0').filter(Boolean).sort()
}

/**
 * Paths a landed train ticket changed: its tip against the base the ONE landed-on-main primitive names
 * (landed-on-main.mts, QA 77b38ef76; merge or fast-forward). The train witnessed the ticket sha off main when it was
 * enqueued; the branch ref (and its reflog fork point, a fast-forward's base) is consulted only while it still names
 * that sha. Null when the ticket is not on main, no git fact names its base, or git failed (callers: unreadable).
 */
export function landedChangedFiles(
  repo: string,
  t: { readonly branch: string; readonly sha: string },
): string[] | null {
  const tipRef = `refs/heads/${t.branch}`
  const query: LandedOnMainQuery = {
    branch: t.branch,
    tipRefs: git(repo, ['rev-parse', '--verify', '--quiet', tipRef]) === t.sha ? [tipRef] : [],
    mainRefs: ['refs/heads/main'],
    landingRecords: [],
    witnessedTip: t.sha,
    freshness: { kind: 'exact-tip', tip: t.sha },
  }
  let v: LandedOnMain
  try {
    v = landedOnMain(query, spawnGitRun(repo))
  } catch (err) {
    if (err instanceof LandedOnMainGitError) return null // a failed git read: unreadable, never a landing
    throw err
  }
  return v.kind === 'landed' && v.base !== null ? changedFiles(repo, v.base, t.sha) : null
}

/** Append one record to the --status silent-failure ledger (a write failure is printed). */
export function recordOrphanRepairFailure(env: Env, rec: Record<string, unknown>, say: Say): void {
  const dir = resolveStateDir(env as NodeJS.ProcessEnv)
  const code = appendDispatchRejection(dir, rec) // the one ledger writer (dispatch-rejections.mts)
  if (code !== null) say(`merge-train: ORPHAN_REPAIR_LEDGER_WRITE_FAILED dir=${dir} error=${code}`)
}
