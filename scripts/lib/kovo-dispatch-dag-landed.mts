/**
 * Landed-upstream probe for `--dag` `dependsOn` edges (MASTER-PLAN-ASAP a). A node can exit non-zero AFTER its branch
 * already landed on the mainline (a post-merge bookkeeping warning, a post-run lease audit note): its code is on
 * `main`, so the strict `dependsOn` prerequisite is met and dependents must run instead of cascading
 * `skipped-upstream-failed`. The node itself keeps its failed status and detail.
 *
 * Wire fact only, never the row's own claim: the branch tip must carry own commits beyond the plan base (a tip the base
 * already contains is a branch that never diverged, or a stale earlier landing) AND be an ancestor of a trusted
 * mainline ref (`refs/heads/main` / `refs/remotes/origin/main`) AND not be undone by a live revert on any trusted ref
 * (`revertsCover`, the one revert-aware predicate both probes share: git's `This reverts commit <sha>` line or the
 * merge train's red-revert `Revert-of:` trailer). Ancestry alone is not a landing: a revert keeps the tip an
 * ancestor. Any missing input or git failure is `not_landed` (fail closed: the dependents are skipped as before).
 */
import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { TRUSTED_MAINLINE_REFS } from './dispatch-branch-changes.mts'
import { REVERT_OF_TRAILER_KEY } from './merge-train-red-revert-record.mts'
import { STREAM_BRANCH_PREFIX, streamKeyOf } from './merge-train-stream-key.mts'

export type BranchLanding =
  | { readonly kind: 'landed'; readonly ref: string; readonly tip: string }
  | { readonly kind: 'not_landed'; readonly reason: string }

type GitSpawn = (
  cmd: string,
  args: string[],
  opts: { encoding: 'utf8' },
) => { status: number | null; stdout: string | Buffer | null }

export interface BranchLandingWhere {
  readonly repoRoot: string | undefined
  readonly branch: string | null | undefined
  readonly baseSha: string | undefined
}

/**
 * Whether `branch`'s own commits (beyond `baseSha`) are all contained in a trusted mainline ref and no commit on any
 * trusted ref since `baseSha` reverts them (`revertsCover`: git's revert line or the red-revert `Revert-of:` range).
 */
export function branchLandedOnMainline(
  { repoRoot, branch, baseSha }: BranchLandingWhere,
  spawn: GitSpawn = nodeSpawnSync,
): BranchLanding {
  if (!repoRoot || !branch || !baseSha)
    return { kind: 'not_landed', reason: 'repo_branch_or_base_unknown' }
  const g = gitOf(repoRoot, spawn)
  const tip = g.rev(`refs/heads/${branch}`)
  if (!tip) return { kind: 'not_landed', reason: 'branch_unreadable' }
  const base = g.ancestry(tip, baseSha)
  if (base === 0) return { kind: 'not_landed', reason: 'no_own_commits' }
  if (base !== 1) return { kind: 'not_landed', reason: 'base_unreadable' }
  try {
    const refs = trustedRefs(g)
    const landedOn = refs.find(r => g.isAncestor(tip, r.head))
    if (!landedOn) return { kind: 'not_landed', reason: 'not_on_mainline' }
    const claims = mainlineRevertClaims(
      g,
      refs.map(r => g.log([`${baseSha}..${r.ref}`])),
    )
    if (revertsCover(g, claims, { sha: tip, base: baseSha }))
      return { kind: 'not_landed', reason: 'reverted_on_mainline' }
    return { kind: 'landed', ref: landedOn.ref, tip }
  } catch (err) {
    if (err instanceof GitFault) return { kind: 'not_landed', reason: `git_fault: ${err.message}` }
    throw err
  }
}

export interface RetryLandingWhere {
  readonly repoRoot: string
  /** The failed upstream's stream key (`<stream>`, branch `agents/<stream>`). */
  readonly stream: string
  /** ISO-8601 instant the DAG started: only a landing merged since then satisfies the edge. */
  readonly since: string
}

/** `agents/<stream>` itself or a numbered retry `agents/<stream>-r<N>` (N all digits); never a longer sibling name. */
function isStreamOrRetry(branch: string, base: string): boolean {
  if (branch === base) return true
  const n = branch.startsWith(`${base}-r`) ? branch.slice(base.length + 2) : ''
  return n !== '' && [...n].every(c => c >= '0' && c <= '9')
}

/** A git read that exited outside its documented verdict codes: the probe answers `not_landed` (fail closed). */
class GitFault extends Error {}

const GIT_REVERT_MARK = 'This reverts commit '
const HEX = new Set('0123456789abcdef')
const fullSha = (s: string) => s.length === 40 && [...s].every(c => HEX.has(c))

/**
 * One explicit revert a commit body names (wire fact, never the subject): git's `This reverts commit <sha>` line, or
 * the merge train's red-revert trailer `Revert-of: <pre>..<post>` / `Revert-of: <sha>` (REVERT_OF_TRAILER_KEY).
 */
type RevertClaim =
  | { readonly kind: 'commit'; readonly sha: string }
  | { readonly kind: 'range'; readonly from: string; readonly to: string }

function revertClaimsOf(body: string): RevertClaim[] {
  const claims: RevertClaim[] = []
  for (const raw of body.split('\n')) {
    const line = raw.trim()
    if (line.startsWith(GIT_REVERT_MARK)) {
      const sha = line.slice(GIT_REVERT_MARK.length, GIT_REVERT_MARK.length + 40)
      if (fullSha(sha)) claims.push({ kind: 'commit', sha })
    } else if (line.startsWith(REVERT_OF_TRAILER_KEY)) {
      const [from = '', to, ...rest] = line.slice(REVERT_OF_TRAILER_KEY.length).trim().split('..')
      if (rest.length || !fullSha(from)) continue
      if (to === undefined) claims.push({ kind: 'commit', sha: from })
      else if (fullSha(to)) claims.push({ kind: 'range', from, to })
    }
  }
  return claims
}

interface MainlineCommit {
  readonly sha: string
  readonly parents: readonly string[]
  readonly body: string
}

/** A commit whose effect a revert may undo: its own commits are `base..sha` (`base` '' = everything up to `sha`). */
interface Undoable {
  readonly sha: string
  readonly base: string
}

function gitOf(repoRoot: string, spawn: GitSpawn) {
  const git = (args: string[]) => spawn('git', ['-C', repoRoot, ...args], { encoding: 'utf8' })
  const rev = (ref: string) => {
    const r = git(['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`])
    return r.status === 0 ? String(r.stdout ?? '').trim() || null : null
  }
  /** `--is-ancestor` exit code: 0 yes, 1 no, anything else unreadable. */
  const ancestry = (a: string, b: string) => git(['merge-base', '--is-ancestor', a, b]).status
  const isAncestor = (a: string, b: string) => {
    const code = ancestry(a, b)
    if (code !== 0 && code !== 1)
      throw new GitFault(`merge-base --is-ancestor ${a} ${b} exit ${code}`)
    return code === 0
  }
  /** `x` in `from..to` (`from` '' = everything reachable from `to`). */
  const inRange = (x: string, from: string, to: string) =>
    isAncestor(x, to) && (from === '' || !isAncestor(x, from))
  /** Newest-first commits of `git log <args>`. */
  const log = (args: string[]): MainlineCommit[] => {
    const r = git(['log', '--format=%H%x1f%P%x1f%B%x1e', ...args, '--'])
    if (r.status !== 0) throw new GitFault(`git log ${args.join(' ')} exit ${r.status}`)
    const commits: MainlineCommit[] = []
    for (const rec of String(r.stdout ?? '').split('\x1e')) {
      const [sha = '', parents = '', body = ''] = (rec.startsWith('\n') ? rec.slice(1) : rec).split(
        '\x1f',
      )
      if (sha) commits.push({ sha, parents: parents.split(' ').filter(Boolean), body })
    }
    return commits
  }
  /** The first parent of a named commit ('' = root), null when the name is no commit in this repo. */
  const firstParent = (sha: string): string | null => {
    if (!rev(sha)) return null
    const r = git(['rev-list', '--max-count=1', '--parents', sha])
    if (r.status !== 0) throw new GitFault(`rev-list --parents ${sha} exit ${r.status}`)
    return (
      String(r.stdout ?? '')
        .trim()
        .split(' ')[1] ?? ''
    )
  }
  return { rev, ancestry, isAncestor, inRange, log, firstParent }
}
type Git = ReturnType<typeof gitOf>

/** Every trusted mainline ref that resolves, with its head. */
const trustedRefs = (g: Git) =>
  TRUSTED_MAINLINE_REFS.flatMap(ref => {
    const head = g.rev(ref)
    return head ? [{ ref, head }] : []
  })

/**
 * Whether `claim` undoes `x`: it names `x`, a commit `x` brought in (`x.base..x.sha`), or the merge that brought `x`
 * in (`git revert -m 1 <merge>`); a range claim undoes every commit in `from..to`. A claim naming no commit in this
 * repo undoes nothing.
 */
function claimCovers(g: Git, claim: RevertClaim, x: Undoable): boolean {
  if (claim.kind === 'range')
    return g.rev(claim.to) !== null && g.inRange(x.sha, claim.from, claim.to)
  if (claim.sha === x.sha) return true
  const parent = g.firstParent(claim.sha)
  if (parent === null) return false
  return (
    g.inRange(claim.sha, x.base, x.sha) || (parent !== '' && g.inRange(x.sha, parent, claim.sha))
  )
}

const revertsCover = (g: Git, claims: readonly RevertClaim[], x: Undoable) =>
  claims.some(c => claimCovers(g, c, x))

/**
 * The revert claims still in force on one ref history (newest first): a revert that a later commit itself reverted (a
 * reapply) no longer undoes its target.
 */
function liveRevertClaims(g: Git, newestFirst: readonly MainlineCommit[]): RevertClaim[] {
  const live: RevertClaim[] = []
  for (const c of newestFirst) {
    const claims = revertClaimsOf(c.body)
    if (!claims.length || revertsCover(g, live, { sha: c.sha, base: c.parents[0] ?? '' })) continue
    live.push(...claims)
  }
  return live
}

/**
 * Live revert claims across every trusted ref history: a revert on ANY trusted ref vetoes a landing, so a stale local
 * `main` never outvotes a pushed revert.
 */
const mainlineRevertClaims = (g: Git, histories: readonly (readonly MainlineCommit[])[]) =>
  histories.flatMap(h => liveRevertClaims(g, h))

/**
 * The branch (`agents/<stream>` or a retry `agents/<stream>-r<N>`) whose merge-train merge commit
 * (`Merge <branch>[ ...]`) reached a trusted mainline ref since `since` and was not reverted by a later commit on
 * any trusted ref (`revertsCover`: git's `This reverts commit <merge-sha>` line or a red-revert `Revert-of:` range
 * covering it), else null. The landed tip is the merge's second parent, an
 * ancestor of the ref by construction. Reads local refs only (the merge train's push updates
 * `refs/remotes/origin/main`); a git failure on a ref is no landing (fail closed: dependents stay skipped).
 */
export function retryStreamLandedOnMainline(
  { repoRoot, stream, since }: RetryLandingWhere,
  spawn: GitSpawn = nodeSpawnSync,
): string | null {
  const base = `${STREAM_BRANCH_PREFIX}${streamKeyOf(stream)}`
  const g = gitOf(repoRoot, spawn)
  try {
    const histories = trustedRefs(g).map(r => g.log([`--since=${since}`, r.ref]))
    const claims = mainlineRevertClaims(g, histories)
    for (const commits of histories) {
      for (const c of commits) {
        if (c.parents.length < 2) continue
        const subject = c.body.split('\n')[0] ?? ''
        if (!subject.startsWith('Merge ')) continue
        const branch = subject.slice('Merge '.length).split(' ')[0] ?? ''
        if (!isStreamOrRetry(branch, base)) continue
        if (!revertsCover(g, claims, { sha: c.sha, base: c.parents[0] ?? '' })) return branch
      }
    }
    return null
  } catch (err) {
    if (err instanceof GitFault) return null
    throw err
  }
}
