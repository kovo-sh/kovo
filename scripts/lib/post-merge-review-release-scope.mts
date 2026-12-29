/**
 * Which post-merge P0s block a release cut from a `release/v*` branch (`check-post-merge-review.mts
 * --fail-on-open --commit <sha>`). A P0 is excluded only when git proves that none of the code it was filed against is
 * in the release commit's history. Everything git cannot prove blocks as `unknown_ancestry`.
 *
 * A finding names the reviewed range `base..head`, and a kernel finding also names its reviewed commit in `landed`. The
 * head alone is not enough: a branch cut from the middle of a range holds part of the reviewed code but not the head, so
 * any commit of the range in the release blocks (`partly_in_release`). A commit the release copied with
 * `git cherry-pick -x` after it left `main` counts as in it; such a pick whose source is not in the repo leaves nothing
 * excluded.
 *
 * Only a release branch gets this: a release commit that is on `main` is blocked by every open P0 (`on_main`).
 *
 * A closed P0 blocks too when its code is in the release but its fix is not (`fix_not_in_release`). The release holds
 * the fix when it holds the closing commit, a commit with a `Fixes-post-merge: <id>` line for it, or a commit with the
 * closing commit's exact patch (a rebase leaves the ledger naming the old sha). A picked merge that brought the closing
 * commit counts only when a release commit has the merge's exact patch against its first parent: a pick with `-m 2` or
 * one changed in a conflict names the same merge without its fix.
 *
 * The ledger has thousands of closed P0s, so git is asked once for all of them; only a finding still undecided after
 * that costs a git call of its own.
 */
import { spawnSync } from 'node:child_process'
import { type CherryPicks, mainTips, ownCommits, readCherryPicks } from './cherry-picks.mts'
import {
  GATE_GIT_MAX_BUFFER_BYTES,
  gateGitCommits,
  gateGitProbe,
  gateGitRead,
  GateGitReadError,
} from './gate-git.mts'
import { parseFixesPostMergeIds } from './post-merge-p0-fixes-line.mts'
import type { FindingRecord, FoldedFinding } from './post-merge-review-ledger.mts'

const SHA_RE = /^[0-9a-f]{7,64}$/
const FULL_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/

export type ReleaseScopeVerdict =
  | { readonly kind: 'excluded' }
  | {
      readonly kind: 'blocking'
      readonly reason:
        | 'on_main'
        | 'in_release'
        | 'partly_in_release'
        | 'fix_not_in_release'
        | 'unknown_ancestry'
      readonly detail: string
    }

type ReviewedCode = Pick<FindingRecord, 'id' | 'base' | 'head' | 'landed'>
type ClosedFinding = ReviewedCode & Pick<FoldedFinding, 'closedBy'>

/** What git says about the release commit, read once per check. */
interface Release {
  /** Its whole history, itself included. */
  readonly ancestors: ReadonlySet<string>
  /** What it copied with `git cherry-pick -x` since it left `main`. */
  readonly picks: CherryPicks
  /** The finding ids its history names in `Fixes-post-merge:` lines. */
  readonly fixedIds: ReadonlySet<string>
  /** The full commit sha of a sha some finding names; '' when it is no commit in the repo. */
  readonly commitOf: (sha: unknown) => string
  /** The commits of `<base>..<head>`; null when git cannot list them. */
  readonly range: (base: string, head: string) => readonly string[] | null
}

const git = (root: string, args: readonly string[]) =>
  spawnSync('git', args, { cwd: root, encoding: 'utf8' })

/** The full sha of commit `sha` in `root`; '' when it is malformed, ambiguous or not a commit there. */
export function resolveCommit(root: string, sha: unknown): string {
  if (typeof sha !== 'string' || !SHA_RE.test(sha)) return ''
  const r = git(root, ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`])
  return r.status === 0 ? r.stdout.trim() : ''
}

/** Exit 0 is yes and 1 is no; any other outcome (a missing object, a git that did not run) is no answer. */
function isAncestor(root: string, commit: string, of: string): boolean | null {
  const r = git(root, ['merge-base', '--is-ancestor', commit, of])
  return r.status === 0 ? true : r.status === 1 ? false : null
}

/** Whether `commit` is on `main` (on `origin/main` or the local one: either makes it a release from `main`). */
function isOnMain(root: string, commit: string): boolean {
  const tips = mainTips(root)
  if (tips.length === 0)
    throw new GateGitReadError(['rev-parse', 'main'], 'neither origin/main nor main exists')
  const on = tips.map(tip => isAncestor(root, commit, tip))
  if (on.includes(true)) return true
  if (on.includes(null))
    throw new GateGitReadError(
      ['merge-base', commit, 'main'],
      'cannot relate the release commit to main',
    )
  return false
}

/** A shallow clone answers "not an ancestor" for commits past its cut, so there every P0 blocks. */
const hasFullHistory = (root: string): boolean =>
  git(root, ['rev-parse', '--is-shallow-repository']).stdout?.trim() === 'false'

const lines = (text: string): string[] => text.split('\n').filter(Boolean)

/** `landed` holds branch names for a range review and the reviewed commit for a kernel review. */
const landedShas = (f: ReviewedCode): string[] =>
  Array.isArray(f.landed) ? f.landed.filter(l => FULL_SHA_RE.test(String(l))) : []

function readRelease(root: string, commit: string, findings: readonly ClosedFinding[]): Release {
  const named = findings.flatMap(f => [f.base, f.head, f.closedBy, ...landedShas(f)])
  const isSha = (s: unknown): s is string => typeof s === 'string' && SHA_RE.test(s)
  const commits = gateGitCommits(root, named.filter(isSha))
  const fixes = ['log', '--format=%B', '-F', '--grep=Fixes-post-merge:', commit, '--']
  const ranges = new Map<string, readonly string[] | null>()
  return {
    ancestors: new Set(lines(gateGitRead(root, ['rev-list', commit]))),
    picks: readCherryPicks(root, commit),
    fixedIds: new Set(parseFixesPostMergeIds(gateGitRead(root, fixes))),
    commitOf: sha => (isSha(sha) ? (commits.get(sha) ?? '') : ''),
    range: (base, head) => {
      const key = `${base}..${head}`
      const known = ranges.get(key)
      if (known !== undefined) return known
      const r = gateGitProbe(root, ['rev-list', head, `^${base}`])
      const listed = r.ok ? lines(r.stdout) : null
      ranges.set(key, listed)
      return listed
    },
  }
}

function scopeOf(root: string, release: Release, f: ReviewedCode): ReleaseScopeVerdict {
  const { ancestors, picks, commitOf } = release
  const unknown = (detail: string): ReleaseScopeVerdict => ({
    kind: 'blocking',
    reason: 'unknown_ancestry',
    detail,
  })
  if (!Array.isArray(f.landed)) return unknown('the finding has no landed list')
  for (const name of [f.head, ...landedShas(f)]) {
    const commit = commitOf(name)
    if (!commit) return unknown(`commit ${JSON.stringify(name ?? null)} is not in ${root}`)
    if (ancestors.has(commit)) return { kind: 'blocking', reason: 'in_release', detail: commit }
    if (picks.copied.has(commit))
      return { kind: 'blocking', reason: 'in_release', detail: `${commit} (cherry-picked)` }
  }
  const [base, head] = [commitOf(f.base), commitOf(f.head)]
  if (!base) return unknown(`range base ${JSON.stringify(f.base ?? null)} is not in ${root}`)
  const range = release.range(base, head)
  if (range === null) return unknown(`git could not list ${base}..${head}`)
  const partly = (held: number, how: string): ReleaseScopeVerdict => ({
    kind: 'blocking',
    reason: 'partly_in_release',
    detail: `${held} of ${range.length} commit(s) in ${base}..${head}${how}`,
  })
  const held = range.filter(c => ancestors.has(c)).length
  if (held > 0) return partly(held, '')
  const copied = range.filter(c => picks.copied.has(c)).length
  if (copied > 0) return partly(copied, ' (cherry-picked)')
  return picks.unresolved.length > 0
    ? unknown(`cherry-picked commit(s) ${picks.unresolved.join(', ')} not in ${root}`)
    : { kind: 'excluded' }
}

/** Plumbing diffs only: no user diff config reaches a patch id. Merges and empty commits have none. */
const PATCH_IDS =
  'git diff-tree --stdin -p --no-ext-diff --no-renames --full-index | git patch-id --stable'

/** The `[patch id, commit]` pairs of the commits `script` prints or reads from `input`. */
function patchIds(root: string, script: string, args: readonly string[], input: string) {
  const r = spawnSync('bash', ['-c', `set -o pipefail; ${script}`, 'patch-ids', ...args], {
    ...{ cwd: root, encoding: 'utf8', input, maxBuffer: GATE_GIT_MAX_BUFFER_BYTES },
    env: { ...process.env, GIT_LITERAL_PATHSPECS: '1' },
  })
  if (r.status !== 0)
    throw new GateGitReadError(['patch-id'], r.error?.message ?? (r.stderr.trim() || 'failed'))
  return lines(r.stdout).map(l => l.split(' ') as [string, string])
}

/** The merges among `picked` that brought one of the commits `fixes`, by that commit. */
function mergesBringing(root: string, picked: Iterable<string>, fixes: readonly string[]) {
  const merges = new Map<string, string[]>()
  if (fixes.length === 0) return merges
  for (const source of picked) {
    const own = new Set(ownCommits(root, source))
    if (own.size < 2) continue // no merge: it brought itself alone
    for (const fix of fixes) if (own.has(fix)) merges.set(fix, [...(merges.get(fix) ?? []), source])
  }
  return merges
}

/** `git diff-tree` reads `<commit> <parent>` on stdin as that commit against that one parent. */
const mainlineOf = (root: string, merge: string): string =>
  `${merge} ${gateGitRead(root, ['rev-parse', `${merge}^1`]).trim()}`

/**
 * Those of the commits `fixes` whose exact patch some commit in the history of `release` also has. A merge's patch is
 * what it changed on its first parent.
 */
function patchesHeld(
  root: string,
  release: string,
  fixes: readonly string[],
  merges: readonly string[],
): Set<string> {
  const asked = [...fixes, ...merges.map(m => mainlineOf(root, m))]
  if (asked.length === 0) return new Set()
  const wanted = patchIds(root, PATCH_IDS, [], asked.map(f => `${f}\n`).join(''))
  if (wanted.length === 0) return new Set()
  // A commit with the same patch touches the same paths, so one path per fix finds every candidate.
  const paths = wanted.map(([, fix]) => {
    const pair = merges.includes(fix) ? [`${fix}^1`, fix] : [fix]
    const args = ['diff-tree', '--no-commit-id', '--name-only', '--no-renames', '-r', '-z', ...pair]
    return gateGitRead(root, args).split('\0')[0]!
  })
  const list = 'git rev-list --no-merges --full-history "$@"'
  const args = [release, '--', ...new Set(paths)]
  const held = new Set(patchIds(root, `${list} | ${PATCH_IDS}`, args, '').map(([id]) => id))
  return new Set(wanted.filter(([id]) => held.has(id)).map(([, fix]) => fix))
}

/** Closed findings: excluded when the release holds the fix (or none of the code), else blocking. */
function closedScopes(
  root: string,
  commit: string,
  release: Release,
  closed: readonly ClosedFinding[],
): Map<string, ReleaseScopeVerdict> {
  const verdicts = new Map<string, ReleaseScopeVerdict>()
  const unfixed: Array<{ id: string; fix: string }> = []
  for (const f of closed) {
    const fix = release.commitOf(f.closedBy)
    const fixed =
      release.ancestors.has(fix) || release.picks.sources.has(fix) || release.fixedIds.has(f.id)
    const code: ReleaseScopeVerdict = fixed ? { kind: 'excluded' } : scopeOf(root, release, f)
    if (code.kind === 'blocking' && fix) unfixed.push({ id: f.id, fix })
    if (code.kind === 'excluded' || code.reason === 'unknown_ancestry') verdicts.set(f.id, code)
    else
      verdicts.set(f.id, {
        kind: 'blocking',
        reason: 'fix_not_in_release',
        detail: fix
          ? `closed by ${fix}`
          : `closing commit ${JSON.stringify(f.closedBy ?? null)} is not in ${root}`,
      })
  }
  const fixes = [...new Set(unfixed.map(u => u.fix))]
  const merges = mergesBringing(root, release.picks.sources, fixes)
  const held = patchesHeld(root, commit, fixes, [...new Set([...merges.values()].flat())])
  for (const u of unfixed)
    if ([u.fix, ...(merges.get(u.fix) ?? [])].some(c => held.has(c)))
      verdicts.set(u.id, { kind: 'excluded' })
  return verdicts
}

export interface ReleaseJudgment {
  /** The release commit is on `main`; null when git could not tell (then everything blocks). */
  readonly onMain: boolean | null
  /** One verdict per finding id. */
  readonly open: ReadonlyMap<string, ReleaseScopeVerdict>
  readonly closed: ReadonlyMap<string, ReleaseScopeVerdict>
}

/** Judges the open and closed P0s of the ledger against the resolved commit `commit` of `root`. */
export function judgeRelease(
  root: string,
  commit: string,
  { open, closed }: { open: readonly ReviewedCode[]; closed: readonly ClosedFinding[] },
): ReleaseJudgment {
  const all = (fs: readonly ReviewedCode[], verdict: ReleaseScopeVerdict) =>
    new Map(fs.map(f => [f.id, verdict]))
  const blind = (detail: string): ReleaseJudgment => {
    const verdict = { kind: 'blocking', reason: 'unknown_ancestry', detail } as const
    return { onMain: null, open: all(open, verdict), closed: all(closed, verdict) }
  }
  if (!hasFullHistory(root)) return blind(`${root} has no full git history`)
  try {
    const onMain = isOnMain(root, commit)
    const release = readRelease(root, commit, [...open, ...closed])
    return {
      onMain,
      open: onMain
        ? all(open, { kind: 'blocking', reason: 'on_main', detail: `${commit} is on main` })
        : new Map(open.map(f => [f.id, scopeOf(root, release, f)])),
      closed: closedScopes(root, commit, release, closed),
    }
  } catch (err) {
    if (!(err instanceof GateGitReadError)) throw err
    return blind(err.message)
  }
}
