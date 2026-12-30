/**
 * Which post-merge P0s block a release of one commit (`check-post-merge-review.mts --fail-on-open --commit <sha>`). The
 * rule is the same for a commit on `main` and one on a `release/v*` branch: a P0 is excluded only when git proves that
 * none of the code it was filed against is in the release commit's history. Everything git cannot prove blocks as
 * `unknown_ancestry`.
 *
 * A finding names the reviewed range `base..head`, and a kernel finding also names its reviewed commit in `landed`. The
 * head alone is not enough: a release cut from the middle of a range holds part of the reviewed code but not the head,
 * so any commit of the range in the release blocks (`partly_in_release`). A commit the release copied with
 * `git cherry-pick -x` after it left `main` counts as in it; such a pick whose source is not in the repo leaves nothing
 * excluded.
 *
 * A revert brings old code back, so a finding filed against one can hold for a release from before the reverted change.
 * When a reviewed commit reverts X (`Revert-of:` or `This reverts commit`, read by stale-revert-guard.mts), the finding
 * is excluded only if the release holds X, by ancestry or as a copy, and holds no other revert of it. Otherwise it blocks
 * (`restored_by_revert`), and an X that is no commit in the repo blocks as `unknown_ancestry`. Each X counts on its own.
 * Git cannot tell which part of a revert a finding is about, so this can block a release without the defect.
 *
 * A closed P0 blocks too when its code is in the release but its fix is not (`fix_not_in_release`, or
 * `restored_by_revert` as above). The release holds the fix when it holds the closing commit, a commit with a
 * `Fixes-post-merge: <id>` line for it, or a commit with the closing commit's exact patch (a rebase leaves the ledger
 * naming the old sha). A picked merge that brought the closing commit counts only when a release commit has the merge's
 * exact patch against its first parent: a pick with `-m 2` or one changed in a conflict names the same merge without its
 * fix.
 *
 * The ledger has thousands of closed P0s, so git is asked once for all of them; only a finding still undecided after
 * that costs a git call of its own.
 */
import { spawnSync } from 'node:child_process'
import { type CherryPicks, ownCommits, readCherryPicks } from './cherry-picks.mts'
import {
  GATE_GIT_MAX_BUFFER_BYTES,
  gateGitCommits,
  gateGitProbe,
  gateGitRead,
  GateGitReadError,
} from './gate-git.mts'
import { parseFixesPostMergeIds } from './post-merge-p0-fixes-line.mts'
import type { FindingRecord, FoldedFinding } from './post-merge-review-ledger.mts'
import { namedReverts } from './stale-revert-guard.mts'

const SHA_RE = /^[0-9a-f]{7,64}$/
const FULL_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/

export type ReleaseScopeVerdict =
  | { readonly kind: 'excluded' }
  | {
      readonly kind: 'blocking'
      readonly reason:
        | 'in_release'
        | 'partly_in_release'
        | 'restored_by_revert'
        | 'fix_not_in_release'
        | 'unknown_ancestry'
      readonly detail: string
    }

type ReviewedCode = Pick<FindingRecord, 'id' | 'base' | 'head' | 'landed'>
type ClosedFinding = ReviewedCode & Pick<FoldedFinding, 'closedBy'>

/** One revert a commit message names. `to` (or `from`, for a range) is '' when it is no commit in the repo. */
interface Revert {
  /** The commit whose message names it. */
  readonly by: string
  /** The reverted commit or `<from>..<to>` range as the message spells it. */
  readonly name: string
  readonly from: string | null
  readonly to: string
}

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
  /** The reverts the message of a reviewed commit names. */
  readonly revertsOf: (commit: string) => readonly Revert[]
  /** The release holds the change `r` reverts, and no revert of it. */
  readonly holdsReverted: (r: Revert) => boolean
}

const git = (root: string, args: readonly string[]) =>
  spawnSync('git', args, { cwd: root, encoding: 'utf8' })

/** The full sha of commit `sha` in `root`; '' when it is malformed, ambiguous or not a commit there. */
export function resolveCommit(root: string, sha: unknown): string {
  if (typeof sha !== 'string' || !SHA_RE.test(sha)) return ''
  const r = git(root, ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`])
  return r.status === 0 ? r.stdout.trim() : ''
}

/** A shallow clone answers "not an ancestor" for commits past its cut, so there every P0 blocks. */
const hasFullHistory = (root: string): boolean =>
  git(root, ['rev-parse', '--is-shallow-repository']).stdout?.trim() === 'false'

const lines = (text: string): string[] => text.split('\n').filter(Boolean)

/** `landed` holds branch names for a range review and the reviewed commit for a kernel review. */
const landedShas = (f: ReviewedCode): string[] =>
  Array.isArray(f.landed) ? f.landed.filter(l => FULL_SHA_RE.test(String(l))) : []

/** Every revert named in the history of `tips`, by the commit that names it. */
function readReverts(root: string, tips: readonly string[]): Map<string, Revert[]> {
  const args = ['log', '--stdin', '-z', '--format=%H%n%B', '-i', '-F']
  const grep = ['--grep=Revert-of:', '--grep=This reverts commit']
  const log = gateGitRead(root, [...args, ...grep], tips.map(t => `${t}\n`).join(''))
  const named = log
    .split('\0')
    .filter(Boolean)
    .flatMap(entry => {
      const by = entry.slice(0, entry.indexOf('\n'))
      return namedReverts(entry).map(r => ({ by, ...r }))
    })
  const commits = gateGitCommits(
    root,
    named.flatMap(r => (r.from === null ? [r.to] : [r.from, r.to])),
  )
  const reverts = new Map<string, Revert[]>()
  for (const { by, from, to } of named) {
    const revert: Revert = {
      ...{ by, name: from === null ? to : `${from}..${to}` },
      ...{ from: from === null ? null : (commits.get(from) ?? ''), to: commits.get(to) ?? '' },
    }
    reverts.set(by, [...(reverts.get(by) ?? []), revert])
  }
  return reverts
}

/**
 * The commits of release `commit` that copied each of `changes`, none of which is in its history: a `-x` pick of a
 * commit, or a commit with the exact patch of the change or of a picked merge that brought it. As for a fix, a pick that
 * names a merge proves nothing by itself.
 */
function copiesOf(root: string, commit: string, picks: CherryPicks, changes: readonly string[]) {
  const copies = new Map<string, readonly string[]>()
  if (changes.length === 0) return copies
  const args = ['rev-list', '--no-walk', '--parents', '--stdin']
  const listed = lines(gateGitRead(root, args, changes.map(c => `${c}\n`).join('')))
  const parents = new Map(listed.map(l => l.split(' ')).map(([c, ...ps]) => [c!, ps.length]))
  const patched = changes.filter(c => parents.get(c) !== 0) // a root commit has no first parent to compare with
  const merges = mergesBringing(root, picks.sources.keys(), patched)
  const held = patchesHeld(root, commit, [], [...new Set([...patched, ...merges.values()].flat())])
  for (const c of changes) {
    const named = parents.get(c) === 1 ? (picks.sources.get(c) ?? []) : []
    copies.set(c, [
      ...named,
      ...[c, ...(merges.get(c) ?? [])].flatMap(source => held.get(source) ?? []),
    ])
  }
  return copies
}

/** `Release.holdsReverted` of release `commit`. Copies are looked up once, for every reverted change it may need. */
function heldChanges(
  root: string,
  commit: string,
  { ancestors, picks }: Pick<Release, 'ancestors' | 'picks'>,
  reverts: ReadonlyMap<string, readonly Revert[]>,
): Release['holdsReverted'] {
  const all = [...reverts.values()].flat()
  const own = all.filter(r => r.to && r.from !== '' && ancestors.has(r.by))
  const covered = (r: Pick<Revert, 'from' | 'to'>): string[] =>
    r.from === null
      ? ownCommits(root, r.to)
      : lines(gateGitRead(root, ['rev-list', r.to, `^${r.from}`]))
  /** A later release commit reverts a part of `change`, or something `change` is a part of. */
  const undone = (change: Pick<Revert, 'from' | 'to'>): boolean => {
    const later = new Set(lines(gateGitRead(root, ['rev-list', commit, `^${change.to}`])))
    const suspects = own.filter(r => later.has(r.by))
    if (suspects.length === 0) return false
    const changed = new Set(covered(change))
    return suspects.some(r => covered(r).some(c => changed.has(c)))
  }
  let copies: ReturnType<typeof copiesOf> | null = null
  const holds = ({ from, to }: Revert): boolean => {
    if (ancestors.has(to)) return !undone({ from, to })
    if (from !== null) return false // nothing proves that a whole range was copied
    copies ??= copiesOf(root, commit, picks, [
      ...new Set(
        all
          .filter(r => r.to && r.from === null && !ancestors.has(r.by) && !ancestors.has(r.to))
          .map(r => r.to),
      ),
    ])
    const by = copies.get(to) ?? []
    return by.length > 0 && !by.some(copy => undone({ from: null, to: copy }))
  }
  const known = new Map<string, boolean>()
  return r => {
    const key = `${r.from ?? ''}..${r.to}`
    const held = known.get(key) ?? holds(r)
    known.set(key, held)
    return held
  }
}

function readRelease(root: string, commit: string, findings: readonly ClosedFinding[]): Release {
  const named = findings.flatMap(f => [f.base, f.head, f.closedBy, ...landedShas(f)])
  const isSha = (s: unknown): s is string => typeof s === 'string' && SHA_RE.test(s)
  const commits = gateGitCommits(root, named.filter(isSha))
  const fixes = ['log', '--format=%B', '-F', '--grep=Fixes-post-merge:', commit, '--']
  const ranges = new Map<string, readonly string[] | null>()
  const ancestors = new Set(lines(gateGitRead(root, ['rev-list', commit])))
  const picks = readCherryPicks(root, commit)
  const reviewed = findings.flatMap(f => [f.head, ...landedShas(f)])
  const tips = reviewed.flatMap(sha => commits.get(sha) ?? [])
  const reverts = readReverts(root, [...new Set([commit, ...tips])])
  return {
    ...{ ancestors, picks },
    revertsOf: sha => reverts.get(sha) ?? [],
    holdsReverted: heldChanges(root, commit, { ancestors, picks }, reverts),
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
  for (const by of new Set([...range, ...landedShas(f).map(commitOf)]))
    for (const revert of release.revertsOf(by)) {
      if (!revert.to || revert.from === '')
        return unknown(`${by} reverts ${revert.name}, which is not in ${root}`)
      if (release.holdsReverted(revert)) continue
      const what = revert.from === null ? revert.to : `${revert.from}..${revert.to}`
      return {
        kind: 'blocking',
        reason: 'restored_by_revert',
        detail: ancestors.has(revert.to)
          ? `${by} reverts ${what}, which the release reverts too, so it may hold the code this brought back`
          : `${by} reverts ${what}; the release holds neither, so it may hold the code this brought back`,
      }
    }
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
 * Those of the commits `fixes` and `merges` whose exact patch some commits in the history of `release` also have, with
 * those commits. The patch of one of `merges` is what it changed on its first parent.
 */
function patchesHeld(
  root: string,
  release: string,
  fixes: readonly string[],
  merges: readonly string[],
): Map<string, string[]> {
  const asked = [...fixes, ...merges.map(m => mainlineOf(root, m))]
  if (asked.length === 0) return new Map()
  const wanted = patchIds(root, PATCH_IDS, [], asked.map(f => `${f}\n`).join(''))
  if (wanted.length === 0) return new Map()
  // A commit with the same patch touches the same paths, so one path per fix finds every candidate.
  const paths = wanted.map(([, fix]) => {
    const pair = merges.includes(fix) ? [`${fix}^1`, fix] : [fix]
    const args = ['diff-tree', '--no-commit-id', '--name-only', '--no-renames', '-r', '-z', ...pair]
    return gateGitRead(root, args).split('\0')[0]!
  })
  const list = 'git rev-list --no-merges --full-history "$@"'
  const args = [release, '--', ...new Set(paths)]
  const holders = new Map<string, string[]>()
  for (const [id, holder] of patchIds(root, `${list} | ${PATCH_IDS}`, args, ''))
    holders.set(id, [...(holders.get(id) ?? []), holder])
  return new Map(wanted.flatMap(([id, fix]) => (holders.has(id) ? [[fix, holders.get(id)!]] : [])))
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
    const closing = fix
      ? `closed by ${fix}`
      : `closing commit ${JSON.stringify(f.closedBy ?? null)} is not in ${root}`
    if (code.kind === 'excluded' || code.reason === 'unknown_ancestry') verdicts.set(f.id, code)
    else if (code.reason === 'restored_by_revert')
      verdicts.set(f.id, { ...code, detail: `${code.detail}; without its fix (${closing})` })
    else verdicts.set(f.id, { kind: 'blocking', reason: 'fix_not_in_release', detail: closing })
  }
  const fixes = [...new Set(unfixed.map(u => u.fix))]
  const merges = mergesBringing(root, release.picks.sources.keys(), fixes)
  const held = patchesHeld(root, commit, fixes, [...new Set([...merges.values()].flat())])
  for (const u of unfixed)
    if ([u.fix, ...(merges.get(u.fix) ?? [])].some(c => held.has(c)))
      verdicts.set(u.id, { kind: 'excluded' })
  return verdicts
}

export interface ReleaseJudgment {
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
    return { open: all(open, verdict), closed: all(closed, verdict) }
  }
  if (!hasFullHistory(root)) return blind(`${root} has no full git history`)
  try {
    const release = readRelease(root, commit, [...open, ...closed])
    return {
      open: new Map(open.map(f => [f.id, scopeOf(root, release, f)])),
      closed: closedScopes(root, commit, release, closed),
    }
  } catch (err) {
    if (!(err instanceof GateGitReadError)) throw err
    return blind(err.message)
  }
}
