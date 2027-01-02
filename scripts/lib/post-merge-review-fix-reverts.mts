/**
 * Whether a release still holds the fix of a closed P0, or has reverted it (post-merge-review-release-scope.mts).
 *
 * A commit is taken back when a later commit of the release reverts it and is not itself taken back, so a revert of the
 * revert brings the fix back. What a message names is read like this:
 *   - A revert that names the commit itself (`Revert-of: <sha>`, `This reverts commit <sha>`) takes it back.
 *   - A revert that names a landing or a range takes back what it brought only when git shows it: every line the landing
 *     changed, or every line the fix changed, is changed back. A trailer alone proves nothing there: most commits with
 *     `Revert-of: <landing>` rewrite a part of it, and name it only for the stale-revert guard.
 * A fix is held while any commit that carries it stands: a closing commit, one with a `Fixes-post-merge: <id>` line (a
 * revert that repairs the finding another way carries one), or a copy of either. A closing commit that is a landing is
 * judged by the commits it brought, but for a try that the same landing took back and replaced: a later commit
 * of the landing that stands changes one of its files.
 *
 * A finding whose fix was reverted is settled all the same when the faulty code went too (`faultGone`):
 *   - the commit that reverted the fix deletes the finding's file, and git finds it under no other name; or
 *   - every commit of the reviewed change that touched the finding's file is taken back, or named as reverted by the same
 *     commit that reverted the fix.
 * Nothing else is guessed: any other one is asked about once, and closed with `--close <id> --by <sha> --reason <text>`.
 */
import { ownCommits } from './cherry-picks.mts'
import { gateGitProbe, gateGitRead, GateGitReadError } from './gate-git.mts'
import { isLandingSubject } from './kovo-dispatch-wait-merged.mts'
import type { ClosedFinding, Release, Revert } from './post-merge-review-release-scope.mts'

/** A revert in the release, and whether it names one commit alone. */
interface Undoer {
  readonly revert: Revert
  readonly alone: boolean
}
type Undoers = ReadonlyMap<string, readonly Undoer[]>

/** The commits a revert names: one commit, what a landing brought, or a range. */
export function coveredBy(
  root: string,
  { ancestors, range }: Release,
  { from, to }: Pick<Revert, 'from' | 'to'>,
): readonly string[] {
  const parents = ancestors.get(to)
  const base = from ?? parents?.[0]
  if (base === undefined) return ownCommits(root, to) // the release does not hold it, or it is a root commit
  if (from === null && parents?.length === 1) return [to]
  const listed = range(base, to)
  if (listed === null) throw new GateGitReadError(['rev-list', `${base}..${to}`], 'failed')
  return listed
}

/** Each commit a commit of the release names as reverted, alone or as a part of something, with those reverts. */
export function readUndoers(root: string, release: Release): Undoers {
  const read = new Map<string, Undoer[]>()
  const seen = new Map<string, readonly string[]>()
  for (const revert of [...release.ancestors.keys()].flatMap(c => release.reverts.get(c) ?? [])) {
    if (!revert.to || revert.from === '') continue
    const key = `${revert.from ?? ''}..${revert.to}`
    const parts = seen.get(key) ?? coveredBy(root, release, revert)
    seen.set(key, parts)
    const undoer = { revert, alone: parts.length === 1 }
    for (const c of parts) read.set(c, [...(read.get(c) ?? []), undoer])
  }
  return read
}

/** One fix in the release: `reverted` when every commit that carries it was taken back, by the commits `by`. */
export type FixState =
  | { readonly kind: 'held' }
  | { readonly kind: 'missing' }
  | { readonly kind: 'reverted'; readonly fix: string; readonly by: readonly string[] }

export interface FixReverts {
  readonly stateOf: (f: ClosedFinding) => FixState
  /** The state of a fix whose exact patch the commits `copies` have too, which was `before` without them. */
  readonly withCopies: (
    before: FixState,
    copies: readonly { readonly copy: string; readonly of: readonly string[] }[],
  ) => FixState
  /** The faulty code of `f` went with its fix, which the commits `by` took back. */
  readonly faultGone: (f: ClosedFinding, by: readonly string[]) => boolean
}

type Pair = readonly [from: string, to: string]

/** What git says changed between two commits; each pair is read once. */
function changesIn(root: string) {
  const files = new Map<string, ReadonlySet<string>>()
  const filesOf = ([from, to]: Pair): ReadonlySet<string> => {
    const key = `${from} ${to}`
    const args = ['diff-tree', '-r', '--name-only', '--no-renames', '-z', from, to]
    const read = files.get(key) ?? new Set(gateGitRead(root, args).split('\0').filter(Boolean))
    files.set(key, read)
    return read
  }
  /** How many times more each line of `paths` is in `to` than in `from`; blank lines do not count. */
  const linesOf = ([from, to]: Pair, paths: Iterable<string>): Map<string, number> => {
    const plain = ['--no-ext-diff', '--no-textconv', '--no-renames', '--text', '-U0']
    const args = ['--literal-pathspecs', 'diff-tree', '-r', '-p', ...plain, from, to, '--']
    const net = new Map<string, number>()
    let file = ''
    let inHunk = false
    for (const line of gateGitRead(root, [...args, ...paths]).split('\n')) {
      if (line.startsWith('diff --git ')) [file, inHunk] = [line, false]
      else if (line.startsWith('@@')) inHunk = true
      else if (inHunk && /^[-+]/.test(line) && line.slice(1).trim()) {
        const key = `${file}\n${line.slice(1)}`
        net.set(key, (net.get(key) ?? 0) + (line[0] === '+' ? 1 : -1))
      }
    }
    return net
  }
  /** `undo` changes every line of `change` back. A change of no line is never shown to be undone. */
  const reverses = (undo: Pair, change: Pair): boolean => {
    const paths = filesOf(change)
    const touched = filesOf(undo)
    if (paths.size === 0 || ![...paths].every(p => touched.has(p))) return false
    const changed = [...linesOf(change, paths)].filter(([, n]) => n !== 0)
    const back = linesOf(undo, paths)
    return (
      changed.length > 0 &&
      changed.every(([line, n]) =>
        n > 0 ? (back.get(line) ?? 0) <= -n : (back.get(line) ?? 0) >= -n,
      )
    )
  }
  return { filesOf, reverses }
}

export function fixReverts(root: string, release: Release, undoers: () => Undoers): FixReverts {
  const { ancestors, picks, commitOf } = release
  const { filesOf, reverses } = changesIn(root)
  const parentsOf = (c: string): readonly string[] => {
    const known = ancestors.get(c)
    if (known) return known
    const r = gateGitProbe(root, ['rev-parse', '--verify', '--quiet', `${c}^1`])
    return r.ok ? [r.stdout.trim()] : []
  }
  const sources = new Map<string, string[]>()
  for (const [source, copies] of picks.sources)
    for (const c of copies) sources.set(c, [...(sources.get(c) ?? []), source])
  /** The first-parent line of the release: a merge on it is a landing, any other brought its base branch in. */
  const mainline = new Set<string>()
  for (const tip of release.tips)
    for (let c: string | undefined = tip; c && !mainline.has(c); c = ancestors.get(c)?.[0])
      mainline.add(c)

  const shown = new Map<string, boolean>()
  /** `by` changes back every line that `to` changed on `from` (its first parent when null). */
  const changedBack = (by: string, from: string | null, to: string): boolean => {
    const base = from ?? parentsOf(to)[0]
    if (base === undefined) return false
    const key = `${by} ${base} ${to}`
    const known = shown.get(key)
    if (known !== undefined) return known
    const back = parentsOf(by).some(parent => reverses([parent, by], [base, to]))
    shown.set(key, back)
    return back
  }
  const takesBack = ({ revert, alone }: Undoer, c: string): boolean =>
    alone || changedBack(revert.by, revert.from, revert.to) || changedBack(revert.by, null, c)

  const later = new Map<string, ReadonlySet<string>>()
  const isLater = (by: string, c: string): boolean => {
    const since = later.get(c) ?? new Set(release.since(c))
    later.set(c, since)
    return since.has(by)
  }
  const undone = new Map<string, string | null>()
  /** The standing release commit that takes back `c`, also under the names of what it copies; null: `c` stands. */
  const undoneBy = (c: string, copyOf: readonly string[] = []): string | null => {
    const names = [...new Set([c, ...(sources.get(c) ?? []), ...copyOf])]
    const key = names.join(' ')
    const known = undone.get(key)
    if (known !== undefined) return known
    undone.set(key, null) // two commits that name each other settle nothing
    const found = names
      .flatMap(name => (undoers().get(name) ?? []).map(undoer => ({ undoer, name })))
      .find(
        ({ undoer, name }) =>
          isLater(undoer.revert.by, c) &&
          takesBack(undoer, name) &&
          undoneBy(undoer.revert.by) === null,
      )
    const by = found?.undoer.revert.by ?? null
    undone.set(key, by)
    return by
  }

  const isLanding = (c: string) => mainline.has(c) && parentsOf(c).length > 1
  const broughtBy = (landing: string): readonly string[] =>
    release.range(parentsOf(landing)[0]!, landing) ?? []

  const settle = (fix: string, by: readonly (string | null)[]): FixState =>
    by.length === 0
      ? { kind: 'missing' }
      : by.includes(null)
        ? { kind: 'held' }
        : { kind: 'reverted', fix, by: [...new Set(by.flatMap(b => b ?? []))] }

  const stateOf = (f: ClosedFinding): FixState => {
    const named = release.fixes.get(f.id) ?? []
    const closing = f.closings.flatMap(c => commitOf(c) || [])
    const held = closing.flatMap(c => (ancestors.has(c) ? [c] : (picks.sources.get(c) ?? [])))
    const absent = closing.filter(c => !ancestors.has(c))
    const carriers = [...new Set([...held, ...named])]
    const by = carriers.flatMap(c => {
      if (!isLanding(c)) return [undoneBy(c, absent)]
      const parts = broughtBy(c).filter(p => p !== c)
      if (parts.some(p => carriers.includes(p))) return [] // the fix itself is judged
      const takenBack = new Map([c, ...parts].map(p => [p, undoneBy(p)]))
      const reverts = new Set(takenBack.values())
      const standing = parts.filter(
        p => takenBack.get(p) === null && !reverts.has(p) && parentsOf(p).length === 1,
      )
      const files = (p: string) => [...filesOf([parentsOf(p)[0] ?? p, p])]
      const triedAgain = (p: string) =>
        standing.some(s => isLater(s, p) && files(s).some(file => files(p).includes(file)))
      // Nothing says which part is the fix, so one that was taken back counts, but for a try the same landing replaced.
      const lost = [...takenBack].find(([p, by]) => by && !(parts.includes(by) && triedAgain(p)))
      return [lost?.[1] ?? null]
    })
    return settle(carriers[0] ?? '', by)
  }

  const withCopies: FixReverts['withCopies'] = (before, copies) => {
    const after = settle(
      copies[0]?.of[0] ?? '',
      copies.map(({ copy, of }) => undoneBy(copy, of)),
    )
    return after.kind === 'held' || before.kind === 'missing' ? after : before
  }

  /** `by` deletes `file`, git finds it under no other name there, and the release did not get it back. */
  const deletes = (by: string, file: string): boolean => {
    const statuses = parentsOf(by).flatMap(parent => {
      if (!filesOf([parent, by]).has(file)) return []
      const args = ['diff-tree', '-r', '-M', '-l0', '--diff-filter=DR', '--name-status', '-z']
      const entries = gateGitRead(root, [...args, parent, by]).split('\0')
      const at = entries.indexOf(file)
      return [at > 0 ? entries[at - 1]! : 'kept']
    })
    if (statuses.length === 0 || statuses.some(s => s !== 'D')) return false
    const now = ['--literal-pathspecs', 'ls-tree', '--name-only', release.tips[0]!, '--', file]
    return gateGitRead(root, now).trim() === ''
  }

  /** The commits of the reviewed change that touched the finding's file; all of them when none did. */
  const faultyCommits = (f: ClosedFinding): readonly string[] => {
    const [base, head] = [commitOf(f.base), commitOf(f.head)]
    const range = base && head ? (release.range(base, head) ?? []) : []
    if (range.length === 0) return []
    const log = ['log', '--no-walk=unsorted', '--stdin', '-z', '--format=%H %P%n%s']
    const commits = gateGitRead(root, log, range.map(c => `${c}\n`).join(''))
      .split('\0')
      .filter(Boolean)
      .map(entry => {
        const [shas, subject = ''] = entry.split('\n')
        const [sha, ...parents] = shas!.trim().split(' ')
        return { sha: sha!, parents, subject }
      })
    // `hunk` and `file` are guesses at the branch: then the whole range is the reviewed change.
    const sure = f.blame === 'blame' || f.blame === 'single'
    const names = sure ? (f.branch ?? '').split(',').map(n => n.trim()) : []
    const merges = names.map(n =>
      commits.filter(c => c.parents.length > 1 && isLandingSubject(c.subject, n)),
    )
    const own =
      names.length > 0 && merges.every(m => m.length === 1)
        ? new Set(merges.flatMap(([m]) => release.range(m!.parents[0]!, m!.sha) ?? []))
        : null
    const changed = commits.filter(c => c.parents.length === 1 && (own === null || own.has(c.sha)))
    const touching = changed.filter(c => filesOf([c.parents[0]!, c.sha]).has(f.file))
    return (touching.length > 0 ? touching : changed).map(c => c.sha)
  }

  const faultGone = (f: ClosedFinding, by: readonly string[]): boolean => {
    if (by.some(b => deletes(b, f.file))) return true
    const held = faultyCommits(f).flatMap(c =>
      ancestors.has(c) ? [{ c, of: c }] : (picks.sources.get(c) ?? []).map(p => ({ c: p, of: c })),
    )
    const alsoNamed = (c: string) => (undoers().get(c) ?? []).some(u => by.includes(u.revert.by))
    return (
      held.length > 0 &&
      held.every(({ c, of }) => undoneBy(c) !== null || alsoNamed(c) || alsoNamed(of))
    )
  }
  return { stateOf, withCopies, faultGone }
}
