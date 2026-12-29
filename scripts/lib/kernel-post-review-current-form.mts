/**
 * The second review of a kernel post-review that ended without an approval, on the change as it stands on main now.
 *
 * A rejected review never re-runs over its own landing (`M^1..M` cannot show a fix), and its fix-forward closes the
 * pending id only when that fix touches a kernel file (then its own R3-05 review carries the closer). A fix that only
 * added tests, one led by an 8-Rule finding, and an advisory-only verdict closed nothing, so the id blocked every
 * release cut until someone asked for a review by hand (22 ids on 2026-12-29; 11 of the 15 bugs those reviews found
 * still confirmed on main).
 *
 * `currentFormReviewDue`: the last verdict did not approve, no P0 of the id is open, and either a P0 closed after that
 * verdict, or the id was judged only once, or its second review died without a verdict. So each verdict earns at most one more review per round of fixes: an id whose
 * second verdict is advisory again, or re-finds a closed P0, stays open for a person and never loops.
 *
 * `currentFormWindow`: `base..head` over main's own code. `head` holds the tree of the main tip; `base` is that tree with
 * the change's kernel files as they were before the change. The diff is therefore the change and every later edit of
 * its files, fixes included, and none of the unrelated history a `M^1..tip` range would drag in. Both are commits on
 * top of the tip, so the pending commit stays an ancestor and the reviewer's own commits recut onto main as usual.
 * The successors of a moved or split file belong to the change too (`followMoves`). A window that cannot show the change
 * is `refused`: an empty diff or a bare deletion reads as approvable, and would close the id over unreviewed kernel logic.
 * The review itself keeps the full bar: fresh Opus session, pool fuzz at `head`, rejecting FP pin, preflight.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { readKernelManifestAtGitRef } from '../kernel-manifest-membership.ts'
import { gitOut } from './merge-infra-git.mts'
import { type FoldedFinding, isOpenP0 } from './post-merge-review-ledger.mts'
import { loadRepoMoveLedger } from './path-aliases.ts'
import type { ReviewState } from './post-merge-review-state.mts'

interface Window {
  readonly base: string
  readonly head: string
}

/** May the settled review `state` run once more on main's current form of its change (see the module doc)? */
export function currentFormReviewDue(
  state: ReviewState | undefined,
  findings: readonly FoldedFinding[],
): boolean {
  if (state === undefined || state.filedRanges.size === 0) return false
  const own = findings.filter(f => f.reviewId === state.reviewId && f.severity === 'P0')
  if (own.some(isOpenP0)) return false
  const { attempt } = state
  // An infra fault of the second review itself: the next landing starts it again.
  if (attempt.kind === 'errored' || attempt.kind === 'orphaned') return true
  if (attempt.kind !== 'settled' || attempt.verdict !== 'rejected') return false
  const settledAt = Date.parse(attempt.outcomeAt)
  const fixedSince = own.some(f => f.closedAt !== undefined && Date.parse(f.closedAt) >= settledAt)
  return fixedSince || state.filedRanges.size === 1
}

type RunGit = (args: readonly string[], env?: NodeJS.ProcessEnv) => string

export type CurrentForm =
  | ({ readonly kind: 'window' } & Window)
  /** No diff over main shows the change: never reviewed, the id stays open. */
  | { readonly kind: 'refused'; readonly reason: string }

/** Rename / copy pairs of one diff. The low similarity still pairs each part of a file split into a few. */
function movedPairs(git: RunGit, from: string, to: string): (readonly [string, string])[] {
  const detect = ['-C20%', '--find-copies-harder', '-l0', '--diff-filter=RC', '--name-status']
  const out = git(['diff', ...detect, from, to, '--', 'src/server'])
  return out.split('\n').flatMap(row => {
    const [, source, target] = row.split('\t')
    return source && target ? [[source, target] as const] : []
  })
}

/**
 * `files` plus every successor that git (over `head..tip`, or in the landing that deleted the file) or the path-move
 * ledger names for them, transitively; or the first file that is gone from the tip without one.
 */
function followMoves(
  git: RunGit,
  files: readonly string[],
  o: { readonly repoDir: string; readonly head: string; readonly tip: string },
  isMember: (file: string) => boolean,
): { readonly files: readonly string[]; readonly lost: string | null } {
  const tree = (rev: string) =>
    new Set(git(['ls-tree', '-r', '--name-only', rev, '--', 'src/server']).split('\n'))
  const [atHead, atTip] = [tree(o.head), tree(o.tip)]
  const { moves } = loadRepoMoveLedger(o.repoDir)
  const named = [...movedPairs(git, o.head, o.tip), ...moves.map(m => [m.from, m.to] as const)]
  const followed = new Set(files)
  // A Set visits the entries added while it is walked.
  for (const file of followed) {
    // A file the change itself deleted needs no successor: its deletion is the change.
    const gone = !atTip.has(file) && (atHead.has(file) || !files.includes(file))
    const pairs = [...named]
    if (gone) {
      const log = ['log', '--first-parent', '-m', '--no-renames', '--diff-filter=D', '-1']
      const landing = git([...log, '--format=%H', `${o.head}..${o.tip}`, '--', file])
      if (landing) pairs.push(...movedPairs(git, `${landing}^1`, landing))
    }
    // A successor that has moved on as well is followed to where it went.
    const next = pairs.flatMap(([from, to]) =>
      from === file && (isMember(to) || !atTip.has(to)) ? [to] : [],
    )
    if (gone && next.length === 0) return { files: [...followed], lost: file }
    for (const f of next) followed.add(f)
  }
  return { files: [...followed], lost: null }
}

/**
 * The change `landed` (its landing range) as it stands at the main tip `tip`; git faults throw
 * `MergeInfraFault`.
 */
export function currentFormWindow(o: {
  readonly repoDir: string
  readonly env: NodeJS.ProcessEnv
  readonly id: string
  readonly landed: Window
  readonly tip: string
}): CurrentForm {
  const git: RunGit = (args, env = o.env) =>
    gitOut(o.repoDir, ['-c', 'core.quotePath=false', ...args], env).trim()
  const { base, head } = o.landed
  const changed = git(['diff', '--no-renames', '--name-only', base, head]).split('\n')
  const manifests = [base, head, o.tip].map(r => readKernelManifestAtGitRef(o.repoDir, r))
  const kernel = changed.filter(f => manifests.some(m => m?.has(f)))
  // A pending id whose landing touched no file of any manifest is still judged on its server sources.
  const isSource = (f: string) => f.startsWith('src/server/')
  const tipKernel = manifests[2]
  const isMember = (f: string) => (kernel.length > 0 && tipKernel ? tipKernel.has(f) : isSource(f))
  const own = kernel.length > 0 ? kernel : changed.filter(isSource)
  const { files, lost } = followMoves(git, own, { repoDir: o.repoDir, head, tip: o.tip }, isMember)
  if (lost !== null)
    return { kind: 'refused', reason: `${lost} is gone from main and nothing names its successor` }
  const dir = mkdtempSync(join(tmpdir(), 'kovo-current-form-'))
  try {
    const env = { ...o.env, GIT_INDEX_FILE: join(dir, 'index') }
    git(['read-tree', o.tip], env)
    for (const f of files) {
      const [mode, , blob] = git(['ls-tree', base, '--', f]).split(/\s+/)
      if (mode && blob) git(['update-index', '--add', '--cacheinfo', `${mode},${blob},${f}`], env)
      else git(['update-index', '--force-remove', '--', f], env)
    }
    const [baseTree, tipTree] = [
      git(['write-tree'], env),
      git(['rev-parse', '--verify', `${o.tip}^{tree}`]),
    ]
    if (baseTree === tipTree)
      return { kind: 'refused', reason: 'empty diff: main holds nothing of the change' }
    const commit = (tree: string, parent: string, subject: string, body: string) =>
      git(['commit-tree', tree, '-p', parent, '-m', subject, '-m', body])
    const list = `Files: ${files.join(', ')}`
    const before = commit(
      baseTree,
      o.tip,
      `review base of ${o.id}: main with that change's files as they were before it`,
      list,
    )
    const now = commit(
      tipTree,
      before,
      `review subject of ${o.id}: that change as it stands on main now`,
      `The tree is main ${o.tip.slice(0, 12)}. The diff holds the change and every later edit of its files, fixes ` +
        `included. Callers in the base tree may no longer match those files, so a repro may crash there.\n\n${list}`,
    )
    return { kind: 'window', base: before, head: now }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
