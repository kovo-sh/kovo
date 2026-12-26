/**
 * Git half of an early-started `--dag` job (kovo-dispatch-dag-early-start.mts), plumbing only:
 *   - `composeStartBase`: main plus the checked tips of the unlanded upstreams, the commit the job branches from;
 *   - `replayOwnChange`: once the upstreams landed, the job's own change as ONE commit on the current main. The merge
 *     base is the start base, so whatever the upstreams were when the job started never reads as the job's diff, also
 *     when a repair rewrote or dropped part of them, or when they never landed. A tip without the start base in its
 *     history (amended, rebased, squashed) is refused until an operator names the commit its own change starts after.
 *     A conflict, or a replay that would lose the own change, changes nothing.
 */
import { existsSync } from 'node:fs'
import { commitOf, withoutStartMessage } from './kovo-dispatch-dag-early-record.mts'
import { mergedCommit } from './pre-enqueue-merged-commit.mts'
import { resolveCommand } from './unlanded-upstream-guard.mts'

export type Git = (
  cwd: string,
  args: string[],
  timeout?: number,
) => { code: number; stdout: string; stderr: string }

const MAIN = 'refs/heads/main'

/** Does the branch tip `b` contain commit `a`? null = git named no verdict. */
function tipContains(git: Git, repoRoot: string, a: string, b: string): boolean | null {
  const { code } = git(repoRoot, ['merge-base', '--is-ancestor', a, b])
  return code === 0 ? true : code === 1 ? false : null
}

export type StartBase =
  | { readonly kind: 'composed'; readonly sha: string }
  | { readonly kind: 'blocked'; readonly why: string }

/** main with every upstream tip merged in, in edge order; a conflict between them blocks the early start. */
export function composeStartBase(git: Git, repoRoot: string, tips: readonly string[]): StartBase {
  let sha = commitOf(git, repoRoot, MAIN)
  if (!sha) return { kind: 'blocked', why: 'main-unresolved' }
  for (const tip of tips) {
    const merged = mergedCommit(git, repoRoot, sha, tip)
    if ('conflict' in merged)
      return { kind: 'blocked', why: `base-conflict:${merged.conflict.join(',')}` }
    if ('inconclusive' in merged) return { kind: 'blocked', why: merged.inconclusive.detail }
    sha = merged.sha
  }
  return { kind: 'composed', sha }
}

export type Replay =
  /** The branch now sits on `base` (main) with only its own change; `tip` null = the branch does not exist. */
  | { readonly kind: 'replayed'; readonly base: string; readonly tip: string | null }
  | { readonly kind: 'conflict'; readonly base: string; readonly files: readonly string[] }
  | { readonly kind: 'fault'; readonly detail: string }

export interface ReplayInput {
  readonly repoRoot: string
  readonly branch: string
  /** The branch's local worktree path (may not exist). */
  readonly worktree: string
  readonly startBase: string
  /**
   * main when the last upstream landed: a tip containing it already resolved its own merge with the landed code.
   * null = an upstream has not landed (or is not known to have): its content is always left out.
   */
  readonly landedMain: string | null
  /** The operator's answer: the commit of the branch its own change starts after. null = nobody was asked. */
  readonly ownBase: string | null
}

export function replayOwnChange(git: Git, at: ReplayInput): Replay {
  const { repoRoot, branch, startBase, landedMain, ownBase } = at
  const fault = (what: string, stderr = ''): Replay => ({
    kind: 'fault',
    detail: `${what}${stderr ? `: ${stderr.split('\n')[0]}` : ''}`,
  })
  const main = commitOf(git, repoRoot, MAIN)
  if (!main) return fault('main-unresolved')
  const tip = commitOf(git, repoRoot, `refs/heads/${branch}`)
  if (!tip) return { kind: 'replayed', base: main, tip: null }
  const holdsStart = tipContains(git, repoRoot, startBase, tip)
  if (holdsStart === null) return fault('ancestry-unreadable')
  if (ownBase === null && !holdsStart) {
    return fault(
      `its history no longer holds the start base ${startBase} (amended, rebased or squashed). Find the commit its ` +
        `own change starts after (the parent of its first own commit in \`git log main..${branch}\`), check that ` +
        `\`git diff COMMIT ${branch}\` is only its own change, then run ` +
        `\`${resolveCommand(repoRoot, branch)} --resolved $(git rev-parse ${branch}) --own-base COMMIT\``,
    )
  }
  const mergedMain = landedMain === null ? false : tipContains(git, repoRoot, landedMain, tip)
  if (mergedMain === null) return fault('ancestry-unreadable')
  const mb = git(repoRoot, ['merge-base', main, tip])
  if (mb.code !== 0 || !mb.stdout) return fault('no-merge-base', mb.stderr)
  const fork = mb.stdout.split('\n')[0]!
  const base = ownBase ?? (mergedMain ? fork : startBase)
  const inTip = tipContains(git, repoRoot, base, tip)
  if (inTip === null) return fault('ancestry-unreadable')
  if (!inTip) return fault(`${base} is not in the history of ${branch}`)
  const left = upstreamLeftovers(git, repoRoot, { base, startBase, tip })
  if (left === null) return fault('diff-unreadable')
  if (left.length) return { kind: 'conflict', base: main, files: left }
  const merge = mergeOnto(git, repoRoot, { base, main, tip })
  if (merge.kind === 'fault') return fault('merge-tree', merge.why)
  if (merge.kind === 'conflict') return { kind: 'conflict', base: main, files: merge.files }
  const mainTree = git(repoRoot, ['rev-parse', '--verify', `${main}^{tree}`])
  if (mainTree.code !== 0) return fault('main-tree-unreadable', mainTree.stderr)
  let next: string | null = main
  if (merge.tree === mainTree.stdout) {
    // Nothing would be left. The branch may only move when main holds all it did since the recorded start, or, for a
    // tip rebuilt without that start, since it left main: a wrong `base` hides own work from the merge above.
    const kept = [startBase, ...(holdsStart ? [] : [fork])].some(from => {
      const all = mergeOnto(git, repoRoot, { base: from, main, tip })
      return all.kind === 'merged' && all.tree === mainTree.stdout
    })
    if (!kept) {
      return fault(
        `replaying it from ${base} would leave nothing of its own change, and main does not hold that change. See ` +
          `\`git diff ${startBase} ${branch}\`; delete the branch if none of it is needed`,
      )
    }
  } else next = ownCommit(git, { repoRoot, branch, main, tip, tree: merge.tree, startBase, base })
  if (next === null) return fault('commit-tree')
  const moved = moveBranch(git, at, tip, next)
  return moved === null ? { kind: 'replayed', base: main, tip: next } : fault('branch-move', moved)
}

type Merged =
  | { readonly kind: 'merged'; readonly tree: string }
  | { readonly kind: 'conflict'; readonly files: readonly string[] }
  | { readonly kind: 'fault'; readonly why: string }

/** The tree of main plus what `tip` changed since `base`. */
function mergeOnto(
  git: Git,
  repoRoot: string,
  at: { base: string; main: string; tip: string },
): Merged {
  const args = ['merge-tree', '--write-tree', '--name-only', '--no-messages']
  const r = git(repoRoot, [...args, `--merge-base=${at.base}`, at.main, at.tip])
  if (r.code !== 0 && r.code !== 1) return { kind: 'fault', why: r.stderr }
  const [tree, ...files] = r.stdout.split('\n').filter(Boolean)
  if (r.code === 1) return { kind: 'conflict', files: [...new Set(files)] }
  return tree ? { kind: 'merged', tree } : { kind: 'fault', why: 'printed no tree' }
}

/**
 * Files of a tip merged with main that still hold the start base's version instead of main's: the job never touched
 * them, so they are upstream content main does not have. null = git named no verdict.
 */
function upstreamLeftovers(
  git: Git,
  repoRoot: string,
  at: { base: string; startBase: string; tip: string },
): string[] | null {
  const names = (from: string) => {
    const r = git(repoRoot, ['diff', '--name-only', '--no-renames', '-z', from, at.tip])
    return r.code === 0 ? r.stdout.split('\0').filter(Boolean) : null
  }
  const changed = names(at.base)
  const own = names(at.startBase)
  if (changed === null || own === null) return null
  const touched = new Set(own)
  return changed.filter(f => !touched.has(f))
}

/** `tree` as one commit on `main` carrying the own commits' author, messages and trailers. */
function ownCommit(
  git: Git,
  at: Record<'repoRoot' | 'branch' | 'main' | 'tip' | 'tree' | 'startBase' | 'base', string>,
): string | null {
  const { repoRoot, branch, main, tip, tree, startBase, base } = at
  const range = [tip, `^${startBase}`, `^${base}`, `^${main}`]
  const field = (format: string, ...args: string[]) => {
    const r = git(repoRoot, ['log', '--reverse', '--no-merges', `--format=${format}%x1e`, ...args])
    return r.code === 0
      ? r.stdout.split('\x1e').flatMap(s => withoutStartMessage(s.trim()) || [])
      : null
  }
  const own = field('%B', ...range)
  const bodies = own?.length ? own : field('%B', '-1', tip) // only merge commits: the tip's last plain message
  const trailers = field('%(trailers:only,unfold)', ...range)
  const who = git(repoRoot, ['show', '-s', '--format=%an%x1f%ae', tip])
  if (!bodies || trailers === null || who.code !== 0) return null
  const [name = '', email = ''] = who.stdout.split('\x1f')
  // git reads trailers only from the last paragraph: several messages repeat their union there.
  const union = [...new Set(trailers.flatMap(t => t.split('\n')))].join('\n')
  const message =
    bodies.length < 2
      ? (bodies[0] ?? `${branch}: own change`)
      : [...bodies, union].filter(Boolean).join('\n\n')
  const ident = ['-c', `user.name=${name}`, '-c', `user.email=${email}`]
  const out = git(repoRoot, [...ident, 'commit-tree', tree, '-p', main, '-m', message])
  return out.code === 0 && out.stdout ? out.stdout : null
}

/** Point `branch` at `next`, with its worktree when checked out there (git refuses to clobber edits). null = done. */
function moveBranch(git: Git, at: ReplayInput, tip: string, next: string): string | null {
  const { repoRoot, branch, worktree } = at
  const head = existsSync(worktree)
    ? git(worktree, ['symbolic-ref', '--short', '-q', 'HEAD'])
    : null
  const r =
    head?.code === 0 && head.stdout === branch
      ? git(worktree, ['checkout', '-q', '-B', branch, next])
      : git(repoRoot, ['update-ref', `refs/heads/${branch}`, next, tip])
  return r.code === 0 ? null : r.stderr || `exit ${r.code}`
}
