/**
 * Git half of an early-started `--dag` job (kovo-dispatch-dag-early-start.mts), plumbing only:
 *   - `composeStartBase`: main plus the checked tips of the unlanded upstreams, the commit the job branches from;
 *   - `replayOwnChange`: once the upstreams landed, the job's own change as ONE commit on the current main. The merge
 *     base is the start base, so whatever the upstreams were when the job started never reads as the job's diff, also
 *     when a repair rewrote or dropped part of them, or when they never landed. A tip rebuilt without the start base is
 *     refused: against it, everything the tip lacks would read as deleted by the job. A conflict changes nothing.
 */
import { existsSync } from 'node:fs'
import { commitOf, resolveCommand, startBaseInHistory } from './kovo-dispatch-dag-early-record.mts'
import { mergedCommit } from './pre-enqueue-merged-commit.mts'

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
}

export function replayOwnChange(git: Git, at: ReplayInput): Replay {
  const { repoRoot, branch, startBase, landedMain } = at
  const fault = (what: string, stderr = ''): Replay => ({
    kind: 'fault',
    detail: `${what}${stderr ? `: ${stderr.split('\n')[0]}` : ''}`,
  })
  const main = commitOf(git, repoRoot, MAIN)
  if (!main) return fault('main-unresolved')
  const tip = commitOf(git, repoRoot, `refs/heads/${branch}`)
  if (!tip) return { kind: 'replayed', base: main, tip: null }
  const mergedMain = landedMain === null ? false : tipContains(git, repoRoot, landedMain, tip)
  if (mergedMain === null) return fault('ancestry-unreadable')
  let start = startBase
  let base = startBase
  if (!mergedMain) {
    const own = startInTip(git, { repoRoot, startBase, tip })
    if (own.kind === 'unreadable') return fault('start-base-unreadable', own.why)
    if (own.kind === 'absent') {
      return fault(
        `its history no longer holds the start base ${startBase}. Check that \`git diff main...${branch}\` is only ` +
          `its own change, then run \`${resolveCommand(repoRoot, branch)} --resolved $(git rev-parse ${branch})\``,
      )
    }
    base = start = own.sha
  } else {
    const mb = git(repoRoot, ['merge-base', main, tip])
    if (mb.code !== 0 || !mb.stdout) return fault('no-merge-base', mb.stderr)
    base = mb.stdout.split('\n')[0]!
    const left = upstreamLeftovers(git, repoRoot, { base, startBase, tip })
    if (left === null) return fault('diff-unreadable')
    if (left.length) return { kind: 'conflict', base: main, files: left }
  }
  const mergeArgs = ['merge-tree', '--write-tree', '--name-only', '--no-messages']
  const merge = git(repoRoot, [...mergeArgs, `--merge-base=${base}`, main, tip])
  if (merge.code !== 0 && merge.code !== 1) return fault('merge-tree', merge.stderr)
  const [tree, ...files] = merge.stdout.split('\n').filter(Boolean)
  if (merge.code === 1) return { kind: 'conflict', base: main, files: [...new Set(files)] }
  if (!tree) return fault('merge-tree printed no tree')
  const next = ownCommit(git, { repoRoot, main, tip, tree, startBase: start })
  if (next === null) return fault('commit-tree')
  const moved = moveBranch(git, at, tip, next)
  return moved === null ? { kind: 'replayed', base: main, tip: next } : fault('branch-move', moved)
}

type StartInTip =
  | { readonly kind: 'found'; readonly sha: string }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unreadable'; readonly why: string }

/**
 * The commit of the tip's history its own change starts after: the start base, or the copy a rebase made of it. The
 * start base is an empty commit, so a copy with content (an amend) also holds own work and marks no such point.
 */
function startInTip(
  git: Git,
  at: { repoRoot: string; startBase: string; tip: string },
): StartInTip {
  const { repoRoot, startBase, tip } = at
  const contained = tipContains(git, repoRoot, startBase, tip)
  if (contained === null) return { kind: 'unreadable', why: 'ancestry' }
  if (contained) return { kind: 'found', sha: startBase }
  const copy = startBaseInHistory(git, repoRoot, tip)
  if (copy.kind === 'none') return { kind: 'absent' }
  if (copy.kind === 'unreadable') return copy
  const sha = copy.record.startBase
  const { code, stderr } = git(repoRoot, ['diff', '--quiet', `${sha}^`, sha])
  if (code === 0) return { kind: 'found', sha }
  return code === 1 ? { kind: 'absent' } : { kind: 'unreadable', why: stderr }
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

/** `tree` as one commit on `main` carrying the own commits' author, messages and trailers; main itself when equal. */
function ownCommit(
  git: Git,
  at: { repoRoot: string; main: string; tip: string; tree: string; startBase: string },
): string | null {
  const { repoRoot, main, tip, tree, startBase } = at
  const mainTree = git(repoRoot, ['rev-parse', '--verify', `${main}^{tree}`])
  if (mainTree.code !== 0) return null
  if (mainTree.stdout === tree) return main
  const range = [tip, `^${startBase}`, `^${main}`]
  const field = (format: string, ...args: string[]) => {
    const r = git(repoRoot, ['log', '--reverse', '--no-merges', `--format=${format}%x1e`, ...args])
    return r.code === 0 ? r.stdout.split('\x1e').flatMap(s => s.trim() || []) : null
  }
  const own = field('%B', ...range)
  const bodies = own?.length ? own : field('%B', '-1', tip) // only merge commits: the tip's last plain message
  const trailers = field('%(trailers:only,unfold)', ...range)
  const who = git(repoRoot, ['show', '-s', '--format=%an%x1f%ae', tip])
  if (!bodies?.length || trailers === null || who.code !== 0) return null
  const [name = '', email = ''] = who.stdout.split('\x1f')
  // git reads trailers only from the last paragraph: several messages repeat their union there.
  const union = [...new Set(trailers.flatMap(t => t.split('\n')))].join('\n')
  const message = bodies.length === 1 ? bodies[0]! : [...bodies, union].filter(Boolean).join('\n\n')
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
