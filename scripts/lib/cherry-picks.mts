/**
 * What a branch holds through `git cherry-pick -x`. A pick copies the change under a new sha, so ancestry alone reads
 * the original commit as absent. The release gates (post-merge-review-release-scope.mts, kernel-post-review-scan.ts)
 * ask here which original commits a branch copied since it left `main`. Picks made before that are on `main` too, and
 * the shas they name may be long pruned.
 */
import { gateGitCommits, gateGitProbe, gateGitRead } from './gate-git.mts'

/** The refs that count as `main`, whichever of them the checkout has. */
const MAIN_REFS = ['refs/remotes/origin/main', 'refs/heads/main']

const PICK_LINE = 'cherry picked from commit'
const PICK_RE = /\(cherry picked from commit ([0-9a-f]{64}|[0-9a-f]{40})\)/g

export interface CherryPicks {
  /** The commits the `(cherry picked from commit <sha>)` lines name. */
  readonly sources: ReadonlySet<string>
  /** `sources`, plus every commit a picked merge brought (`git cherry-pick -m 1`: `<merge>^1..<merge>`). */
  readonly copied: ReadonlySet<string>
  /** Named shas that are no commit in this repo: nothing can be said about what they copied. */
  readonly unresolved: readonly string[]
}

/** The commits `<commit>^1..<commit>`: the commit itself, or everything a merge brought. */
export function ownCommits(root: string, commit: string): string[] {
  const parent = gateGitProbe(root, ['rev-parse', '--verify', '--quiet', `${commit}^1`])
  const not = parent.ok ? [`^${parent.stdout.trim()}`] : []
  return gateGitRead(root, ['rev-list', commit, ...not])
    .split('\n')
    .filter(Boolean)
}

/** The distinct commits `origin/main` and `main` point at. */
export function mainTips(root: string): string[] {
  const tips = MAIN_REFS.flatMap(ref => {
    const r = gateGitProbe(root, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
    return r.ok ? [r.stdout.trim()] : []
  })
  return [...new Set(tips)]
}

/**
 * Reads the picks `rev` made since it left `main` (`<merge-base>..<rev>`); throws `GateGitReadError` when git cannot
 * list them. Without a merge base (no main ref, unrelated history) it reads the full history.
 */
export function readCherryPicks(root: string, rev: string): CherryPicks {
  const forks = mainTips(root).flatMap(tip => {
    const r = gateGitProbe(root, ['merge-base', tip, rev])
    return r.ok ? [`^${r.stdout.trim()}`] : []
  })
  const log = gateGitRead(root, [
    ...['log', '--format=%B', '-F', `--grep=${PICK_LINE}`],
    ...[rev, ...forks, '--'],
  ])
  const sources = new Set<string>()
  const copied = new Set<string>()
  const unresolved: string[] = []
  const named = new Set([...log.matchAll(PICK_RE)].map(m => m[1]!))
  const commits = gateGitCommits(root, named)
  for (const sha of named) {
    if (!commits.has(sha)) {
      unresolved.push(sha)
      continue
    }
    sources.add(sha)
    for (const own of ownCommits(root, sha)) copied.add(own)
  }
  return { sources, copied, unresolved }
}
