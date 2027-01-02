/**
 * What a branch holds through `git cherry-pick -x`. A pick copies the change under a new sha, so ancestry alone reads
 * the original commit as absent. The release gate (post-merge-review-release-scope.mts) asks here which original commits
 * a commit copied since it left `main`. Picks made before that are on `main` too, and the shas they name may be long
 * pruned. A commit on `main` never left it, so it has no picks to trace.
 */
import { gateGitCommits, gateGitProbe, gateGitRead } from './gate-git.mts'

/** The refs that count as `main`, whichever of them the checkout has. */
const MAIN_REFS = ['refs/remotes/origin/main', 'refs/heads/main']

const PICK_LINE = 'cherry picked from commit'
const PICK_RE = /\(cherry picked from commit ([0-9a-f]{64}|[0-9a-f]{40})\)/g

export interface CherryPicks {
  /** The commits the `(cherry picked from commit <sha>)` lines name, each with the commits that carry its line. */
  readonly sources: ReadonlyMap<string, readonly string[]>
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
function mainTips(root: string): string[] {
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
    ...['log', '-z', '--format=%H%n%B', '-F', `--grep=${PICK_LINE}`],
    ...[rev, ...forks, '--'],
  ])
  const pickers = new Map<string, string[]>()
  for (const entry of log.split('\0').filter(Boolean)) {
    const picker = entry.slice(0, entry.indexOf('\n'))
    for (const [, sha] of entry.matchAll(PICK_RE))
      pickers.set(sha!, [...(pickers.get(sha!) ?? []), picker])
  }
  const sources = new Map<string, readonly string[]>()
  const copied = new Set<string>()
  const unresolved: string[] = []
  const commits = gateGitCommits(root, pickers.keys())
  for (const [sha, by] of pickers) {
    if (!commits.has(sha)) {
      unresolved.push(sha)
      continue
    }
    sources.set(sha, by)
    for (const own of ownCommits(root, sha)) copied.add(own)
  }
  return { sources, copied, unresolved }
}
