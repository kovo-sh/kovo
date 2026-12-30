/** Move a branch to the formatting commit made on top of its tip (enqueue-autofix.mts, pool-oxfmt.mts). */
type Git = (cwd: string, args: string[]) => { code: number; stdout: string }

interface BranchMove {
  readonly repoRoot: string
  readonly branch: string
  readonly git: Git
  readonly say: (line: string) => void
  /** Prefix of the `_CHECKOUT_STALE` line and, in lower case, the reflog message. */
  readonly tag: string
}

/** Checkouts (any worktree, incl. the main one) whose HEAD is `refs/heads/<branch>`. */
function branchCheckouts(git: Git, repoRoot: string, branch: string): string[] | null {
  const r = git(repoRoot, ['worktree', 'list', '--porcelain'])
  if (r.code !== 0) return null
  return r.stdout.split('\n\n').flatMap(block => {
    const lines = block.split('\n')
    const path = lines.find(l => l.startsWith('worktree '))?.slice('worktree '.length)
    return path && lines.includes(`branch refs/heads/${branch}`) ? [path] : []
  })
}

/** Move `refs/heads/<branch>` old -> new (CAS) and carry clean checkouts of it along; a reason on refusal. */
export function moveFormattedBranch(i: BranchMove, oldSha: string, newSha: string): string | null {
  const { git, repoRoot, branch, tag } = i
  const checkouts = branchCheckouts(git, repoRoot, branch)
  if (checkouts === null) return 'worktree-list-failed'
  for (const wt of checkouts) {
    const st = git(wt, ['status', '--porcelain', '--untracked-files=no'])
    if (st.code !== 0 || st.stdout) return `checkout-dirty: ${wt}`
  }
  const reflog = tag.toLowerCase().replaceAll('_', '-')
  const ref = `refs/heads/${branch}`
  if (git(repoRoot, ['update-ref', '-m', reflog, ref, newSha, oldSha]).code !== 0)
    return 'ref-moved'
  for (const wt of checkouts) {
    if (git(wt, ['read-tree', '-m', '-u', oldSha, newSha]).code !== 0)
      i.say(
        `${tag}_CHECKOUT_STALE branch=${branch} worktree=${wt} (index left at ${oldSha.slice(0, 12)})`,
      )
  }
  return null
}
