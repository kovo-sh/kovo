import { existsSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { WORKTREE_DEP_LINKS } from './link-worktree-deps.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'

type Env = Record<string, string | undefined>
type Git = (cwd: string, args: string[], timeout?: number) => { code: number }

/** Run a synchronous check at a detached commit with the source checkout's installed dependencies. */
export function withScratchWorktree<T>(
  {
    repoRoot,
    sha,
    env,
    git,
    prefix,
    setupTimeout,
  }: {
    repoRoot: string
    sha: string
    env: Env
    git: Git
    prefix: string
    setupTimeout?: number
  },
  run: (worktree: string, env: Env) => T,
): T | { ok: false; failed: 'worktree-add' } {
  const runEnv = ensureKovoTmpEnv(env)
  const scratch = mkdtempSync(join(resolveKovoTmpDir(runEnv), prefix))
  const worktree = join(scratch, 'wt')
  try {
    const added = git(
      repoRoot,
      ['worktree', 'add', '--quiet', '--detach', worktree, sha],
      setupTimeout,
    )
    if (added.code !== 0) return { ok: false, failed: 'worktree-add' }
    for (const rel of WORKTREE_DEP_LINKS) {
      const source = join(repoRoot, rel)
      const dest = join(worktree, rel)
      if (existsSync(source) && existsSync(dirname(dest)) && !existsSync(dest))
        symlinkSync(source, dest)
    }
    return run(worktree, runEnv)
  } finally {
    git(repoRoot, ['worktree', 'remove', '--force', worktree])
    rmSync(scratch, { recursive: true, force: true })
  }
}
