/**
 * A working tree as a commit: what an offloaded command ships when the tree has uncommitted edits
 * (post-job-remote-offload.mts, kernel-check-offload.mts, pool-op.mts).
 *
 * Its own module on purpose. A dispatcher started before this file existed still loads scripts of the updated checkout
 * lazily, and those must not link against an export its already loaded post-job-remote-offload.mts lacks.
 */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'

type Env = Record<string, string | undefined>
const MAX_BUFFER_BYTES = 64 << 20
export const OFFLOAD_IDENTITY = Object.freeze({
  GIT_AUTHOR_NAME: 'kovo-post-job-offload',
  GIT_AUTHOR_EMAIL: 'post-job-offload@kovo.invalid',
  GIT_COMMITTER_NAME: 'kovo-post-job-offload',
  GIT_COMMITTER_EMAIL: 'post-job-offload@kovo.invalid',
})

/** `git args` in `cwd`; a failure throws. */
export function git(cwd: string, args: readonly string[], env: Env): string {
  const r = spawnSync('git', args, { cwd, env, encoding: 'utf8', maxBuffer: MAX_BUFFER_BYTES })
  if (r.status !== 0) {
    throw new Error(
      `git ${args.join(' ')} failed: ${String(r.stderr ?? r.error?.message ?? '').trim()}`,
    )
  }
  return String(r.stdout)
}

/** An unreferenced commit (parent HEAD) holding `cwd`'s working tree as-is: what the command would read locally. */
export function snapshotWorktree(cwd: string, env: Env): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-offload-index-'))
  try {
    const idx = { ...env, GIT_INDEX_FILE: join(dir, 'index') }
    git(cwd, ['read-tree', 'HEAD'], idx)
    git(cwd, ['add', '-A', '--', '.'], idx)
    const tree = git(cwd, ['write-tree'], idx).trim()
    const head = git(cwd, ['rev-parse', 'HEAD'], env).trim()
    const msg = 'post-job offload snapshot'
    return git(cwd, ['commit-tree', tree, '-p', head, '-m', msg], {
      ...env,
      ...OFFLOAD_IDENTITY,
    }).trim()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
