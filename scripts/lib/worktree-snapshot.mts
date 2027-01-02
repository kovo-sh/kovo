/**
 * A working tree as a commit: what an offloaded command ships when the tree has uncommitted edits
 * (post-job-remote-offload.mts, kernel-check-offload.mts, pool-op.mts).
 *
 * Its own module on purpose. A dispatcher started before this file existed still loads scripts of the updated checkout
 * lazily, and those must not link against an export its already loaded post-job-remote-offload.mts lacks.
 */
import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdtempSync, rmSync, statSync, utimesSync } from 'node:fs'
import { join, resolve } from 'node:path'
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

/**
 * Copy `cwd`'s own index to `file` for `git read-tree --reset HEAD`, which keeps the file stats of every entry that
 * equals HEAD: `git add` then reads only files that changed. An index without stats makes it hash the whole tree (26,000
 * files, 2 s of CPU). No index yet: no copy, and git starts from none.
 *
 * Git trusts an entry's stats only when the file is older than the index. The copy says it is a second older than the
 * original, so a file written right after the original was saved is still compared by content.
 */
export function copyIndex(cwd: string, env: Env, file: string): void {
  const own = resolve(cwd, git(cwd, ['rev-parse', '--git-path', 'index'], env).trim())
  if (!existsSync(own)) return
  const { atimeMs, mtimeMs } = statSync(own)
  copyFileSync(own, file)
  utimesSync(file, atimeMs / 1000, mtimeMs / 1000 - 1)
}

/**
 * A commit holding `cwd`'s working tree as-is: what the command would read locally. HEAD itself when nothing differs from
 * it, so that repeated offloads of one tree ship one commit; else an unreferenced commit on top of HEAD.
 */
export function snapshotWorktree(cwd: string, env: Env): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-offload-index-'))
  try {
    const idx = { ...env, GIT_INDEX_FILE: join(dir, 'index') }
    copyIndex(cwd, env, idx.GIT_INDEX_FILE)
    git(cwd, ['read-tree', '--reset', 'HEAD'], idx)
    git(cwd, ['add', '-A', '--', '.'], idx)
    const tree = git(cwd, ['write-tree'], idx).trim()
    const [head = '', headTree] = git(cwd, ['rev-parse', 'HEAD', 'HEAD^{tree}'], env).split('\n')
    if (tree === headTree) return head
    const msg = 'post-job offload snapshot'
    return git(cwd, ['commit-tree', tree, '-p', head, '-m', msg], {
      ...env,
      ...OFFLOAD_IDENTITY,
    }).trim()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
