import { spawnSync } from 'node:child_process'
import { exitStatus, spawnSyncExit } from './merge-infra-verdict.mts'

type GitOut = { code: number; stdout: string; stderr?: string }
export type Git = (cwd: string, args: string[], timeout?: number) => GitOut

export const defaultGit: Git = (cwd, args, timeout) => {
  const r = spawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    timeout,
    killSignal: 'SIGKILL',
    maxBuffer: 32 << 20,
  })
  const stderr = (r.stderr ?? '').trim() || (r.error ? `git: ${r.error.message}` : '')
  // No exit status (spawn error, ENOBUFS, timeout, kill) is its shell status (127 / 124 / 128+n), never git's exit 1.
  return { code: exitStatus(spawnSyncExit(r)), stdout: (r.stdout ?? '').trim(), stderr }
}

/** The files a branch changed, and the fork point they were diffed against. */
export interface ForkDiff {
  readonly changed: readonly string[]
  readonly base: string
}

/** `no-common-history`: git found no commit `main` and `tip` share, so there is no diff and no list of files. */
export type ForkDiffResult =
  | { readonly kind: 'forked'; readonly diff: ForkDiff & { changed: string[] } }
  | { readonly kind: 'no-common-history' }

/** The files of `merge-base(main, tip)..tip` (renames split into delete + add). Throws when git itself fails. */
export function forkDiff(git: Git, cwd: string, main: string, tip: string): ForkDiffResult {
  const base = git(cwd, ['merge-base', main, tip])
  // git's answer for unrelated commits is exit 1 and no commit; a missing object or a killed git is another exit.
  if (base.code === 1 && !base.stdout) return { kind: 'no-common-history' }
  if (base.code !== 0)
    throw new Error(
      `pre-enqueue: git merge-base of main ${main} and ${tip} exited ${base.code}: ${base.stderr ?? ''}`,
    )
  const diff = git(cwd, ['diff', '--name-only', '--no-renames', '-z', base.stdout, tip])
  if (diff.code !== 0)
    throw new Error(`pre-enqueue: cannot diff ${tip} against its main fork point`)
  const changed = diff.stdout.split('\0').filter(Boolean)
  return { kind: 'forked', diff: { changed, base: base.stdout } }
}
