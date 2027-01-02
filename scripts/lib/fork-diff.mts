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

/** The files of `merge-base(main, tip)..tip` (renames split into delete + add). */
export function forkDiff(
  git: Git,
  cwd: string,
  main: string,
  tip: string,
): ForkDiff & { changed: string[] } {
  const base = git(cwd, ['merge-base', main, tip])
  if (base.code !== 0) throw new Error(`pre-enqueue: no merge-base of main ${main} and ${tip}`)
  const diff = git(cwd, ['diff', '--name-only', '--no-renames', '-z', base.stdout, tip])
  if (diff.code !== 0)
    throw new Error(`pre-enqueue: cannot diff ${tip} against its main fork point`)
  return { changed: diff.stdout.split('\0').filter(Boolean), base: base.stdout }
}
