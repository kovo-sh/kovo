/**
 * The ONE git runner of every scripts/lib/merge-train-*.mts module (guarded by
 * scripts/static-invariants/merge-train-raw-git.mts). A git run either `exited` by itself
 * with a code, or is a `fault` (spawn error, ENOBUFS, signal, timeout: merge-infra-verdict `spawnSyncExit`). Each
 * caller maps only the exit codes git documents as a verdict for that command; every other exit is an infra fault
 * (retried, never blame). "A stage / path is absent" is read only from a listing that exited 0 (`ls-files -u`,
 * `ls-tree`), never from a non-zero `git show` (missing object, stale index.lock, ENOSPC all exit 128 too).
 */
import { spawnSync } from 'node:child_process'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { trainGitEnv } from './merge-batch-landing.mts'
import { MergeInfraFault } from './merge-train-thrown-fail.mts'
import {
  type BranchCasDelete,
  casDeleteBranch,
  type GitRun,
  gitRunOf,
  gitStepFault,
} from './git-branch-cas.mts'

export {
  type BranchCasDelete,
  type GitCode,
  type GitRun,
  gitExitVerdict,
  gitStepFault,
  gitVerdict,
} from './git-branch-cas.mts'

type Env = Record<string, string | undefined>

const label = (args: readonly string[]) => `git ${args.slice(0, 2).join(' ')}`

/**
 * Run git in `cwd` with the train git env (rerere off) overlaid on `env`; never throws. `timeoutMs` is a caller's own
 * registered bound (e.g. merge-batch-publish `LANDING_GIT_TIMEOUT_MS`); a run it kills is a `fault`.
 */
export function trainGit(
  cwd: string,
  args: readonly string[],
  env: Env,
  timeoutMs?: number,
): GitRun {
  let childEnv: NodeJS.ProcessEnv
  try {
    childEnv = ensureKovoTmpEnv({ ...env, ...trainGitEnv(env) })
  } catch (err) {
    return {
      kind: 'fault',
      fault: 'setup',
      detail: `${label(args)}: ${(err as Error)?.message ?? err}`,
    }
  }
  const r = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: childEnv,
    maxBuffer: 64 << 20,
    ...(timeoutMs === undefined ? {} : { timeout: timeoutMs }),
  })
  return gitRunOf(r, label(args))
}

/** stdout of a run that must exit 0; any other end throws `MergeInfraFault` (its fault kind kept). */
export function gitOut(cwd: string, args: readonly string[], env: Env): string {
  const run = trainGit(cwd, args, env)
  const f = gitStepFault(run, label(args))
  if (f || run.kind !== 'exited')
    throw new MergeInfraFault(f?.fault ?? 'no_verdict', f?.detail ?? label(args))
  return run.stdout
}

/**
 * `rev:path` blob text, or null when `rev` does not track `path` as a file (`git ls-tree` exited 0 without a blob
 * entry: git's own answer). A faulted listing (bad rev, missing object) or read throws `MergeInfraFault`.
 */
export function blobAt(cwd: string, rev: string, path: string, env: Env): string | null {
  const listed = gitOut(cwd, ['ls-tree', '-z', rev, '--', path], env)
  // `<mode> <type> <oid>\t<path>`
  const entry = listed.split('\0').find(e => e.slice(e.indexOf('\t') + 1) === path)
  const [, type, oid] = entry?.split('\t')[0]?.split(' ') ?? []
  if (type !== 'blob' || !oid) return null
  return gitOut(cwd, ['cat-file', 'blob', oid], env)
}

/**
 * Delete `refs/heads/<branch>` only while it still points at `sha` (git-branch-cas `casDeleteBranch` through the train
 * git runner): `deleted`, `moved` (a CAS miss: the branch is kept) or an infra fault.
 */
export function deleteBranchAt(
  cwd: string,
  branch: string,
  sha: string,
  env: Env,
): BranchCasDelete {
  return casDeleteBranch(args => trainGit(cwd, args, env), branch, sha)
}
