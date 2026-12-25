/**
 * merge-batch's git runner. A leaf module: the train's compose child (merge-train-compose-child.mts) starts once per
 * composed tip, so its graph never loads the default gate (merge-batch-default-gate.mts) for one git call.
 */
import { spawnSync } from 'node:child_process'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { type ChildExit, spawnSyncExit } from './merge-infra-verdict.mts'

export interface GitResult {
  readonly ok: boolean
  readonly status: number | null
  /** How git ended: only an `exited` run carries a git verdict code; a kill / spawn / ENOBUFS fault named none. */
  readonly exit: ChildExit
  readonly out: string
  readonly err: string
}
/** merge-batch's git runner: throws with git's last stderr lines on a non-zero exit unless `allowFail`. */
export function git(
  cwd: string,
  args: string[],
  { env, allowFail = false }: { env?: NodeJS.ProcessEnv | undefined; allowFail?: boolean } = {},
): GitResult {
  const childEnv = ensureKovoTmpEnv(env ? { ...process.env, ...env } : process.env)
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: childEnv, maxBuffer: 64 << 20 })
  const tail = () => (r.stderr || '').trim().split('\n').slice(-3).join(' | ')
  if (r.status !== 0 && !allowFail)
    throw new Error(`git ${args.join(' ')} failed (${r.status}): ${tail()}`)
  return {
    ok: r.status === 0,
    status: r.status,
    exit: spawnSyncExit(r),
    out: (r.stdout || '').trim(),
    err: (r.stderr || '').trim(),
  }
}
