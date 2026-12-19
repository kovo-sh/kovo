/**
 * The ONE git runner of the merge-train resolvers (merge-train-conflict-stages, -manifest-conflict, -plans-append,
 * -generated-reset; guarded by scripts/static-invariants/merge-train-raw-git.mts). A git run either `exited` by itself
 * with a code, or is a `fault` (spawn error, ENOBUFS, signal, timeout: merge-infra-verdict `spawnSyncExit`). Each
 * caller maps only the exit codes git documents as a verdict for that command; every other exit is an infra fault
 * (retried, never blame). "A stage / path is absent" is read only from a listing that exited 0 (`ls-files -u`,
 * `ls-tree`), never from a non-zero `git show` (missing object, stale index.lock, ENOSPC all exit 128 too).
 */
import { spawnSync } from 'node:child_process'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { trainGitEnv } from './merge-batch-landing.mts'
import {
  type ChildExit,
  childVerdict,
  type FaultOutcome,
  type InfraFault,
  type InfraVerdict,
  inconclusive,
  spawnSyncExit,
} from './merge-infra-verdict.mts'
import { MergeInfraFault } from './merge-train-thrown-fail.mts'

type Env = Record<string, string | undefined>

/** How one git run ended: exited by itself (any code), or a fault with no exit status of its own. */
export type GitRun =
  | {
      readonly kind: 'exited'
      readonly code: number
      readonly stdout: string
      readonly stderr: string
    }
  | { readonly kind: 'fault'; readonly fault: InfraFault; readonly detail: string }

const label = (args: readonly string[]) => `git ${args.slice(0, 2).join(' ')}`
const firstLine = (s: string) => s.trim().split('\n')[0] ?? ''

/**
 * One git run -> git's own exit code when it is one of `verdicts` (the command's documented verdict codes), else
 * inconclusive: a run with no exit status of its own (spawn / timeout / signal) or an undocumented exit.
 */
export function gitExitVerdict(
  r: { readonly exit: ChildExit; readonly err: string },
  what: string,
  verdicts: readonly number[],
): InfraVerdict<number> {
  const v = childVerdict(r.exit, what, code => (verdicts.includes(code) ? code : null))
  if (v.kind === 'conclusive') return v
  const stderr = firstLine(r.err)
  return stderr ? inconclusive(v.fault, `${v.detail}: ${stderr}`) : v
}

/** Run git in `cwd` with the train git env (rerere off) overlaid on `env`; never throws. */
export function trainGit(cwd: string, args: readonly string[], env: Env): GitRun {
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
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: childEnv, maxBuffer: 64 << 20 })
  const exit = spawnSyncExit(r)
  const stdout = r.stdout || ''
  const stderr = r.stderr || ''
  if (exit.kind === 'exited') return { kind: 'exited', code: exit.code, stdout, stderr }
  // No verdict codes: a run with no exit status of its own is always inconclusive (spawn / timeout / crash).
  const v = gitExitVerdict({ exit, err: stderr }, label(args), [])
  const fault = v.kind === 'inconclusive' ? v.fault : 'no_verdict'
  return { kind: 'fault', fault, detail: v.kind === 'inconclusive' ? v.detail : label(args) }
}

type GitFault = Extract<FaultOutcome, { readonly kind: 'infra_fault' }>

/** A run whose only verdict is exit 0 -> null (succeeded) or its infra fault (any other exit names no verdict). */
export function gitStepFault(run: GitRun, what: string): GitFault | null {
  if (run.kind === 'fault')
    return { kind: 'infra_fault', fault: run.fault, detail: `${what}: ${run.detail}` }
  if (run.code === 0) return null
  const detail = `${what}: exited ${run.code}: ${firstLine(run.stderr)}`
  return { kind: 'infra_fault', fault: 'no_verdict', detail }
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
