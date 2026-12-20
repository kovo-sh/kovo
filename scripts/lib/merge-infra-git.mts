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

/** A run that exited with one of the command's documented verdict codes (its own output kept). */
export type GitCode = {
  readonly kind: 'verdict'
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}

/**
 * One run -> its exit code when it is one of `codes` (the verdict codes git documents for that command, e.g. `[0, 1]`
 * for `merge-base --is-ancestor` / `rev-parse --verify --quiet` / `merge-tree --write-tree`), else its infra fault: a
 * run with no exit status of its own or any other exit (128: missing object, stale index.lock, ENOSPC) names no verdict.
 */
export function gitVerdict(
  run: GitRun,
  what: string,
  codes: readonly number[],
): GitCode | GitFault {
  if (run.kind === 'fault')
    return { kind: 'infra_fault', fault: run.fault, detail: `${what}: ${run.detail}` }
  if (codes.includes(run.code))
    return { kind: 'verdict', code: run.code, stdout: run.stdout, stderr: run.stderr }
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

/**
 * How a compare-and-swap branch delete ended: `deleted` (the ref was still at the checked sha), `moved` (another writer
 * moved the ref after the check: the branch is kept, never a failure verdict and never retried), or an infra fault.
 */
export type BranchCasDelete =
  | { readonly kind: 'deleted' }
  | { readonly kind: 'moved'; readonly tip: string }
  | GitFault

/**
 * Delete `refs/heads/<branch>` only while it still points at `sha` (`git update-ref -d <ref> <sha>`), the sha a
 * caller's safety checks ran against. A non-zero delete exit is never read as a verdict by itself (a moved ref, a stale
 * lock and ENOSPC all exit 128): the ref is re-read, and only a live ref at another sha is a CAS miss (`moved`).
 */
export function deleteBranchAt(
  cwd: string,
  branch: string,
  sha: string,
  env: Env,
): BranchCasDelete {
  const ref = `refs/heads/${branch}`
  const del = trainGit(cwd, ['-c', 'rerere.enabled=false', 'update-ref', '-d', ref, sha], env)
  const fault = gitStepFault(del, `git update-ref -d ${ref} ${sha}`)
  if (!fault) return { kind: 'deleted' }
  const read = gitVerdict(
    trainGit(cwd, ['-c', 'rerere.enabled=false', 'rev-parse', '--verify', '--quiet', ref], env),
    `git rev-parse --verify ${ref}`,
    [0, 1],
  )
  if (read.kind === 'infra_fault') return { ...read, detail: `${fault.detail}; ${read.detail}` }
  const tip = read.code === 0 ? read.stdout.trim() : ''
  if (tip && tip !== sha) return { kind: 'moved', tip }
  // Ref still at `sha` (the delete itself faulted) or gone without our delete succeeding: no CAS verdict.
  return { ...fault, detail: `${fault.detail} (ref now ${tip || 'absent'})` }
}
