/**
 * Runner-agnostic git verdict mapping and the compare-and-swap branch delete. A dependency-free leaf (only the pure
 * merge-infra-verdict types): merge-infra-git.mts binds it to the train git runner (`trainGit`), and the post-job
 * pull-back (post-job-remote-session.mts) binds it to its injected port runner without loading the merge-batch chain.
 */
import {
  type ChildExit,
  childVerdict,
  type FaultOutcome,
  type InfraFault,
  type InfraVerdict,
  inconclusive,
  spawnSyncExit,
} from './merge-infra-verdict.mts'

/** How one git run ended: exited by itself (any code), or a fault with no exit status of its own. */
export type GitRun =
  | {
      readonly kind: 'exited'
      readonly code: number
      readonly stdout: string
      readonly stderr: string
    }
  | { readonly kind: 'fault'; readonly fault: InfraFault; readonly detail: string }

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
 * A spawnSync-shaped git result -> GitRun: `exited` with git's own code, else a fault (spawn error, ENOBUFS, signal,
 * timeout; a result with neither a status nor a signal is a crash). `what` labels the fault detail.
 */
export function gitRunOf(
  r: {
    readonly error?: Error
    readonly status: number | null
    readonly signal?: string | null
    readonly stdout?: unknown
    readonly stderr?: unknown
  },
  what: string,
): GitRun {
  const exit = spawnSyncExit({ error: r.error, status: r.status, signal: r.signal ?? null })
  const stdout = r.stdout == null ? '' : String(r.stdout)
  const stderr = r.stderr == null ? '' : String(r.stderr)
  if (exit.kind === 'exited') return { kind: 'exited', code: exit.code, stdout, stderr }
  // No verdict codes: a run with no exit status of its own is always inconclusive (spawn / timeout / crash).
  const v = gitExitVerdict({ exit, err: stderr }, what, [])
  const fault = v.kind === 'inconclusive' ? v.fault : 'no_verdict'
  return { kind: 'fault', fault, detail: v.kind === 'inconclusive' ? v.detail : what }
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
 * caller's safety checks ran against, running git through `run` (args after `git`, in the caller's repo). A non-zero
 * delete exit is never read as a verdict by itself (a moved ref, a stale lock and ENOSPC all exit 128): the ref is
 * re-read, and only a live ref at another sha is a CAS miss (`moved`).
 */
export function casDeleteBranch(
  run: (args: readonly string[]) => GitRun,
  branch: string,
  sha: string,
): BranchCasDelete {
  const ref = `refs/heads/${branch}`
  const del = run(['-c', 'rerere.enabled=false', 'update-ref', '-d', ref, sha])
  const fault = gitStepFault(del, `git update-ref -d ${ref} ${sha}`)
  if (!fault) return { kind: 'deleted' }
  const read = gitVerdict(
    run(['-c', 'rerere.enabled=false', 'rev-parse', '--verify', '--quiet', ref]),
    `git rev-parse --verify ${ref}`,
    [0, 1],
  )
  if (read.kind === 'infra_fault') return { ...read, detail: `${fault.detail}; ${read.detail}` }
  const tip = read.code === 0 ? read.stdout.trim() : ''
  if (tip && tip !== sha) return { kind: 'moved', tip }
  // Ref still at `sha` (the delete itself faulted) or gone without our delete succeeding: no CAS verdict.
  return { ...fault, detail: `${fault.detail} (ref now ${tip || 'absent'})` }
}

/**
 * Runner-agnostic `git diff` argv listing EVERY path `revs` touch (NUL-separated; parse with `changedPathsOf`).
 * Rename detection is off: a `git mv` lists its source as well as its destination, so a lease, holder or kernel
 * check sees both sides of a rename (with detection on, only the destination shows and the source reads as free).
 */
export function changedPathsArgv(...revs: readonly string[]): string[] {
  return ['diff', '--name-only', '--no-renames', '-z', ...revs, '--']
}

/** The paths of a `changedPathsArgv` run's stdout. */
export const changedPathsOf = (stdout: string): string[] => stdout.split('\0').filter(Boolean)
