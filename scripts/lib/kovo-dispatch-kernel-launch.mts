/**
 * What a kernel job is told before its coding instead of after it (kernel-jobs-start-right):
 *   - `assertKernelLeaseFlags`: an `implement` job whose own lease names a kernel-lane file literally, without
 *     `allowKernel` or `kernelReview`, is refused before any session starts (`KERNEL_LEASE_NEEDS_FLAG`). It reads the
 *     lane with the job-done guard's own functions (kovo-dispatch-kernel-guard.mjs), so launch and end agree.
 *   - `kernelSessionLines`: the prompt lines of a kernel job: the guard suites to run before its last commit, and the
 *     early `LEASE_WIDEN:` when its lease holds no parity path.
 */
import { kernelLaneFilesTouched } from './kernel-lane.mts'
import { leaseGlobsOverlap } from './kovo-dispatch-greening.mjs'
import { loadKernelManifest } from './kovo-dispatch-kernel-review-lane.mts'
import { KERNEL_GUARD_SUITES } from './pre-enqueue-guard-suites.mts'
import { git } from './repeat-hit-adt-gate.mts'

const KERNEL_LEASE_NEEDS_FLAG = 'KERNEL_LEASE_NEEDS_FLAG'
const PARITY_GLOB = 'tests/parity/**'
const GLOB_CHARS_RE = /[*?{}]/

interface KernelFlags {
  readonly allowKernel?: boolean
  readonly kernelReview?: boolean
}
/** A run's own `--allow-kernel` / `--kernel-review`, both stated: the default of every job that names neither. */
export interface RunKernelFlags {
  readonly allowKernel: boolean
  readonly kernelReview: boolean
}
interface LaunchNode {
  readonly job: KernelFlags & { readonly stream: string; readonly mode: string }
  readonly lease?: readonly string[]
}

/** The guard's opt-in rule (`kernelGuardJobCtx`): either flag, a job's own value before the run's. */
export const isKernelJob = (
  job: KernelFlags & { readonly mode: string },
  run: KernelFlags,
): boolean =>
  job.mode === 'implement' &&
  (Boolean(job.allowKernel ?? run.allowKernel) || Boolean(job.kernelReview ?? run.kernelReview))

/** Can a parity pin file land under this lease? */
const leaseHoldsParity = (lease: readonly string[]): boolean =>
  lease.some(g => leaseGlobsOverlap(g, PARITY_GLOB))

/** The files `lease` names literally: a glob or a directory names no file. */
export const literalLeaseFiles = (lease: readonly string[]): string[] =>
  lease
    .map(g => g.trim().replace(/^\.\//, ''))
    .filter(g => !GLOB_CHARS_RE.test(g) && !g.endsWith('/'))

/** Refuse every unflagged kernel lease of a dispatch; note each kernel job that could not land a parity pin. */
export function assertKernelLeaseFlags(
  nodes: readonly LaunchNode[],
  o: {
    /** Run-wide `--allow-kernel` / `--kernel-review`. */
    readonly runFlags: RunKernelFlags
    readonly repoDir: string
    /** An external `--repo` has no kernel lane: its job-done guard is off too (EXTERNAL_JOB_GATES). */
    readonly externalRepo: boolean
    readonly UsageError: new (message: string) => Error
    readonly notice: (line: string) => void
  },
): void {
  if (o.externalRepo) return
  const refuse = (why: string): never => {
    const message = `${KERNEL_LEASE_NEEDS_FLAG}: ${why}`
    throw Object.assign(new o.UsageError(message), { code: KERNEL_LEASE_NEEDS_FLAG })
  }
  const unflagged: { stream: string; lease: readonly string[] }[] = []
  for (const { job, lease } of nodes) {
    if (job.mode !== 'implement' || !lease) continue
    if (!isKernelJob(job, o.runFlags)) unflagged.push({ stream: job.stream, lease })
    else if (!leaseHoldsParity(lease))
      o.notice(
        `[kovo-dispatch] KERNEL_LEASE_NO_PARITY job=${job.stream} (no tests/parity/ path in the lease: new parity ` +
          'pins would cost a second session, LEASE_WIDEN_RETRY; add them to the lease if the change needs any)',
      )
  }
  if (!unflagged.length) return
  let manifest: ReadonlySet<string>
  try {
    manifest = loadKernelManifest(git(o.repoDir, ['rev-parse', '--show-toplevel']).trim())
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    return refuse(
      `cannot read the kernel manifest of ${o.repoDir}, so no lease can be checked for kernel files: ${why}`,
    )
  }
  const hits = unflagged
    .map(({ stream, lease }) => ({
      stream,
      files: kernelLaneFilesTouched(literalLeaseFiles(lease), manifest),
    }))
    .filter(h => h.files.length > 0)
  if (!hits.length) return
  refuse(
    `${hits.map(h => `job ${h.stream} leases kernel file(s) ${h.files.join(', ')}`).join('; ')} without a kernel ` +
      'flag, so its commits would fail KERNEL_MANIFEST_VIOLATION after the coding. Add "kernelReview": true to the ' +
      'DAG job (CLI: --kernel-review); a job that stays on --hold may use "allowKernel": true (--allow-kernel) ' +
      'instead. If the job does not edit the file, take it out of the lease.',
  )
}

/**
 * The prompt lines of a kernel job. `lease` is the DAG lease alone: a path only the brief lists grants no parity file.
 * No bullets: the lease section's bullets are read back as paths.
 */
export function kernelSessionLines(lease: readonly string[]): string[] {
  return [
    'KERNEL GUARD: before your last commit, run the kernel guard suites (under a minute). The host runs the same ones ' +
      'after you exit, and a red one stops the landing:',
    '',
    '```sh',
    `node --test ${KERNEL_GUARD_SUITES.join(' ')}`,
    '```',
    '',
    'Fix an evidence-binding failure by binding the site it names. An exemption entry is the last resort: name it and ' +
      'its reason in your final report.',
    ...(leaseHoldsParity(lease)
      ? []
      : [
          '',
          'PARITY PINS: your lease holds no `tests/parity/` path, and `tests/parity/pin-signatures/**` and ' +
            '`tests/parity/corpus/**` files need a lease entry. Decide first whether this change needs new pins. If it ' +
            'does, stop before the rest of the work, without committing, and end your message with one ' +
            '`LEASE_WIDEN: <repo-relative path>` line per pin file.',
        ]),
  ]
}
