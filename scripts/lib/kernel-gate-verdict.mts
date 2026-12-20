/**
 * The R3-05 post-review kernel gates' verdict (kovo-dispatch-kernel-review.mjs `kernelGatesFailure`): each
 * `scripts/check-kernel-review.ts` run is graded through the gate's own declared exit vocabulary
 * (CHECK_KERNEL_REVIEW_EXITS). Exit 1 (a violation / pending post-review) is a red gate; exit 2 (usage), 3 (a failed
 * git read), a host fault (75), a timeout or a signal named no verdict: `KernelCheckFaultError`, which
 * `settleKernelCheckFault` turns into the infra-fault row detail `kernel-check-fault` (not landed, never a pass,
 * never `kernel-review-failed`; re-run on the next dispatch).
 *
 * status null (a routing miss or a frameless remote run, kernel-check-offload.mts) keeps that module's contract: a
 * failed check, never a pass.
 */
import { CHECK_KERNEL_REVIEW_EXITS } from '../check-kernel-review.ts'
import { gateVerdict } from './merge-infra-verdict.mts'
import type { RunResult } from './post-job-remote-offload.mts'

/** The dispatch-row detail of a kernel gate run that named no verdict: an infra fault, not a red gate. */
const KERNEL_CHECK_FAULT = 'kernel-check-fault'

/** A kernel gate exit outside its verdicts (usage, git read, host fault): raised out of the chain, never a verdict. */
export class KernelCheckFaultError extends Error {
  readonly reason: string
  constructor(reason: string) {
    super(`kernel check named no verdict (${reason}); failing closed`)
    this.name = 'KernelCheckFaultError'
    this.reason = reason
  }
}

/**
 * One gate run (`cmd` = `[node, 'scripts/check-kernel-review.ts', ...args]`) -> its failure detail, or null when it
 * passed. `tail` is the run's output excerpt. Throws KernelCheckFaultError when the run named no verdict.
 */
export function kernelGateFailure(
  cmd: readonly string[],
  r: RunResult,
  tail: string,
): string | null {
  const label = cmd.slice(1).join(' ')
  if (r.status === null) return `${label} exit=signal: ${tail}`
  const verdict = gateVerdict(r.status, label, CHECK_KERNEL_REVIEW_EXITS)
  if (verdict.kind === 'inconclusive') throw new KernelCheckFaultError(`${verdict.detail}: ${tail}`)
  return verdict.value === 'pass' ? null : `${label} exit=${r.status}: ${tail}`
}

/** A failed review chain whose kernel gate named no verdict: the infra-fault detail, never `kernel-review-failed`. */
export interface KernelCheckFaultFailure {
  readonly ok: false
  readonly detail: typeof KERNEL_CHECK_FAULT
  readonly reason: string
}

/** `chain()`, or the `kernel-check-fault` failure when one of its kernel gates threw KernelCheckFaultError. */
export function settleKernelCheckFault<T>(
  chain: () => T,
  stream: string,
  say: (line: string) => void,
): T | KernelCheckFaultFailure {
  try {
    return chain()
  } catch (err) {
    if (!(err instanceof KernelCheckFaultError)) throw err
    say(
      `[kovo-dispatch] KERNEL_CHECK_FAULT job=${stream} reason=${JSON.stringify(err.reason)} (infra fault, not a verdict)`,
    )
    return { ok: false, detail: KERNEL_CHECK_FAULT, reason: err.reason }
  }
}
