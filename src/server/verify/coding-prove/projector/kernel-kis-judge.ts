/**
 * The one kernel judge of a custody builder (`layer: verify`, synchronous, zero sends): evaluate the untouched kernel once
 * on the sealed input, apply the builder's own veto, then account for the evaluation on the run's KIS port. Accounting
 * runs under an `EvaluationId` of its own and follows the veto, so no capsule of a vetoed confirmation reads as a standing one, and it never alters the verdict.
 */
import type { ProveHostCore } from '../prove-host-core.ts'
import { mintEvaluationId, tapsOfEvaluation } from '../prove-evaluation-identity.ts'
import type { EvaluationTaps } from '../prove-host-port-seams.ts'

/** All a judge may reach: the pure kernel, the run's KIS tap and its counters (never the wire). */
export type JudgePort = Pick<ProveHostCore, 'kernel' | 'kernelSnapshots' | 'onCounter'>

/** A kernel verdict that stands, or one a host obligation refused (a veto only ever refuses, it never confirms). */
export type JudgedKernel<V, R> =
  | { readonly kind: 'standing'; readonly verdict: V }
  | { readonly kind: 'vetoed'; readonly verdict: V; readonly veto: R }

/** How one evaluation is accounted for: a capsule through the family's KIS codec, or (no codec) its probes by id. */
export type KernelCapture =
  | { readonly kind: 'codec'; readonly seal: (taps: EvaluationTaps) => void }
  | { readonly kind: 'direct'; readonly probeIds: readonly string[] }

export interface KernelJudgment<V, R> {
  /** Names the evaluation's activation counter. */
  readonly family: string
  readonly evaluate: () => V
  /** The builder's host obligation on the kernel's verdict; `null`: the verdict stands. */
  readonly veto: (verdict: V) => R | null
  readonly capture: (judged: JudgedKernel<V, R>) => KernelCapture
}

export function judgeKernelWithKis<V, R>(
  port: Pick<JudgePort, 'kernelSnapshots' | 'onCounter'>,
  judgment: KernelJudgment<V, R>,
): JudgedKernel<V, R> {
  const verdict = judgment.evaluate()
  const veto = judgment.veto(verdict)
  const judged: JudgedKernel<V, R> =
    veto === null ? { kind: 'standing', verdict } : { kind: 'vetoed', verdict, veto }
  const capture = judgment.capture(judged)
  const snapshots = port.kernelSnapshots
  if (capture.kind === 'codec') {
    if (snapshots.kind === 'bound') {
      capture.seal(tapsOfEvaluation(snapshots, mintEvaluationId()))
      port.onCounter?.(`kis.projector.${judgment.family}_captured`)
    } else port.onCounter?.(`coding_prove.kis_unavailable.${snapshots.reason}`)
  } else if (snapshots.kind === 'bound') {
    // No codec, so an unavailable port loses no capsule here: nothing to count.
    snapshots.onDirectKernelEvaluated(capture.probeIds, mintEvaluationId())
    port.onCounter?.(`kis.direct.${judgment.family}_evaluated`)
  }
  return judged
}
