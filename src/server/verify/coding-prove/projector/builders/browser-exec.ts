/**
 * `browser_exec` settlement (`layer: verify`, synchronous, zero sends): the round the host sealed and judged
 * once (`preparations/browser-exec.ts`: `judgeKernelWithKis` -> `kernel.evaluateCausalProof`), committed verbatim. A
 * rejected stored round adopts a sealed stored-sink re-arm only when the kernel confirms that sub-round itself.
 */
import { adoptStoredSink, type StoredSinkAttempt } from '../../auto-armer/families/stored-sink.ts'
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import {
  settleSealedBrowserExec,
  type SealedBrowserExecRound,
} from '../../prove-causal-browser-exec-producer.ts'
import type { RoundExecutionResult } from '../../prove-round-state.ts'
import type { SealedRound } from '../judge-buffer.ts'
import { judgeKernelWithKis, type JudgePort } from '../kernel-kis-judge.ts'

/** The round's own evaluation, made while the host planned its re-arms, and the re-arms it sealed. */
export interface BrowserExecEvidence {
  readonly round: SealedRound
  readonly rearmed: readonly StoredSinkAttempt[]
}

/** One sealed browser round on the untouched causal kernel. */
export const judgeBrowserExec = (
  port: JudgePort,
  sealed: SealedBrowserExecRound,
): RoundExecutionResult =>
  settleSealedBrowserExec(
    sealed,
    (request, nonceReflection) =>
      judgeKernelWithKis(port, {
        family: 'browser_exec',
        evaluate: () => port.kernel.evaluateCausalProof(request),
        veto: () => null,
        capture: ({ verdict }) => ({
          kind: 'codec',
          seal: snapshots => snapshots.onCausalProofEvaluated(request, verdict, nonceReflection),
        }),
      }).verdict,
  )

export const settle: ProjectorSettle<BrowserExecEvidence> = ({ core, prepared }) =>
  adoptStoredSink(
    prepared.round.commit(),
    prepared.rearmed,
    sealed => judgeBrowserExec(core, sealed),
    name => core.onCounter?.(name),
  )
