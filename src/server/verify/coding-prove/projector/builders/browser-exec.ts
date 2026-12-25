/**
 * `browser_exec` settlement (`layer: verify`, synchronous, zero sends): the round the host sealed
 * (`preparations/browser-exec.ts`) -> `judgeKernelWithKis` -> `kernel.evaluateCausalProof`, relayed verbatim. A
 * rejected stored round adopts a sealed stored-sink re-arm only when the kernel confirms that sub-round itself.
 */
import type { BrowserExecCausalRequest } from '../../../../kernel/index.ts'
import { adoptStoredSink } from '../../auto-armer/families/stored-sink.ts'
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import {
  settleSealedBrowserExec,
  type SealedBrowserExecRound,
} from '../../prove-causal-browser-exec-producer.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

export const settle: ProjectorSettle = ({ core, prepared }) => {
  if (prepared.kind !== 'browser_exec')
    throw new Error(`browser_exec settled without its sealed round (${prepared.kind})`)
  const evaluate = (request: BrowserExecCausalRequest) =>
    judgeKernelWithKis(core, {
      family: 'browser_exec',
      evaluate: () => core.kernel.evaluateCausalProof(request),
      veto: () => null,
      capture: ({ verdict }) => ({
        kind: 'codec',
        seal: port => port.onCausalProofEvaluated(request, verdict),
      }),
    }).verdict
  const judge = (sealed: SealedBrowserExecRound) => settleSealedBrowserExec(sealed, evaluate)
  return adoptStoredSink(judge(prepared.round), prepared.rearmed, judge, name =>
    core.onCounter?.(name),
  )
}
