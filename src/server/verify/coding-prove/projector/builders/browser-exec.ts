/**
 * `browser_exec` settlement (`layer: verify`, synchronous, zero sends): the round the host sealed
 * (`preparations/browser-exec.ts`) -> the `browser_exec` projector -> `kernel.evaluateCausalProof`, relayed verbatim. A
 * rejected stored round adopts a sealed stored-sink re-arm only when the kernel confirms that sub-round itself.
 */
import type { BrowserExecCausalRequest } from '../../../../kernel/index.ts'
import { adoptStoredSink } from '../../auto-armer/families/stored-sink.ts'
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import { GENERATED_ORACLE_PROJECTORS } from '../../oracles/generated-oracle-projectors.ts'
import {
  settleSealedBrowserExec,
  type SealedBrowserExecRound,
} from '../../prove-causal-browser-exec-producer.ts'
import { evaluateIdSlotRequest } from '../live-settlement.ts'

export const settle: ProjectorSettle = ({ core, prepared }) => {
  if (prepared.kind !== 'browser_exec')
    throw new Error(`browser_exec settled without its sealed round (${prepared.kind})`)
  const evaluate = ({ ledger, ...custody }: BrowserExecCausalRequest) => {
    const facts = ledger.map(exchange => ({ exchange, arms: [] }))
    const { browser_exec: projector } = GENERATED_ORACLE_PROJECTORS
    return evaluateIdSlotRequest(core, projector, facts, custody).result
  }
  const judge = (sealed: SealedBrowserExecRound) => settleSealedBrowserExec(sealed, evaluate)
  return adoptStoredSink(judge(prepared.round), prepared.rearmed, judge, name =>
    core.onCounter?.(name),
  )
}
