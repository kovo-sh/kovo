/**
 * DJBLH W1-A1 `terminal` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): one terminal-oracle
 * evaluation is the host fact log, the pointer to the receipt / v8 family / composite / modern-SaaS input it judges,
 * and the host policy context: all sealed host custody (the fact log is the host's own signed record). Settled by
 * the untouched kernel and returned verbatim (no KIS codec captures this family yet). Data only.
 */
import type { BoundKernel } from '../../../kernel/index.ts'
import type { HostFactLog } from '../../../host-fact-log.ts'
import type {
  TerminalOraclePointerRef,
  TerminalOraclePolicyContext,
} from '../../../terminal-oracle-registry.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

/** The three arguments of `kernel.evaluateTerminalOracle`, as one sealed custody record. */
interface TerminalInput {
  readonly factLog: HostFactLog
  readonly pointerRef: TerminalOraclePointerRef
  readonly policyContext: TerminalOraclePolicyContext
}

export const projector = defineGraphProjector<
  'terminal',
  TerminalInput,
  never,
  ReturnType<BoundKernel['evaluateTerminalOracle']>
>({
  family: 'terminal',
  inputs: { factLog: 'required', pointerRef: 'required', policyContext: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: (input, kernel) => ({
    kind: 'direct',
    verdict: kernel.evaluateTerminalOracle(input.factLog, input.pointerRef, input.policyContext),
  }),
})
