/**
 * The `sca_corroborated_cve` evaluator and its `modern_saas` pointer arm are deleted, so its recorded FP cases can no
 * longer confirm: `TerminalOraclePointerRef` has no arm that spells one, and an untyped pointer is refused by the
 * registry before any verdict. Each recorded SCA case asserts that instead of a reject code.
 */
import assert from 'node:assert/strict'
import { createKernel } from '../../src/server/kernel/index.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import {
  type TerminalOraclePointerRef,
  UnregisteredTerminalOracleError,
} from '../../src/server/terminal-oracle-registry.ts'

type ModernSaasOracle = Extract<TerminalOraclePointerRef, { kind: 'modern_saas' }>['oracle']
/** Compile-time half of the pin: no pointer arm names the deleted evaluator. */
const NO_POINTER_ARM: 'sca_corroborated_cve' extends ModernSaasOracle ? never : true = true

export function assertScaCaseUnconfirmable(input: unknown): void {
  assert.equal(NO_POINTER_ARM, true)
  const kernel = createKernel()
  assert.equal('evaluateScaCorroboratedCve' in kernel, false)
  const pointer = { kind: 'modern_saas', oracle: 'sca_corroborated_cve', input }
  assert.throws(
    () => kernel.evaluateTerminalOracle(new HostFactLog(), pointer as never),
    UnregisteredTerminalOracleError,
  )
}
