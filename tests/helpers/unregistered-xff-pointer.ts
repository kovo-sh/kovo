/**
 * The Tier-1 `xff_ratelimit_bypass` evaluator and its `modern_saas` pointer arm are deleted: per-worker in-memory limiters
 * behind a correct proxy setup produce the same counters and `429` streaks as a bypass. Its recorded traces can no longer
 * confirm: no pointer arm spells one, and the registry refuses an untyped pointer before any verdict.
 */
import assert from 'node:assert/strict'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import {
  type TerminalOraclePointerRef,
  UnregisteredTerminalOracleError,
} from '../../src/server/terminal-oracle-registry.ts'

type PointerKind = TerminalOraclePointerRef['kind']
/** Compile-time half of the pin: no pointer arm can carry the deleted evaluator. */
const NO_POINTER_ARM: 'modern_saas' extends PointerKind ? never : true = true

/** `log` holds the recorded exchanges the trace cites, when the case recorded any. */
export function assertXffCaseUnconfirmable(
  input: unknown,
  label = 'xff trace',
  log: HostFactLog = new HostFactLog(),
): void {
  assert.equal(NO_POINTER_ARM, true)
  const kernel = createKernel()
  assert.equal('evaluateXffRateLimitBypass' in kernel, false)
  const pointer = { kind: 'modern_saas', oracle: 'xff_ratelimit_bypass', input }
  assert.throws(
    () => kernel.evaluateTerminalOracle(log, pointer as never),
    UnregisteredTerminalOracleError,
    label,
  )
}
