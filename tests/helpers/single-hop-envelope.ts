/**
 * Test harness: drives `TerminalOracleRegistry.evaluate` on a fixture single-hop receipt with the 1-node composite
 * envelope enforced (`enforceCompositeEnvelope: true`) and strict host derivation — the shape the agent-script
 * receipt suites pin. Never mints a verdict itself; the registry kernel decides.
 */
import type { CompositeVerifyOptions } from '../../src/server/composite-receipt.ts'
import type { HostFactLog } from '../../src/server/host-fact-log.ts'
import type { ImpactStep } from '../../src/server/oracle-invariants.ts'
import type { ProofReceipt } from '../../src/server/proof-receipt.ts'
import {
  defaultTerminalOracleRegistry,
  type TerminalOracleRegistry,
  type TerminalOracleResult,
} from '../../src/server/terminal-oracle-registry.ts'

export interface SingleHopEnvelopePolicy {
  signingKey?: string
  compositeOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
}

const truthy = <T extends Record<string, unknown>>(obj: T): Partial<T> =>
  Object.fromEntries(Object.entries(obj).filter(([, v]) => v)) as Partial<T>

export function evaluateSingleHopEnvelope(
  factLog: HostFactLog,
  built: {
    readonly receipt: ProofReceipt
    readonly armOverrides?: ReadonlyMap<string, ImpactStep['arm']>
    readonly evidenceRoleOverrides?: ReadonlyMap<string, string>
  },
  policy: SingleHopEnvelopePolicy,
  registry: TerminalOracleRegistry = defaultTerminalOracleRegistry,
): TerminalOracleResult {
  const { attackerPersonas: _attackerAllowlist, ...compositeOptions } =
    policy.compositeOptions ?? {}
  return registry.evaluate(
    factLog,
    {
      kind: 'single_hop',
      receipt: built.receipt,
      enforceCompositeEnvelope: true,
      ...truthy({
        armOverrides: built.armOverrides,
        evidenceRoleOverrides: built.evidenceRoleOverrides,
      }),
    },
    {
      strictHostDerivation: true,
      compositeOptions,
      ...truthy({
        signingKey: policy.signingKey,
        forbiddenShortcutPersonas: compositeOptions.forbiddenShortcutPersonas,
        runId: factLog.runId || undefined,
        trustedOracleEvents: built.receipt.oracleEvents?.length
          ? built.receipt.oracleEvents
          : undefined,
      }),
    },
  )
}
