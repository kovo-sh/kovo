/**
 * Test harness: drives `TerminalOracleRegistry.evaluate` on a fixture single-hop receipt with strict host derivation
 * — the shape the agent-script receipt suites pin. Never mints a verdict itself; the registry kernel decides.
 * `oneHopComposite` builds the literal 1-hop `CompositeProofReceipt` fixture the composite-verifier suites feed to
 * `verifyCompositeReceipt` directly.
 */
import {
  compositeProofReceiptSchema,
  sha256Hex,
  type CompositeProofReceipt,
  type CompositeVerifyOptions,
  type HopSurface,
} from '../../src/server/composite-receipt.ts'
import type { HostFactLog } from '../../src/server/host-fact-log.ts'
import type { ImpactStep } from '../../src/server/oracle-invariants.ts'
import type { ProofReceipt } from '../../src/server/proof-receipt.ts'
import {
  defaultTerminalOracleRegistry,
  type TerminalOracleRegistry,
  type TerminalOracleResult,
} from '../../src/server/terminal-oracle-registry.ts'

export interface SingleHopReceiptPolicy {
  signingKey?: string
  compositeOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
}

const truthy = <T extends Record<string, unknown>>(obj: T): Partial<T> =>
  Object.fromEntries(Object.entries(obj).filter(([, v]) => v)) as Partial<T>

export function evaluateSingleHopReceipt(
  factLog: HostFactLog,
  built: {
    readonly receipt: ProofReceipt
    readonly armOverrides?: ReadonlyMap<string, ImpactStep['arm']>
    readonly evidenceRoleOverrides?: ReadonlyMap<string, string>
  },
  policy: SingleHopReceiptPolicy,
  registry: TerminalOracleRegistry = defaultTerminalOracleRegistry,
): TerminalOracleResult {
  const { attackerPersonas: _attackerAllowlist, ...compositeOptions } =
    policy.compositeOptions ?? {}
  return registry.evaluate(
    factLog,
    {
      kind: 'single_hop',
      receipt: built.receipt,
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

/** Literal 1-hop composite fixture over a single-hop receipt (terminal hop = the only hop, no causal edges). */
export function oneHopComposite(receipt: ProofReceipt): CompositeProofReceipt {
  const surface: HopSurface = receipt.browserTraceIds.length
    ? 'browser'
    : receipt.oobEventIds.length
      ? 'webhook'
      : receipt.target.pathAndQuery?.includes('/graphql')
        ? 'graphql'
        : 'http'
  return compositeProofReceiptSchema.parse({
    chainId: `single:${sha256Hex(JSON.stringify([receipt.vulnClass, receipt.exchangeIds])).slice(0, 16)}`,
    terminalVulnClass: receipt.vulnClass,
    hops: [
      {
        hopId: 'hop_1',
        surface,
        target: receipt.target,
        exchangeIds: receipt.exchangeIds,
        oobEventIds: receipt.oobEventIds,
        browserTraceIds: receipt.browserTraceIds,
        claimedDelta: receipt.claimedDelta,
        proofReceipt: receipt,
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      claimedImpact: receipt.claimedDelta,
      proofReceipt: receipt,
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  })
}
