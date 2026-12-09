/**
 * Hosted `KovoScanRuntime` kernel port: single-hop proof receipt derivation from the run's `HostFactLog` (never mints
 * verdicts) plus the `kernel.prove` / proof-script / explore-script facade over the public confirmation kernel.
 * Extracted from `kovo-scan-runtime-adapter.ts`.
 */
import type { ProofScriptOutcome, RuntimeProveResult } from '../core/ports/kovo-scan-runtime.ts'
import type { PremiseGapBridge } from '../engine/coding-swarm/prove-premise-gap.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { BoundKernel } from '../kernel/index.ts'
import { roleRank } from '../oracle-invariants.ts'
import type { ImpactStep } from '../oracle-invariants.ts'
import {
  oracleNotRoutableHint,
  resolveKernelVulnClass,
  resolveOracleRoute,
  type CodingProveHost,
} from '../verify/coding-prove/index.ts'
import type { HostedKovoScanRuntime } from './kovo-scan-runtime-adapter.ts'

// ---------------------------------------------------------------------------
// Single-hop proof receipt derivation from HostFactLog (never mints verdicts)
// ---------------------------------------------------------------------------

const AUTHZ_SINGLE_HOP_ORACLES = new Set(['bola', 'idor', 'bfla', 'authorization'])
/** Authz oracles incl. every tenancy / RBAC route alias (`cross_tenant_write`, ...) — fail closed on clean twins. */
function isAuthzSingleHopOracle(oracle: string): boolean {
  const settlement = resolveOracleRoute(oracle)?.settlement
  return (
    AUTHZ_SINGLE_HOP_ORACLES.has(oracle.toLowerCase()) ||
    settlement === 'tenancy' ||
    settlement === 'intra_tenant_rbac'
  )
}

function buildSingleHopProof(
  factLog: HostFactLog,
  origin: string,
  input: {
    readonly oracle: string
    readonly hypothesis: string
    readonly opId?: string
    readonly evidenceRefs: readonly string[]
  },
): {
  receipt: Record<string, unknown>
  armOverrides: Map<string, ImpactStep['arm']>
  attackerPersonas: string[]
} {
  const facts = factLog.orderedExchanges(input.evidenceRefs)
  const first = facts[0]
  const isStatus2xx = (s: number | null): boolean => s !== null && s >= 200 && s < 300
  const last2xx = [...facts].reverse().find(f => isStatus2xx(f.status)) ?? first
  const armOverrides = new Map<string, ImpactStep['arm']>()
  const okTenants = [
    ...new Set(facts.filter(f => isStatus2xx(f.status) && f.actorTenant).map(f => f.actorTenant!)),
  ]
  const resourceTenant = okTenants[0] ?? undefined
  const highRank = roleRank('admin') ?? 2
  const hasHighPrivControl = facts.some(
    f =>
      isStatus2xx(f.status) &&
      (roleRank(f.actorPrivilege) ?? -1) >= highRank &&
      (!resourceTenant || f.actorTenant === resourceTenant),
  )
  const attackerPersonas = new Set<string>()
  let hasProbe = false
  for (const f of facts) {
    const isAnon = !f.actor || f.actor === 'anonymous'
    if (isAnon) {
      armOverrides.set(f.exchangeId, 'control')
      continue
    }
    // Cross-tenant actor is ALWAYS the probe arm (even when it received 403/401 on a clean twin).
    if (resourceTenant && f.actorTenant && f.actorTenant !== resourceTenant) {
      armOverrides.set(f.exchangeId, 'probe')
      attackerPersonas.add(f.actor)
      hasProbe = true
      continue
    }
    // Lower-privilege actor in the same tenant is ALWAYS the probe arm when a privileged control exists.
    const actorRank = roleRank(f.actorPrivilege)
    if (hasHighPrivControl && actorRank !== null && actorRank < highRank) {
      armOverrides.set(f.exchangeId, 'probe')
      attackerPersonas.add(f.actor)
      hasProbe = true
      continue
    }
    armOverrides.set(f.exchangeId, 'control')
  }
  // Never promote an authorized control actor into a probe on authz oracles (fail closed on clean twins).
  if (!hasProbe && last2xx && !isAuthzSingleHopOracle(input.oracle)) {
    armOverrides.set(last2xx.exchangeId, 'probe')
    if (last2xx.actor && last2xx.actor !== 'anonymous') attackerPersonas.add(last2xx.actor)
  }
  return {
    receipt: {
      vulnClass: input.oracle,
      target: {
        origin,
        ...(last2xx?.method ? { method: last2xx.method } : {}),
        ...(last2xx?.pathAndQuery ? { pathAndQuery: last2xx.pathAndQuery } : {}),
      },
      exchangeIds: [...input.evidenceRefs],
      claimedDelta: input.hypothesis || `Verified ${input.oracle} on ${input.opId ?? origin}`,
      ...(resourceTenant ? { resourceTenant } : {}),
    },
    armOverrides,
    attackerPersonas: [...attackerPersonas],
  }
}

export function createRuntimeKernelPort(deps: {
  readonly runId: string
  readonly origin: string
  readonly factLog: HostFactLog
  readonly recordedIds: ReadonlySet<string>
  readonly kernel: BoundKernel
  readonly proveHost: CodingProveHost
  /** Shared white-box premise-gap bridge (seam parity): AuthZ premise gaps re-settle via Mode-A `verifyFinding`. */
  readonly premiseGaps: PremiseGapBridge
  /** Coverage tap on the FINAL script verdict (after premise-gap re-settlement). */
  readonly onOutcome: (outcome: ProofScriptOutcome, probeExchangeId: string | null) => void
  readonly bump: (name: string, delta?: number) => void
}): HostedKovoScanRuntime['kernel'] {
  const { runId, origin, factLog, recordedIds, kernel, proveHost, premiseGaps, bump } = deps
  const reject = (oracle: string, reasonCode: string, hint?: string): RuntimeProveResult => {
    bump(`kernel.rejected.${reasonCode}`)
    // `hint` rides along to the engine (JSON) so a misrouted oracle is recoverable in one turn.
    return { confirmed: false, oracle, reasonCode, ...(hint !== undefined ? { hint } : {}) }
  }
  return {
    listOracles: () => proveHost.listOracles(),
    runProofScript: async input => {
      bump('kernel.prove_calls')
      // The host settles directly, bypassing the public prove() counter path.
      const { outcome: hostOutcome, probeExchangeId } =
        await proveHost.runProofScriptDecisive(input)
      const outcome = (await premiseGaps.settle(input, hostOutcome, probeExchangeId)) ?? hostOutcome
      deps.onOutcome(outcome, probeExchangeId)
      bump(
        outcome.confirmed
          ? 'kernel.confirmed'
          : `kernel.rejected.${outcome.reasonCode ?? 'kernel_rejected'}`,
      )
      return outcome
    },
    // Zero-custody explore round (`kovo.round === 0`): never settles, never reaches the kernel or a finding.
    runExploreScript: input => proveHost.runExploreScript(input),
    async prove(input) {
      bump('kernel.prove_calls')
      if (typeof input?.oracle !== 'string' || input.oracle.trim().length === 0) {
        return reject(String(input?.oracle), 'invalid_args', oracleNotRoutableHint(input?.oracle))
      }
      const v8Family = kernel.terminalOracles
        .listRegisteredV8Families()
        .find(f => f === input.oracle)
      // ORACLE_ROUTES: canonical names / aliases fall back to their route's kernel vulnClass.
      const vulnClass =
        v8Family === undefined
          ? resolveKernelVulnClass(
              input.oracle,
              vc => kernel.terminalOracles.resolveOracleSpec({ vulnClass: vc }) !== null,
            )
          : null
      if (v8Family === undefined && vulnClass === null) {
        return reject(input.oracle, 'oracle_not_routable', oracleNotRoutableHint(input.oracle))
      }
      // Canonical oracle id (never the caller's alias / case / whitespace spelling): every alias of one route
      // reports the route's canonical name, so one evidence set can never surface under two oracle names.
      const oracle =
        v8Family ?? resolveOracleRoute(input.oracle)?.canonical ?? input.oracle.trim().toLowerCase()
      const refs = [...new Set(input.evidenceRefs)]
      if (refs.length === 0 || refs.some(r => !recordedIds.has(r))) {
        return reject(oracle, 'evidence_not_in_fact_log')
      }
      const res =
        v8Family !== undefined
          ? kernel.evaluateTerminalOracle(
              factLog,
              {
                kind: 'v8_family',
                family: v8Family,
                rawInput: {
                  hypothesis: input.hypothesis,
                  opId: input.opId ?? null,
                  exchangeIds: refs,
                },
              },
              { runId, allowedExchangeIds: new Set(refs) },
            )
          : (() => {
              const { receipt, armOverrides, attackerPersonas } = buildSingleHopProof(
                factLog,
                origin,
                {
                  ...input,
                  oracle: vulnClass ?? input.oracle,
                  evidenceRefs: refs,
                },
              )
              return kernel.evaluateTerminalOracle(
                factLog,
                { kind: 'single_hop', receipt, armOverrides },
                {
                  runId,
                  allowedExchangeIds: new Set(refs),
                  ...(attackerPersonas.length > 0 ? { attackerPersonas } : {}),
                },
              )
            })()
      if (!res.confirmed) return reject(oracle, res.reason || 'kernel_rejected')
      bump('kernel.confirmed')
      // Canonical receipt id: reordered evidence for the same verdict maps to one id.
      const receiptId = `${runId}:${[...refs].sort().join('+')}`
      // Relay the kernel's own verdict; the adapter never mints a constant confirmation.
      return {
        confirmed: res.confirmed,
        oracle,
        reasonCode: res.reason,
        receiptId,
      }
    },
  }
}
