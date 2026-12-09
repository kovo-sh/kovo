/**
 * Hosted `KovoScanRuntime` kernel port: the `kernel.prove` / proof-script / explore-script facade over the public
 * confirmation kernel (single-hop settlement lives in `verify/coding-prove/prove-single-hop.ts`; never mints verdicts).
 * Extracted from `kovo-scan-runtime-adapter.ts`.
 */
import type { ProofScriptOutcome, RuntimeProveResult } from '../core/ports/kovo-scan-runtime.ts'
import type { PremiseGapBridge } from '../engine/coding-swarm/prove-premise-gap.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { BoundKernel } from '../kernel/index.ts'
import {
  oracleNotRoutableHint,
  resolveKernelVulnClass,
  resolveOracleRoute,
  type CodingProveHost,
} from '../verify/coding-prove/index.ts'
import { evaluateSingleHopProof } from '../verify/coding-prove/prove-single-hop.ts'
import type { HostedKovoScanRuntime } from './kovo-scan-runtime-adapter.ts'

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
          : evaluateSingleHopProof(
              { runId, origin, factLog, kernel },
              {
                oracle: vulnClass ?? input.oracle,
                hypothesis: input.hypothesis,
                opId: input.opId ?? null,
                evidenceRefs: refs,
              },
            )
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
