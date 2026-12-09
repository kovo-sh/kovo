/**
 * THE one white-box premise-gap bridge for `runProofScript` (Harness Law 4: seam and hosted arena runtime share it).
 *
 * The prove host sees only the live role-denial ledger, so an AuthZ witness round it rejects ONLY for a missing /
 * unverifiable role premise (`premise_gap` class) re-settles through the runtime's Mode-A `verifyFinding` (the round's
 * host exchanges, probe terminal): the run's white-box role premises (policy model / repo-root guard resolution)
 * adjudicate it. A re-check rejection keeps the host's verdict + reasonCode and appends `whitebox_premise:<failureCode>`
 * as a factual hint; a substantive host rejection never reaches `verifyFinding` (clean twin: 0 FP).
 */
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { CANONICAL_PROVE_ORACLES, resolveOracleRoute } from '../../verify/coding-prove/index.ts'
import type { CodingProveRejection } from '../../verify/coding-prove/prove-rejection-diagnostics.ts'
import { classifyKernelRejectCode } from '../../verify/leads/reject-lattice.ts'
import {
  ALL_VERIFY_FINDING_ORACLES,
  isAuthzVerifyFindingOracle,
  type VerifyFindingArgs,
  type VerifyFindingOutcome,
} from '../tools/verify-finding.ts'

/** The runtime's Mode-A `verify_finding` (seam: `swarmRuntime.verifyFinding`; hosted runtime: its own). */
export type PremiseGapRecheck = (args: VerifyFindingArgs) => Promise<VerifyFindingOutcome>

export const VERIFY_FINDING_ORACLES: ReadonlySet<string> = new Set(ALL_VERIFY_FINDING_ORACLES)

/** Canonical receipt id: reordered evidence for the same verdict maps to ONE id (hosted-adapter parity). */
export function canonicalReceiptId(runId: string, refs: readonly string[]): string {
  return `${runId}:${[...refs].sort().join('+')}`
}

/**
 * The `verify_finding` oracle id for an engine-facing prove oracle name. `listOracles()` advertises the prove-route
 * canonicals (`cross_tenant_read`, ...), which `verify_finding` does not know: resolve through the shared route table
 * (the route's own names first, then a sibling route with the same settlement + kernel vulnClass). An unroutable name
 * passes through unchanged so `verify_finding` fails it closed (`unknown_oracle`).
 */
export function verifyFindingOracleOf(oracle: string): string {
  const given = oracle.trim()
  if (VERIFY_FINDING_ORACLES.has(given)) return given
  const route = resolveOracleRoute(given)
  if (!route) return given
  const siblings = CANONICAL_PROVE_ORACLES.map(resolveOracleRoute).filter(
    r =>
      r !== null &&
      r !== route &&
      r.settlement === route.settlement &&
      r.kernelVulnClass === route.kernelVulnClass,
  )
  for (const r of [route, ...siblings]) {
    const hit = [r!.canonical, ...r!.aliases].find(n => VERIFY_FINDING_ORACLES.has(n))
    if (hit) return hit
  }
  return given
}

/** The `verify_finding` family of a rejected proof round (an explicit known mode wins over the route oracle). */
export function rejectionFamilyOf(r: CodingProveRejection): string {
  return r.mode && VERIFY_FINDING_ORACLES.has(r.mode) ? r.mode : verifyFindingOracleOf(r.oracle)
}

/** An AuthZ witness round the kernel rejected only for a missing / unverifiable role premise (`premise_gap` class). */
function isPremiseGap(r: CodingProveRejection): boolean {
  return (
    isAuthzVerifyFindingOracle(rejectionFamilyOf(r)) &&
    classifyKernelRejectCode(r.reasonCode) === 'premise_gap'
  )
}

export interface PremiseGapBridge {
  /** `CodingProveHostOptions.onRejected` tap: records a probe-targeted premise-gap rejection for its own call. */
  observe(r: CodingProveRejection): void
  /**
   * Consume the decisive probe's pending premise gap: `null` when the round had none (caller settles as usual), else
   * the `verifyFinding` re-settled outcome.
   */
  settle(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    probeExchangeId: string | null,
  ): Promise<ProofScriptOutcome> | null
  /** Drop every pending entry (runtime disposal). */
  dispose(): void
}

export function createPremiseGapBridge(deps: {
  readonly runId: string
  readonly recheck: PremiseGapRecheck
  readonly bump: (name: string, delta?: number) => void
}): PremiseGapBridge {
  // Keyed by probe exchange id; each entry is consumed by the `runProofScript` call whose round produced it.
  const pending = new Map<string, CodingProveRejection>()
  async function resettle(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    r: CodingProveRejection,
  ): Promise<ProofScriptOutcome> {
    const settled = await deps.recheck({
      exchangeIds: [...r.exchangeIds],
      terminalExchangeId: r.probe!.exchangeId,
      oracle: rejectionFamilyOf(r),
      title: input.hypothesis ?? `Verified ${input.oracle}`,
    })
    if (!settled.verified) {
      deps.bump(`kernel.script_premise_gap_rejected.${settled.failureCode}`)
      // Verdict + reasonCode stay the host's; the white-box re-check's own failure is appended as a factual hint.
      const note = `whitebox_premise:${settled.failureCode} ${settled.nextHint}`
      return { ...outcome, hint: outcome.hint ? `${outcome.hint}\n${note}` : note }
    }
    deps.bump('kernel.script_premise_gap_confirmed')
    return {
      confirmed: settled.verified,
      oracle: settled.oracleId || input.oracle,
      round: outcome.round,
      ...(outcome.pathTemplate !== undefined ? { pathTemplate: outcome.pathTemplate } : {}),
      reasonCode: settled.reason,
      receiptId: settled.findingId ?? canonicalReceiptId(deps.runId, settled.exchangeIds),
    }
  }
  return {
    observe(r) {
      if (r.probe && isPremiseGap(r)) pending.set(r.probe.exchangeId, r)
    },
    settle(input, outcome, probeExchangeId) {
      if (!probeExchangeId) return null
      const gap = pending.get(probeExchangeId)
      pending.delete(probeExchangeId)
      return gap ? resettle(input, outcome, gap) : null
    },
    dispose: () => pending.clear(),
  }
}
