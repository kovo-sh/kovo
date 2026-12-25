/**
 * The round-close reading of a rejected proof round (`layer: verify`): the last host check on a settled round
 * (`adjudicatedLaunderingReject`) and the wire facts a round the HOST rejected would otherwise lose
 * ({@link closeSettledRound} -> {@link ClosedRound}).
 *
 * A round is noted once, after its whole settlement (speculative DB-diff arms and open-goal tactics included) returned a
 * rejection and before its `afterEach` cleanups send anything. The note travels on the attempt that recorded it, so a
 * superseded attempt's note is dropped with the attempt. Noting never reads or alters the verdict;
 * whether the round already has a kernel capsule is decided where capsules are linked (`seam-role-witness-port.ts`).
 */
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { kisCanariesOfLedger, kisFactOf } from '../replay/kernel-input-snapshot.ts'
import type { HostGapRound } from '../replay/kis-host-gap-capsule.ts'
import { roundKernelView } from './prove-derived-copy-plan.ts'
import { priorRunGrantsOf, type ProveHostCore } from './prove-host-core.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { rejectingOracleOf } from './prove-rejection-diagnostics.ts'
import { sealRoundEnvelope } from './prove-round-envelope.ts'
import { adjudicatedProbeMutationOf, postProbeMutationError } from './prove-round-lifecycle.ts'
import {
  inferPathTemplate,
  roundProbeOf,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { hostMintLedgerOf } from './support/prove-exchange-custody-leaves.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'

/** One closed round: its verdict and the wire facts of a rejection the host settled (`null`: none noted). */
export interface ClosedRound {
  readonly result: RoundExecutionResult
  readonly hostGap: HostGapRound | null
}
/** One proof's verdict, its decisive probe, and the wire facts of a rejection the host settled (`null`: none noted). */
export interface DecisiveProof {
  readonly outcome: ProofScriptOutcome
  readonly probeExchangeId: string | null
  readonly hostGap: HostGapRound | null
}
/** The driver's running {@link DecisiveProof} facts: the last standing rejection wins. */
export interface DecisiveSlot {
  probe: string | null
  hostGap: HostGapRound | null
}

/**
 * T2/T3 for a tag-free round: once its settlement adjudicated the probe (`prove-round-probe.ts`), a script write to the
 * probed route after every adjudicated slot fails the round closed exactly like the tagged pre-settlement guard.
 */
function adjudicatedLaunderingReject(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  settled: RoundExecutionResult,
): RoundExecutionResult {
  const laundered = adjudicatedProbeMutationOf(state)
  if (laundered === null) return settled
  core.onCounter?.(`coding_prove.round${state.round}.post_probe_mutation_before_settlement`)
  const err = postProbeMutationError(laundered)
  const path = inferPathTemplate(input, state)
  const rejection = rejectedSettlement(path, err.reasonCode, `${err.reasonCode}: ${err.message}`)
  return { ...rejection, failedStage: 'sandbox_api_misuse', errorClass: 'script_error' }
}

function hostGapOf(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  result: RoundExecutionResult,
): HostGapRound | null {
  // A diagnostic reading is no settlement: neither its envelope nor its kernel view bumps a settlement counter.
  const round = sealRoundEnvelope({ ...core, onCounter: undefined }, state)
  const { exchanges } = round
  const probe = roundProbeOf(round)
  if (probe === undefined) return null
  const called = rejectingOracleOf(input.oracle, result)
  const toKernel = roundKernelView(core.evidence, state, () => {})
  // The run's earlier exchanges ride along as the kernel's own capsules carry them: a grant that explains the access
  // must stay visible to the state-pollution scan.
  const { priorRunGrants } = priorRunGrantsOf(core, exchanges)
  // The probe of a missing-authentication round is itself anonymous: it is the claim, never its own control.
  const others = exchanges.filter(e => e.exchangeId !== probe.exchangeId)
  const slot = (roleTag: string): string | null =>
    exchanges.find(e => e.roleTag === roleTag)?.exchangeId ?? null
  return {
    // The identity the route's own kernel capsules carry: a gap under the route name would open a lead whose operation
    // that kernel already refuted.
    oracle: resolveOracleRoute(called)?.spec.sealedAs ?? called,
    reasonCode: result.reasonCode,
    reason: result.hint ?? result.reasonCode,
    missingFact: null,
    facts: [...exchanges.map(toKernel), ...priorRunGrants].map(kisFactOf),
    claims: {
      ...(input.mode === undefined ? {} : { mode: input.mode }),
      probe: probe.exchangeId,
      anchor: slot('victimSetup'),
      before: slot('beforeRead'),
      after: slot('afterRead'),
      privilegedControl: slot('privilegedControl'),
      anonControls: others.filter(e => e.actorPersona === 'anonymous').map(e => e.exchangeId),
      controls: others.filter(e => e.roleTag === 'control').map(e => e.exchangeId),
      transcript: exchanges.map(e => e.exchangeId),
      priorRunGrants: priorRunGrants.map(e => e.exchangeId),
    },
    canaries: kisCanariesOfLedger(hostMintLedgerOf(round.canaries, null)),
  }
}

/**
 * Close one settled round: apply the laundering check, then note the round's wire facts when the host rejected it. A
 * script defect (`errorClass`) judged nothing and is never noted; a host with no KIS port has nowhere to seal one.
 */
export function closeSettledRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  settled: RoundExecutionResult,
): ClosedRound {
  const result = adjudicatedLaunderingReject(core, state, input, settled)
  if (result.confirmed || result.errorClass !== undefined) return { result, hostGap: null }
  if (core.kernelSnapshots.kind === 'unavailable') return { result, hostGap: null }
  try {
    return { result, hostGap: hostGapOf(core, state, input, result) }
  } catch (err) {
    // Diagnostic custody never decides a round: an unprojectable transcript is counted, and the verdict stands.
    core.onCounter?.(
      `coding_prove.host_gap.unprojectable.${err instanceof Error ? err.name : typeof err}`,
    )
    return { result, hostGap: null }
  }
}
