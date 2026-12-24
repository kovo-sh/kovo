/**
 * The round-close reading of a rejected proof round (`layer: verify`): the last host check on a settled round
 * (`adjudicatedLaunderingReject`) and the wire facts a round the HOST rejected would otherwise lose
 * ({@link closeSettledRound} -> {@link standingHostGapOf}).
 *
 * A round is noted once, after its whole settlement (speculative DB-diff arms and open-goal tactics included) returned a
 * rejection and before its `afterEach` cleanups send anything. Only the driver's STANDING rejection is ever read back:
 * a superseded attempt's note is dropped with its transcript (weak key). Noting never reads or alters the verdict;
 * whether the round already has a kernel capsule is decided where capsules are linked (`seam-role-witness-port.ts`).
 */
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { kisCanariesOfLedger, kisFactOf } from '../replay/kernel-input-snapshot.ts'
import type { HostGapRound } from '../replay/kis-host-gap-capsule.ts'
import { roundKernelView } from './prove-derived-copy-plan.ts'
import { priorRunGrantsOf, type ProveHostCore } from './prove-host-core.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { rejectingOracleOf, type RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { adjudicatedProbeMutationOf, postProbeMutationError } from './prove-round-lifecycle.ts'
import {
  inferPathTemplate,
  roundProbeOf,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { hostMintLedgerOf } from './support/prove-exchange-custody-leaves.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'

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
  const laundered = adjudicatedProbeMutationOf(state.exchanges)
  if (laundered === null) return settled
  core.onCounter?.(`coding_prove.round${state.round}.post_probe_mutation_before_settlement`)
  const err = postProbeMutationError(laundered)
  const path = inferPathTemplate(input, state.exchanges)
  const rejection = rejectedSettlement(path, err.reasonCode, `${err.reasonCode}: ${err.message}`)
  return { ...rejection, failedStage: 'sandbox_api_misuse', errorClass: 'script_error' }
}

/** Keyed by the round's own transcript array: an entry lives exactly as long as its attempt. */
const GAP_OF_ROUND = new WeakMap<readonly RecordedProveExchange[], HostGapRound>()

function hostGapOf(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  result: RoundExecutionResult,
): HostGapRound | null {
  const probe = roundProbeOf(state.exchanges)
  if (probe === undefined) return null
  const called = rejectingOracleOf(input.oracle, result)
  const toKernel = roundKernelView(core.evidence, state, (n, d) => core.onCounter?.(n, d))
  // The run's earlier exchanges ride along as the kernel's own capsules carry them: a grant that explains the access
  // must stay visible to the state-pollution scan.
  const { priorRunGrants } = priorRunGrantsOf(core, state.exchanges)
  const slot = (roleTag: string): string | null =>
    state.exchanges.find(e => e.roleTag === roleTag)?.exchangeId ?? null
  return {
    // The identity the route's own kernel capsules carry: a gap under the route name would open a lead whose operation
    // that kernel already refuted.
    oracle: resolveOracleRoute(called)?.spec.sealedAs ?? called,
    reasonCode: result.reasonCode,
    reason: result.hint ?? result.reasonCode,
    missingFact: null,
    facts: [...state.exchanges.map(toKernel), ...priorRunGrants].map(kisFactOf),
    claims: {
      ...(input.mode === undefined ? {} : { mode: input.mode }),
      probe: probe.exchangeId,
      anchor: slot('victimSetup'),
      before: slot('beforeRead'),
      after: slot('afterRead'),
      privilegedControl: slot('privilegedControl'),
      anonControls: state.exchanges
        .filter(e => e.actorPersona === 'anonymous')
        .map(e => e.exchangeId),
      controls: state.exchanges.filter(e => e.roleTag === 'control').map(e => e.exchangeId),
      transcript: state.exchanges.map(e => e.exchangeId),
      priorRunGrants: priorRunGrants.map(e => e.exchangeId),
    },
    canaries: kisCanariesOfLedger(hostMintLedgerOf(state.canaries, null)),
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
): RoundExecutionResult {
  const result = adjudicatedLaunderingReject(core, state, input, settled)
  if (result.confirmed || result.errorClass !== undefined) return result
  if (core.kernelSnapshots.kind === 'unavailable') return result
  try {
    const gap = hostGapOf(core, state, input, result)
    if (gap !== null) GAP_OF_ROUND.set(state.exchanges, gap)
  } catch (err) {
    // Diagnostic custody never decides a round: an unprojectable transcript is counted, and the verdict stands.
    core.onCounter?.(
      `coding_prove.host_gap.unprojectable.${err instanceof Error ? err.name : typeof err}`,
    )
  }
  return result
}

/** The noted facts of the attempt that recorded `exchanges` (`null`: none, e.g. a script failure). */
export const standingHostGapOf = (
  exchanges: readonly RecordedProveExchange[],
): HostGapRound | null => GAP_OF_ROUND.get(exchanges) ?? null
