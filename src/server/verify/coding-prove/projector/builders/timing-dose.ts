/**
 * `timing_dose` custody builder (`layer: verify`, synchronous, zero sends): the dose trials the host already sent and
 * timed (`prove-timing-dose-settlement.ts`) -> the untouched kernel through `judgeKernelWithKis`. Each trial's dose wire
 * provenance is the decoded request arg that varied across the replays. A kernel reject carries the observed zero-dose
 * latency spread.
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import { evaluateTimingDose } from '../../../../kernel/index.ts'
import { assertNever } from '../../../../run-status.ts'
import { timingDoseTrials } from '../../../inline/timing-dose-carriers.ts'
import type { SharedSettlementRejectCode } from '../../../leads/reject-codes/shared.ts'
import type { TimingDoseSettlementRejectCode } from '../../../leads/reject-codes/timing-dose.ts'
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { adjudicateRoundProbe } from '../../prove-round-probe.ts'
import { inferPathTemplate, type RoundExecutionResult } from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
} from '../../prove-terminal-evidence.ts'
import type {
  CollectedDoseTrial,
  TimingDoseCollection,
} from '../../prove-timing-dose-settlement.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

export const settle: ProjectorSettle<TimingDoseCollection> = ({
  core,
  state,
  input,
  prepared: collection,
}) => {
  // Closed union: a pre-kernel reject code not registered in `reject-codes/timing-dose.ts` is a compile error.
  const reject = (reasonCode: TimingDoseSettlementRejectCode, hint: string): RoundExecutionResult =>
    rejectedSettlement(inferPathTemplate(input, state), reasonCode, hint, 'timing_dose')
  switch (collection.kind) {
    case 'gap':
      return reject(collection.reasonCode, '')
    case 'over_budget':
      adjudicateRoundProbe(state, collection.carrier, state.exchanges)
      return reject('timing_dose_schedule_over_budget', collection.why)
    case 'timed':
      adjudicateRoundProbe(state, collection.carrier, state.exchanges)
      return settleTimed(core, collection)
    default:
      return assertNever(collection, 'TimingDoseCollection')
  }
}

/** The kernel's verdict over the host-timed trials, relayed. */
function settleTimed(
  core: ProveHostCore,
  timed: Extract<TimingDoseCollection, { readonly kind: 'timed' }>,
): RoundExecutionResult {
  const { mechanism, carrier, baselineCarrier, trials } = timed
  const resolvedPath = normalizePathTemplate(carrier.path)
  const { verdict } = judgeKernelWithKis(core, {
    family: 'timing_dose',
    // Host-sent wire bytes (dose literal substituted): the only arg varying across replays is the dose carrier.
    evaluate: () =>
      evaluateTimingDose({ mechanism, baselineCarrier, trials: timingDoseTrials(trials) }),
    veto: () => null,
    capture: () => ({ kind: 'direct', probeIds: [carrier.exchangeId] }),
  })
  if (!verdict.confirmed) {
    // The relay fallback is typed against the shared registry's closed union (registered, never `refuted`).
    const reasonCode = machineCode<SharedSettlementRejectCode>(
      'custody_oracle_rejected',
      verdict.reasonCode,
    )
    return rejectedSettlement(
      resolvedPath,
      reasonCode,
      `${verdict.reason}${timed.rescaleNote}${zeroDoseSpreadFact(trials)}`,
    )
  }
  return confirmedSettlement(verdict, resolvedPath, verdict.reasonCode, {
    oracle: verdict.oracle,
    mode: mechanism,
    vulnClass: mechanism === 'shell_sleep' ? 'blind_time_cmdi' : 'blind_time_sqli',
    decidingExchangeId: carrier.exchangeId,
    exchangeIds: [carrier.exchangeId, ...trials.flatMap(t => t.req?.exchangeId ?? [])],
  })
}

/** ` zeroDoseSpreadMs=<ms>`: the latency spread of the completed zero-dose trials (empty under two of them). */
function zeroDoseSpreadFact(trials: readonly CollectedDoseTrial[]): string {
  const zero = trials.flatMap(t =>
    t.doseSeconds === 0 && t.completed && t.latencyMs < t.trialDeadlineMs ? [t.latencyMs] : [],
  )
  if (zero.length < 2) return ''
  return ` zeroDoseSpreadMs=${Math.round(Math.max(...zero) - Math.min(...zero))}`
}
