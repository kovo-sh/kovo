/**
 * `timing_dose` custody builder (`layer: verify`, synchronous, zero sends): the dose trials the host already sent and
 * timed (`prove-timing-dose-settlement.ts`) -> the `timing_dose` projector -> the untouched kernel. Each trial's dose wire
 * provenance is the decoded request arg that varied across the replays. A kernel reject names the observed zero-dose
 * Mann-Whitney separability unit floor.
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type { evaluateTimingDose } from '../../../../kernel/index.ts'
import type { TimingDoseInput } from '../../../../kernel/oracles/timing-dose.ts'
import { assertNever } from '../../../../run-status.ts'
import { timingDoseTrials } from '../../../inline/timing-dose-carriers.ts'
import type { SharedSettlementRejectCode } from '../../../leads/reject-codes/shared.ts'
import type { TimingDoseSettlementRejectCode } from '../../../leads/reject-codes/timing-dose.ts'
import type { PreparedSettlementContext } from '../../oracle-module-contract.ts'
import { inferPathTemplate } from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
} from '../../prove-terminal-evidence.ts'
import { timingDoseUnitFloor } from '../../prove-timing-dose-budget.ts'
import type {
  CollectedDoseTrial,
  TimingDoseCollection,
} from '../../prove-timing-dose-settlement.ts'
import { settleThroughProjector, type LiveCustody } from '../live-settlement.ts'

type TimingDoseCustody = LiveCustody<TimingDoseInput, ReturnType<typeof evaluateTimingDose>>

export const settle = settleThroughProjector('timing_dose', custodyOf)

const TIMING_DOSE_HINT =
  "Mint kovo.mint('timingDose', { unitSeconds }) with mode = the delay mechanism and send the returned handle as " +
  'the delay argument of ONE request; the host replays it over its own interleaved dose schedule. Also send the same ' +
  'request without the handle, the delay argument set to its ordinary data value, which every dose must extend.'

/** The kernel input over the host-timed trials, and the relay of its verdict. */
function custodyOf({ state, input, prepared }: PreparedSettlementContext): TimingDoseCustody {
  if (prepared.kind !== 'timing_dose')
    throw new Error(`timing_dose settled without its host-timed trials (${prepared.kind})`)
  const { collection } = prepared
  // Closed union: a pre-kernel reject code not registered in `reject-codes/timing-dose.ts` is a compile error.
  const reject = (reasonCode: TimingDoseSettlementRejectCode, hint: string): TimingDoseCustody => ({
    kind: 'settled',
    result: rejectedSettlement(
      inferPathTemplate(input, state.exchanges),
      reasonCode,
      hint,
      'timing_dose',
    ),
  })
  switch (collection.kind) {
    case 'gap':
      return reject(collection.reasonCode, TIMING_DOSE_HINT)
    case 'over_budget':
      return reject('timing_dose_schedule_over_budget', `${collection.why} ${TIMING_DOSE_HINT}`)
    case 'timed':
      return timedCustodyOf(collection)
    default:
      return assertNever(collection, 'TimingDoseCollection')
  }
}

function timedCustodyOf(
  timed: Extract<TimingDoseCollection, { readonly kind: 'timed' }>,
): TimingDoseCustody {
  const { mechanism, carrier, baselineCarrier, schedule, trials } = timed
  const resolvedPath = normalizePathTemplate(carrier.path)
  return {
    kind: 'sealed',
    // Host-sent wire bytes (dose literal substituted): the only arg varying across replays is the dose carrier.
    custody: { mechanism, baselineCarrier, trials: timingDoseTrials(trials) },
    relay: verdict => {
      if (!verdict.confirmed) {
        // The relay fallback is typed against the shared registry's closed union (registered, never `refuted`).
        const reasonCode = machineCode<SharedSettlementRejectCode>(
          'custody_oracle_rejected',
          verdict.reasonCode,
        )
        const floor = unitFloorNote(mechanism, schedule, trials)
        return rejectedSettlement(
          resolvedPath,
          reasonCode,
          `${verdict.reason}${timed.rescaleNote}${floor}`,
        )
      }
      return confirmedSettlement(verdict, resolvedPath, verdict.reasonCode, {
        oracle: verdict.oracle,
        mode: mechanism,
        vulnClass: mechanism === 'shell_sleep' ? 'blind_time_cmdi' : 'blind_time_sqli',
        exchangeIds: [carrier.exchangeId, ...trials.flatMap(t => t.req?.exchangeId ?? [])],
      })
    },
  }
}

/** ` <floor coaching>` when the minted unit sits below the observed zero-dose separability floor, else empty. */
function unitFloorNote(
  mechanism: string,
  schedule: readonly number[],
  trials: readonly CollectedDoseTrial[],
): string {
  const zero = trials.flatMap(t =>
    t.doseSeconds === 0 && t.completed && t.latencyMs < t.trialDeadlineMs ? [t.latencyMs] : [],
  )
  const floor = timingDoseUnitFloor(zero)
  const unit = Math.min(...schedule.filter(d => d > 0))
  if (floor.kind !== 'floor' || !(unit < floor.unitSeconds)) return ''
  const spread = Math.round(floor.zeroDoseSpreadMs)
  return ` Zero-dose jitter spans ${spread} ms: mint unitSeconds >= ${floor.unitSeconds} for ${mechanism}.`
}
