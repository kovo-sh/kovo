/**
 * Live-turn telemetry for the run-shared circuit's failback demotion stage (`runtime/llm/provider-circuit-failback.ts`).
 *
 * The router is the run's ONE failover/backoff state machine and stays pure: `recordFailure` / `recordSuccess` return
 * typed `ProviderFailbackEvent` transitions and `orderCandidates` reports a suppressed failback. This module only
 * turns those transitions into run events and trace counters; it holds no routing state and never touches prompt
 * messages or the KV prefix.
 */
import type { Run, StorePart } from '../store.ts'
import { assertNever } from './coding-swarm/seam-contracts.ts'
import type {
  ProviderFailbackDemotedLead,
  ProviderFailbackEvent,
  ProviderFailbackRelease,
  ProviderSaturationShift,
} from '../runtime/llm/provider-circuit.ts'

/** Live-trace counter: a turn whose leading profile was demoted behind a healthy sibling (failback suppressed). */
const PROVIDER_FAILBACK_DEMOTED_COUNTER = 'provider.failback_backoff_demoted'

const BACKOFF_EVENT = 'v9.option7.provider_failback_backoff'
const RECOVERED_EVENT = 'v9.option7.provider_failback_backoff_recovered'
const RELEASED_EVENT = 'v9.option7.provider_failback_released'
const SATURATED_PIN_SHIFT_EVENT = 'v9.option7.provider_saturated_pin_shift'

/** Turn coordinates stamped on telemetry. */
interface FailbackTurnRef {
  readonly asset: { readonly assetId: string }
  readonly turn: number
}

export interface FailbackTelemetrySink {
  readonly storage: StorePart<'event'>
  readonly run: Pick<Run, 'id'>
  readonly bumpCounter: (key: string, detail: Readonly<Record<string, unknown>>) => void
}

/** Emit one run event per failback transition the shared circuit reported. */
export function emitFailbackEvents(
  sink: FailbackTelemetrySink,
  ref: FailbackTurnRef,
  events: readonly ProviderFailbackEvent[],
): void {
  for (const ev of events) {
    const [kind, message, data] = describe(ev, ref)
    try {
      sink.storage.event(sink.run.id, kind, message, data)
    } catch {
      /* telemetry is additive; the shared circuit's routing stays authoritative */
    }
  }
}

/** Count a turn whose leading profile the shared circuit demoted behind a healthy sibling. */
export function noteFailbackDemotedLead(
  sink: FailbackTelemetrySink,
  ref: FailbackTurnRef,
  lead: ProviderFailbackDemotedLead | null,
): void {
  if (lead === null) return
  sink.bumpCounter(PROVIDER_FAILBACK_DEMOTED_COUNTER, {
    assetId: ref.asset.assetId,
    turn: ref.turn,
    profileId: lead.profileId,
    toProfileId: lead.toProfileId,
  })
}

/** Report a fallback sticky pin the shared circuit released at this turn boundary (the lead serves this turn first). */
export function noteFailbackPinReleased(
  sink: FailbackTelemetrySink,
  ref: FailbackTurnRef,
  release: ProviderFailbackRelease | null,
): void {
  if (release === null) return
  try {
    sink.storage.event(
      sink.run.id,
      RELEASED_EVENT,
      `Option 7 v9 released the ${release.reason} fallback pin ${release.fromProfileId} -> ${release.toProfileId} ` +
        `at ${ref.asset.assetId} turn ${ref.turn} (pinned ${release.pinAgeMs}ms).`,
      {
        assetId: ref.asset.assetId,
        turn: ref.turn,
        reason: release.reason,
        fromProfileId: release.fromProfileId,
        toProfileId: release.toProfileId,
        pinAgeMs: release.pinAgeMs,
        pinnedMedianMs: release.pinnedMedianMs,
        leadMedianMs: release.leadMedianMs,
      },
    )
  } catch {
    /* telemetry is additive; the shared circuit's routing stays authoritative */
  }
}

/** Report a warm conversation the shared circuit moved off its saturated primary at this turn boundary. */
export function notePinSaturationShift(
  sink: FailbackTelemetrySink,
  ref: FailbackTurnRef,
  shift: ProviderSaturationShift | null,
): void {
  if (shift === null) return
  try {
    sink.storage.event(
      sink.run.id,
      SATURATED_PIN_SHIFT_EVENT,
      `Option 7 v9 moved ${ref.asset.assetId} turn ${ref.turn} off saturated ${shift.fromProfileId} -> ` +
        `${shift.toProfileId} (waited ${shift.lastPermitWaitMs}ms, cold prefill ~${shift.estimatedColdPrefillMs}ms).`,
      { assetId: ref.asset.assetId, turn: ref.turn, ...shift },
    )
  } catch {
    /* telemetry is additive; the shared circuit's routing stays authoritative */
  }
}

function describe(
  ev: ProviderFailbackEvent,
  ref: FailbackTurnRef,
): readonly [string, string, Readonly<Record<string, unknown>>] {
  const at = { assetId: ref.asset.assetId, turn: ref.turn, profileId: ev.profileId }
  switch (ev.kind) {
    case 'demoted':
      return [
        BACKOFF_EVENT,
        ev.sticky
          ? `Option 7 v9 sticky-demoted flapping profile ${ev.profileId} (${ev.fault}) for ${ev.cooldownMs}ms ` +
            `(${ev.consecutiveFaults} consecutive faults).`
          : `Option 7 v9 demoted failing profile ${ev.profileId} (${ev.fault}) for ${ev.cooldownMs}ms ` +
            `(${ev.consecutiveFaults} consecutive fault(s)).`,
        {
          ...at,
          failureKind: ev.fault,
          consecutiveStalls: ev.consecutiveFaults,
          provider_failback_cooldown_ms: ev.cooldownMs,
          provider_failover_sticky: ev.sticky,
          stickyConsecutiveStalls: ev.stickyConsecutiveFaults,
        },
      ]
    case 'recovered':
      return [
        RECOVERED_EVENT,
        `Option 7 v9 reset the failback backoff of recovered profile ${ev.profileId}.`,
        {
          ...at,
          consecutiveStalls: 0,
          priorConsecutiveStalls: ev.priorConsecutiveFaults,
          provider_failback_cooldown_ms: 0,
          provider_failover_sticky: false,
        },
      ]
    default:
      return assertNever(ev, 'describe failback event')
  }
}
