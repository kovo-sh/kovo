/**
 * Two-phase last-byte synchronized HTTP/1.1 release (C92 M5). Phase 1: every arm dials its own pinned socket, finishes
 * the TCP (+TLS) handshake, and flushes its whole request except the final body byte (a bodyless arm flushes nothing
 * and holds its whole request on the warm socket). Phase 2: once EVERY arm has arrived, the barrier writes each held
 * tail in one synchronous turn, so concurrent single-use redemption probes complete at the target together instead of
 * serializing behind dial / handshake latency.
 *
 * Fail closed: an arm that settles (error, abort, or an early server response) before the release aborts the whole
 * barrier, no held tail is ever written, and the burst throws {@link RaceBarrierAbortedError}. Arms per origin are
 * bounded by the origin class's registered in-flight hard ceiling (`TARGET_LOAD_POLICY_HARD_CEILINGS`): more arms than
 * the origin may hold in flight are not a simultaneous burst.
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  classifyTargetClass,
  TARGET_LOAD_POLICY_HARD_CEILINGS,
  type TargetClass,
} from '../../run-safety-budgets.ts'
import { dialPinnedRawHttp1 } from './gateway-http1.ts'
import type { EgressGatewayHost, EgressRawHttp1Response } from './gateway-types.ts'
import type { EgressRawHttp1Options } from './gateway.ts'

/** What an arm holds back until the release: the final body byte, or (bodyless) the whole request. */
export type RaceArmHeldTail = 'last_body_byte' | 'whole_request'

/** One arm's phase-1 arrival: its held tail and the write that sends it. */
export interface RaceArmArrival {
  readonly heldTail: RaceArmHeldTail
  readonly release: () => void
}

/** The per-arm barrier handle the H1 dialer reports its warm, prefix-flushed arrival to. */
export interface RaceBarrierSlot {
  readonly armIndex: number
  readonly arrive: (arrival: RaceArmArrival) => void
}

export type RaceBarrierAbortReason = {
  readonly kind: 'arm_settled_before_release'
  readonly armIndex: number
  readonly outcome: 'fulfilled' | 'rejected'
}

export type RaceBarrierEvent =
  | {
      readonly kind: 'broker.race_barrier.synchronized_release'
      readonly arms: number
      readonly origins: readonly {
        readonly origin: string
        readonly targetClass: TargetClass
        readonly arms: number
      }[]
      readonly heldLastBodyByte: number
      readonly heldWholeRequest: number
    }
  | {
      readonly kind: 'broker.race_barrier.aborted'
      readonly arms: number
      readonly arrived: number
      readonly reason: RaceBarrierAbortReason
    }

/** The barrier aborted before its release: no held tail was written, so no arm completed as part of a race. */
class RaceBarrierAbortedError extends Error {
  readonly reason: RaceBarrierAbortReason
  constructor(reason: RaceBarrierAbortReason, cause: unknown) {
    super(
      `Race barrier aborted before release: arm ${reason.armIndex} ${reason.outcome === 'fulfilled' ? 'got a response' : 'failed'} ` +
        'before every arm was warm; no held request tail was sent.',
      { cause },
    )
    this.name = 'RaceBarrierAbortedError'
    this.reason = reason
  }
}

/** The burst cannot be one synchronized release (arm count outside 2..the origin class's in-flight hard ceiling). */
class RaceBarrierAdmissionError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'RaceBarrierAdmissionError'
  }
}

/** One burst arm: the same pinned target + options `egressRawHttp1` takes. */
export interface SynchronizedBurstArm<TTls = unknown> {
  readonly url: URL
  readonly address: { address: string; family?: number }
  readonly options: EgressRawHttp1Options<TTls>
}

export interface SynchronizedBurstInput<TTls = unknown> {
  readonly arms: readonly SynchronizedBurstArm<TTls>[]
  /** Authorized local-lab origins take the local-lab (not external) in-flight ceiling. */
  readonly allowLocalLab: boolean
  readonly onEvent: (event: RaceBarrierEvent) => void
}

type BarrierState =
  | { readonly kind: 'gathering'; readonly arrivals: Map<number, RaceArmArrival> }
  | { readonly kind: 'released' }
  | { readonly kind: 'aborted'; readonly reason: RaceBarrierAbortReason; readonly cause: unknown }

function inFlightHardCeilingOf(targetClass: TargetClass): number {
  switch (targetClass) {
    case 'external':
      return TARGET_LOAD_POLICY_HARD_CEILINGS.externalOriginMaxInFlight
    case 'loopback':
    case 'local_lab':
      return TARGET_LOAD_POLICY_HARD_CEILINGS.loopbackOriginMaxInFlight
    default:
      return assertNever(targetClass, 'race barrier target class')
  }
}

function admitOrigins(
  arms: readonly SynchronizedBurstArm<unknown>[],
  allowLocalLab: boolean,
): Extract<RaceBarrierEvent, { kind: 'broker.race_barrier.synchronized_release' }>['origins'] {
  if (arms.length < 2) {
    throw new RaceBarrierAdmissionError(
      `A synchronized burst needs at least 2 arms (got ${arms.length}).`,
    )
  }
  const counts = new Map<string, number>()
  for (const arm of arms) counts.set(arm.url.origin, (counts.get(arm.url.origin) ?? 0) + 1)
  return [...counts].map(([origin, n]) => {
    const targetClass = classifyTargetClass(origin, { allowLocalLab })
    const ceiling = inFlightHardCeilingOf(targetClass)
    if (n > ceiling) {
      throw new RaceBarrierAdmissionError(
        `A synchronized burst holds ${n} arms in flight on ${origin}; the ${targetClass} in-flight hard ceiling is ${ceiling}.`,
      )
    }
    return { origin, targetClass, arms: n }
  })
}

/**
 * Dial every arm on its own pinned socket, hold each request's tail at one barrier, and release every tail in one
 * synchronous turn once all arms are warm. Resolves to every arm's outcome in index order (an arm may still fail AFTER
 * the release; the caller records each answered arm); rejects with {@link RaceBarrierAbortedError} when the barrier
 * aborted before its release.
 */
export async function executeSynchronizedBurst<TTls = unknown>(
  host: EgressGatewayHost,
  input: SynchronizedBurstInput<TTls>,
): Promise<readonly PromiseSettledResult<EgressRawHttp1Response<TTls>>[]> {
  const { arms, onEvent } = input
  const origins = admitOrigins(arms, input.allowLocalLab)
  const barrierAbort = new AbortController()
  let state: BarrierState = { kind: 'gathering', arrivals: new Map() }

  const abort = (reason: RaceBarrierAbortReason, cause: unknown) => {
    if (state.kind !== 'gathering') return
    const arrived = state.arrivals.size
    state = { kind: 'aborted', reason, cause }
    barrierAbort.abort(new RaceBarrierAbortedError(reason, cause))
    onEvent({ kind: 'broker.race_barrier.aborted', arms: arms.length, arrived, reason })
  }

  const release = (arrivals: Map<number, RaceArmArrival>) => {
    state = { kind: 'released' }
    let heldLastBodyByte = 0
    let heldWholeRequest = 0
    // The release barrier: every held tail is written here, in this one synchronous turn, in index order.
    for (let i = 0; i < arms.length; i++) {
      const arrival = arrivals.get(i)!
      if (arrival.heldTail === 'last_body_byte') heldLastBodyByte += 1
      else heldWholeRequest += 1
      arrival.release()
    }
    onEvent({
      kind: 'broker.race_barrier.synchronized_release',
      arms: arms.length,
      origins,
      heldLastBodyByte,
      heldWholeRequest,
    })
  }

  const slotOf = (armIndex: number): RaceBarrierSlot => ({
    armIndex,
    arrive: arrival => {
      if (state.kind !== 'gathering' || state.arrivals.has(armIndex)) return
      state.arrivals.set(armIndex, arrival)
      if (state.arrivals.size === arms.length) release(state.arrivals)
    },
  })

  const dials = arms.map((arm, armIndex) => {
    const callerSignal = arm.options.signal
    const signal =
      callerSignal === undefined
        ? barrierAbort.signal
        : AbortSignal.any([callerSignal, barrierAbort.signal])
    const dial = dialPinnedRawHttp1(
      host,
      arm.url,
      arm.address,
      { ...arm.options, signal },
      { kind: 'race_barrier', slot: slotOf(armIndex) },
    )
    // An arm that settles before the release (dial error, abort, early response) breaks the race: abort every arm.
    dial.then(
      () =>
        abort({ kind: 'arm_settled_before_release', armIndex, outcome: 'fulfilled' }, undefined),
      (err: unknown) =>
        abort({ kind: 'arm_settled_before_release', armIndex, outcome: 'rejected' }, err),
    )
    return dial
  })
  const settled = await Promise.allSettled(dials)
  const final = state as BarrierState
  switch (final.kind) {
    case 'released':
      return settled
    case 'aborted':
      throw new RaceBarrierAbortedError(final.reason, final.cause)
    case 'gathering':
      // Unreachable: each arm's settlement handler (attached before `allSettled`) releases or aborts the barrier.
      throw new Error(
        'Race barrier invariant: every arm settled while the barrier was still gathering.',
      )
    default:
      return assertNever(final, 'race barrier state')
  }
}
