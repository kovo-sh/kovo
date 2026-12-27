/**
 * What a restored clone must prove before anything may dial it (Seam Edge `E5`), from host-held facts alone and the same
 * for every stack: it woke from the sealed `vmstate`, its kernel sees its own `vmgenid` and not the template's, and its
 * `CLOCK_REALTIME` was read between two host readings. No database is polled here.
 *
 * The clock needs no skew constant: the guest reading causally lies between the host's two, so it must lie between them
 * in value too, give or take only the resolution those host readings were truncated to.
 */
import { channel } from 'node:diagnostics_channel'
import type { IndependentBoot } from '../../../core/ports/fork-entropy.ts'
import type { CleanS0Heap } from '../lab-fork-warm-pod.ts'
import type { VmGuestClockReading } from './vm-guest-agent.ts'
import type { TemplateIdentity } from './vm-template-store.ts'

const clockAttested = channel('lab.fork.vm_clone_clock_bracket_attested')

declare const CLOCK_BRACKET: unique symbol
declare const CLONE_GATES: unique symbol
declare const CLEAN_HEAP: unique symbol

/** One tick of `Date.now()`, the clock both host readings are taken from. */
export const HOST_REALTIME_RESOLUTION_NS = 1_000_000n

export type CloneGateCode =
  | 'vmstate_mismatch'
  | 'generation_not_diverged'
  | 'generation_not_observed'
  | 'clock_outside_bracket'

export class CloneGateRefusal extends Error {
  readonly code: CloneGateCode

  constructor(code: CloneGateCode, detail: string) {
    super(`VM clone gate [${code}]: ${detail}`)
    this.name = 'CloneGateRefusal'
    this.code = code
  }
}

/** `hostBefore <= guest <= hostAfter`, in `CLOCK_REALTIME` nanoseconds. Only {@link attestCloneGates} mints one. */
export interface CausalClockBracket {
  readonly hostBeforeRealtimeNs: bigint
  readonly guestRealtimeNs: bigint
  /** The last instant the second host reading may stand for. */
  readonly hostAfterRealtimeNs: bigint
  readonly [CLOCK_BRACKET]: true
}

/** Proof that one clone passed every gate. Only {@link attestCloneGates} mints one. */
export interface CloneGatesReceipt {
  readonly vmstateSha256: string
  readonly templateGenId: string
  readonly cloneGenId: string
  readonly clock: CausalClockBracket
  readonly [CLONE_GATES]: true
}

const floorToResolution = (ns: bigint, resolutionNs: bigint): bigint => ns - (ns % resolutionNs)

function bracketClock(reading: VmGuestClockReading): CausalClockBracket {
  const { guestRealtimeNs } = reading
  const tick = HOST_REALTIME_RESOLUTION_NS
  const hostBeforeRealtimeNs = floorToResolution(reading.hostBeforeNs, tick)
  const hostAfterRealtimeNs = floorToResolution(reading.hostAfterNs, tick) + tick - 1n
  if (guestRealtimeNs < hostBeforeRealtimeNs || guestRealtimeNs > hostAfterRealtimeNs)
    throw new CloneGateRefusal(
      'clock_outside_bracket',
      `guest ${guestRealtimeNs} is not within ${hostBeforeRealtimeNs}..${hostAfterRealtimeNs}`,
    )
  return Object.freeze({
    hostBeforeRealtimeNs,
    guestRealtimeNs,
    hostAfterRealtimeNs,
  }) as CausalClockBracket
}

/** Mint the receipt, or throw the {@link CloneGateRefusal} of the first gate that fails. */
export function attestCloneGates(input: {
  readonly template: Pick<TemplateIdentity, 'vmstateSha256' | 'templateGenId'>
  /** The digest of the file this clone was restored from, read for this restore. */
  readonly restoredVmstateSha256: string
  /** The `vmgenid` the host gave this clone. */
  readonly cloneGenId: string
  /** The one its guest kernel reports. */
  readonly guestGenId: string
  readonly clock: VmGuestClockReading
}): CloneGatesReceipt {
  const { template, restoredVmstateSha256: vmstateSha256 } = input
  const [templateGenId, cloneGenId, guestGenId] = [
    template.templateGenId,
    input.cloneGenId,
    input.guestGenId,
  ].map(id => id.toLowerCase()) as [string, string, string]
  if (vmstateSha256 !== template.vmstateSha256)
    throw new CloneGateRefusal(
      'vmstate_mismatch',
      `restored from ${vmstateSha256}, sealed as ${template.vmstateSha256}`,
    )
  if (cloneGenId === templateGenId)
    throw new CloneGateRefusal('generation_not_diverged', `${cloneGenId} is the template's`)
  if (guestGenId !== cloneGenId)
    throw new CloneGateRefusal(
      'generation_not_observed',
      `the guest sees ${guestGenId}, not ${cloneGenId}`,
    )
  const clock = bracketClock(input.clock)
  clockAttested.publish({
    ...{ by: 1, cloneGenId },
    bracketNs: clock.hostAfterRealtimeNs - clock.hostBeforeRealtimeNs,
  })
  return Object.freeze({
    ...{ vmstateSha256, templateGenId, cloneGenId, clock },
  }) as CloneGatesReceipt
}

/** Why an app heap counts as clean `S_0`. */
export type CleanHeapOrigin =
  /** The app's processes started for this fork alone. */
  | { readonly kind: 'independent_boot'; readonly boot: IndependentBoot }
  /** Woken from the template no round ever dialed. */
  | { readonly kind: 'snapshot_clone'; readonly gates: CloneGatesReceipt }

/** A {@link CleanS0Heap} that names its evidence. Only {@link attestCleanS0Heap} mints one. */
export interface AttestedCleanS0Heap extends CleanS0Heap {
  readonly origin: CleanHeapOrigin
  readonly [CLEAN_HEAP]: true
}

export function attestCleanS0Heap(origin: CleanHeapOrigin): AttestedCleanS0Heap {
  return Object.freeze({ kind: 'clean_s0_heap', heapEpoch: 0, origin }) as AttestedCleanS0Heap
}
