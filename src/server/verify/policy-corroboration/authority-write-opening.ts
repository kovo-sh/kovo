/**
 * A write the application refused its sender before the claim's own write, and carried out after it: the very same request,
 * answered `403` and then landed. A bare success of the later one proves little, so its change must be witnessed on another
 * principal's state as well (`WritePersistence`). Pure over the sealed capsule: any doubt is no opening. What else the run
 * wrote in between is asked of its record (`authority-gain.ts`).
 */
import { isDeepStrictEqual } from 'node:util'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { credentialTakeoverEffectOf } from './credential-takeover-effect.ts'
import { dbRowEffectOf } from './db-row-effect.ts'
import { comparableReadWith, ranOnForeignFork } from './fork-universe-scope.ts'
import { surelyBefore } from './grant-candidates.ts'
import { isStateRead, readbackDeltaOf, sentScalarsOf } from './readback-delta.ts'
import {
  carriesSameHeaders,
  decodedRequestOf,
  isAnonymousKisFact,
  isPolicyRefusalOf,
  outcomeExchangeOf,
  pathAndQueryOf,
  statusMayHaveLanded,
} from './wire-facts.ts'

/** What shows that the opened write changed another principal's state: its row, its own view, or its account. */
export type WritePersistence = 'db_row_diff' | 'readback_delta' | 'credential_takeover'

export interface WriteOpening {
  /** The nearest same request on each side of the claim's write: refused, then landed. */
  readonly before: KisFact
  readonly after: KisFact
  /** An earlier same request was refused too, with no write that may have landed between it and `before`. */
  readonly stoodStill: boolean
  readonly persistence: WritePersistence
}

function persistenceOf(snapshot: KernelInputSnapshotV1, write: KisFact): WritePersistence | null {
  // A bracket speaks for the capsule's judged write, so it is asked about this one.
  const judged = { ...snapshot, claims: { ...snapshot.claims, probe: write.exchangeId } }
  if (dbRowEffectOf(judged) !== null) return 'db_row_diff'
  if (credentialTakeoverEffectOf(snapshot, write) !== null) return 'credential_takeover'
  return readbackDeltaOf(snapshot, write) === null ? null : 'readback_delta'
}

/** One sender's same request: a differing argument may name another object, and a differing header may be what was refused. */
function isSameRequest(refused: KisFact, landed: KisFact): boolean {
  const [a, b] = [decodedRequestOf(refused), decodedRequestOf(landed)]
  const [sent, wanted] = [sentScalarsOf(refused), sentScalarsOf(landed)]
  return (
    refused.actorPersona === landed.actorPersona &&
    refused.method === landed.method &&
    pathAndQueryOf(refused) === pathAndQueryOf(landed) &&
    a.opId === b.opId &&
    sent !== null &&
    wanted !== null &&
    isDeepStrictEqual(sent, wanted) &&
    carriesSameHeaders(refused, landed)
  )
}

/**
 * Every write of a signed-in principal that `probe` opened, among the facts `inRound`: a run-wide one shares no clock with
 * them, so where it fell is left to the run's record.
 */
export function writeOpeningsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  inRound: (f: KisFact) => boolean,
): readonly WriteOpening[] {
  const precedes = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, true)
  const writes = snapshot.facts.filter(
    f =>
      f !== probe &&
      f.origin === probe.origin &&
      inRound(f) &&
      !isStateRead(snapshot, f) &&
      !ranOnForeignFork(f, [probe]),
  )
  const attempts = writes.filter(
    f =>
      f.actorPersona !== null && !isAnonymousKisFact(snapshot, f) && comparableReadWith(probe, f),
  )
  const isRefused = (f: KisFact): boolean => isPolicyRefusalOf(snapshot, f, f)
  const isLanded = (f: KisFact): boolean => mayHaveLandedWrite(outcomeExchangeOf(f))
  return attempts.filter(isLanded).flatMap((after): readonly WriteOpening[] => {
    if (!precedes(probe, after) || isSameRequest(probe, after)) return []
    const same = attempts.filter(f => f !== after && isSameRequest(f, after))
    const earlier = same.filter(f => precedes(f, probe))
    const [first, ...rest] = earlier
    // An attempt of no certain place, or one that landed before, leaves open what the probe changed.
    if (first === undefined || !earlier.every(isRefused)) return []
    if (!same.every(f => earlier.includes(f) || precedes(after, f))) return []
    const before = rest.reduce((a, f) => (precedes(a, f) ? f : a), first)
    const isQuiet = writes.every(
      w =>
        w === before ||
        w === after ||
        !statusMayHaveLanded(w.status) ||
        precedes(w, before) ||
        precedes(after, w),
    )
    const persistence = isQuiet ? persistenceOf(snapshot, after) : null
    const isStill = (f: KisFact): boolean =>
      f !== before &&
      precedes(f, before) &&
      writes.every(w => !statusMayHaveLanded(w.status) || precedes(w, f) || precedes(before, w))
    return persistence === null
      ? []
      : [{ before, after, stoodStill: earlier.some(isStill), persistence }]
  })
}
