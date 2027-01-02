/**
 * The strict decode of a capsule's recorded facts and the claim id lists that cite them (`layer: verify`, pure).
 *
 * Shape holds for every capsule ({@link factsAndClaimListsDecode}). Membership holds only where `facts` IS the kernel
 * input ({@link resolveExchangeClaims}): a causal / header-contract / scenario capsule persists no facts (its view is
 * derived on read), so its ids resolve in its own kernel body. A cited id with no fact is never dropped: a replay
 * without that anonymous control or prior grant would judge evidence the live kernel did not.
 */
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'
import type { KisClaims, KisFact } from './kernel-input-snapshot.ts'

/** An exchange id proven to name one of its capsule's recorded facts (minted only by {@link resolveExchangeClaims}). */
export type ResolvedFactId = string & { readonly __brand: 'ResolvedFactId' }

/** The claim lists of an exchange-fact capsule, every cited id resolved. */
export interface DecodedExchangeClaims {
  /** Unresolved on purpose: a claimed-but-absent probe is the kernel's own missing-evidence reject. */
  readonly probe: string
  readonly controls: readonly ResolvedFactId[]
  readonly anonControls: readonly ResolvedFactId[]
  /** `null` = the kernel input carried no transcript. */
  readonly transcript: readonly ResolvedFactId[] | null
  /** Absent on capsules older than the run-wide capture. */
  readonly priorRunGrants?: readonly ResolvedFactId[]
}

export type ExchangeClaimsRead =
  | { readonly kind: 'resolved'; readonly claims: DecodedExchangeClaims }
  | { readonly kind: 'dangling'; readonly exchangeId: string }

const isStrOrNull = (v: unknown): boolean => v === null || isStr(v)
const isOptional = (v: unknown, is: (v: unknown) => boolean): boolean => v === undefined || is(v)

/** The host's two absent-object controls of one anonymous fact (`AbsentAnonControls`): every member a string. */
const isAbsentControls = (v: unknown): boolean =>
  isRec(v) &&
  [v.targetId, v.control1ExchangeId, v.absentId1, v.control2ExchangeId, v.absentId2].every(isStr)

/** A run-wide span (`KisFact.runSpan`): both stamps, in order. */
const isRunSpan = (v: unknown): boolean =>
  isRec(v) &&
  typeof v.sentOrder === 'number' &&
  typeof v.doneOrder === 'number' &&
  v.sentOrder < v.doneOrder

/** `status: null` is a recorded reading (an upgrade or exchange whose status the host never saw), judged by the kernel. */
const isFact = (f: unknown): boolean =>
  isRec(f) &&
  isStr(f.exchangeId) &&
  (f.seq === null || typeof f.seq === 'number') &&
  isStr(f.origin) &&
  isStr(f.method) &&
  isStr(f.path) &&
  (f.status === null || typeof f.status === 'number') &&
  isStrOrNull(f.actorPersona) &&
  isStrOrNull(f.actorTenant) &&
  isOptional(f.requestHeaders, isRec) &&
  isOptional(f.responseHeaders, isRec) &&
  isOptional(f.responseBody, isStr) &&
  isOptional(f.absentAnonControls, isAbsentControls) &&
  isOptional(f.runSpan, isRunSpan)

/** Whether a persisted capsule's `facts` and claim id lists have the shape every reader indexes them by. */
export const factsAndClaimListsDecode = (
  facts: readonly unknown[],
  claims: Readonly<Record<string, unknown>>,
): boolean =>
  facts.every(isFact) &&
  isStrList(claims.controls) &&
  isStrList(claims.anonControls) &&
  (claims.transcript === null || isStrList(claims.transcript)) &&
  isOptional(claims.priorRunGrants, isStrList)

/** Every claim list id of an exchange-fact capsule resolved in its facts, or the first id that names none. */
export function resolveExchangeClaims(
  facts: readonly Pick<KisFact, 'exchangeId'>[],
  c: Pick<KisClaims, 'probe' | 'controls' | 'anonControls' | 'transcript' | 'priorRunGrants'>,
): ExchangeClaimsRead {
  const known = new Set(facts.map(f => f.exchangeId))
  const isResolved = (id: string): id is ResolvedFactId => known.has(id)
  const { probe, controls, anonControls, transcript, priorRunGrants } = c
  const dangling = [controls, anonControls, transcript ?? [], priorRunGrants ?? []]
    .flat()
    .find(id => !isResolved(id))
  if (dangling !== undefined) return { kind: 'dangling', exchangeId: dangling }
  return {
    kind: 'resolved',
    claims: {
      probe,
      controls: controls.filter(isResolved),
      anonControls: anonControls.filter(isResolved),
      transcript: transcript === null ? null : transcript.filter(isResolved),
      ...(priorRunGrants === undefined
        ? {}
        : { priorRunGrants: priorRunGrants.filter(isResolved) }),
    },
  }
}
