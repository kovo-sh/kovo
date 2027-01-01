/**
 * KIS codec of the claims one host-gap capsule seals (`layer: verify/replay`, pure). A universal round may leave its one
 * probe open to policy review under several AuthZ oracles; the round is stored once, and `sealedClaims` names them all.
 * Each reader of a claim takes the capsule as that claim alone would have sealed it ({@link claimViewOf}), so storing it
 * once drops no lead and lets no claim's refutation speak for another. Decoding is fail closed: a list that is unsorted,
 * repeats a claim, names fewer than two, leaves out the capsule's own, or sits on any other rejection refuses the whole
 * capsule. A capsule of one claim names it by its `oracle` and carries no list.
 */
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import type { KernelInputSnapshotV1 } from './kernel-input-snapshot.ts'

/** The plane as a capsule or a capture's metadata holds it. */
export interface KisSealedClaimsPlane {
  readonly sealedClaims?: readonly string[]
}

interface ClaimHolder {
  readonly oracle: string
  readonly reasonCode: string | null
}

export type KisSealedClaimsRead =
  | { readonly kind: 'absent' | 'malformed' }
  | { readonly kind: 'recorded'; readonly claims: readonly string[] }

export function decodeKisSealedClaims(
  capsule: ClaimHolder & { readonly sealedClaims?: unknown },
): KisSealedClaimsRead {
  const raw = capsule.sealedClaims
  if (raw === undefined) return { kind: 'absent' }
  if (!Array.isArray(raw)) return { kind: 'malformed' }
  const claims = raw.filter((c): c is string => typeof c === 'string' && c !== '')
  const isExact =
    claims.length === raw.length &&
    claims.length > 1 &&
    claims.every((c, i) => i === 0 || claims[i - 1]! < c) &&
    claims.includes(capsule.oracle) &&
    capsule.reasonCode === EFFECT_POLICY_OPEN
  return isExact ? { kind: 'recorded', claims } : { kind: 'malformed' }
}

/** A captured capsule with every claim it seals; its own alone leaves the capsule's exact bytes. */
export function withSealedClaims<S extends ClaimHolder & KisSealedClaimsPlane>(
  capsule: S,
  { sealedClaims = [] }: KisSealedClaimsPlane,
): S {
  const claims = [...new Set([capsule.oracle, ...sealedClaims])].toSorted((a, b) =>
    a < b ? -1 : 1,
  )
  if (claims.length === 1) return capsule
  const read = decodeKisSealedClaims({ ...capsule, sealedClaims: claims })
  if (read.kind !== 'recorded') throw new TypeError('KIS capture: sealed_claims_not_open')
  return { ...capsule, sealedClaims: read.claims }
}

/** The capsule as `claim` alone would have sealed it; as it is when it does not list that claim. */
export function claimViewOf(s: KernelInputSnapshotV1, claim: string): KernelInputSnapshotV1 {
  if (s.custody === undefined || s.sealedClaims?.includes(claim) !== true) return s
  const { sealedClaims: _all, ...own } = s
  return { ...own, oracle: claim }
}

/** One view of the capsule for every claim it seals. */
export const claimViewsOf = (s: KernelInputSnapshotV1): readonly KernelInputSnapshotV1[] =>
  s.sealedClaims === undefined ? [s] : s.sealedClaims.map(claim => claimViewOf(s, claim))
