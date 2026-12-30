/**
 * Multi-oracle resolution (`layer: verify`, pure): which kernel confirmations of a universal proof stand.
 *
 * Several oracles may confirm one round. Two confirmations are the same finding only when their exact kernel identity is
 * the same: `(kernelOracle, mode, citedProbeId)`. Nothing else merges them: neither a shared CWE nor a stricter oracle
 * implies another's claim, so distinct identities all survive. A proof keeps the identities BOTH of its rounds confirmed
 * (`K1 ∩ K2`), and none of them when two confirmations of one probe rest on contradicting premises: the wire then does
 * not say which claim it shows.
 *
 * Every outcome is a closed union; nothing falls back to a first or a best confirmation.
 */
import type { PersonaPairing } from '../oracle-spec-persona-preamble.ts'
import { assertNever } from '../../../run-status.ts'

/**
 * The principals a confirmation says its probe crossed: `cross_tenant` and `same_tenant` contradict each other on one
 * probe. `unstated`: the claim rests on neither.
 */
export type PrincipalPremise = 'cross_tenant' | 'same_tenant' | 'unstated'

/** The principal premise a route's confirmed persona pairing states (`null`: no route row states one). */
export function principalPremiseOf(pairing: PersonaPairing | null): PrincipalPremise {
  switch (pairing) {
    case 'cross_tenant':
      return 'cross_tenant'
    case 'same_tenant':
    case 'same_tenant_principals':
      return 'same_tenant'
    case 'distinct_principals':
    case 'any':
    case null:
      return 'unstated'
    default:
      return assertNever(pairing, 'PersonaPairing')
  }
}

/** One kernel confirmation of one round. */
export interface ConfirmedClaim {
  /** The universal candidate that settled it (a route name; never part of the identity). */
  readonly candidate: string
  readonly kernelOracle: string
  /** The kernel's claim mode (`null`: its receipt names none). */
  readonly mode: string | null
  /**
   * The probe the receipt cites. The host mints exchange ids per round, so claims compared ACROSS rounds must name it by
   * an id both rounds share.
   */
  readonly citedProbeId: string
  readonly premise: PrincipalPremise
}

type NonEmpty<T> = readonly [T, ...T[]]
const isNonEmpty = <T>(xs: readonly T[]): xs is NonEmpty<T> => xs.length > 0

/** Two confirmations of one probe whose premises cannot both hold. */
export interface PremiseConflict {
  readonly kind: 'conflict'
  readonly claims: readonly [ConfirmedClaim, ConfirmedClaim]
}

/** What one round's confirmations settle as: each distinct identity once, in menu order. */
export type RoundResolution =
  | { readonly kind: 'unconfirmed' }
  | { readonly kind: 'confirmed'; readonly distinct: NonEmpty<ConfirmedClaim> }
  | PremiseConflict

/** One identity both rounds confirmed, with each round's own confirmation of it. */
export interface ReproducedClaim {
  readonly round1: ConfirmedClaim
  readonly round2: ConfirmedClaim
}

/** What a two-round proof settles as (closed). */
export type ConfirmedSetResolution =
  | { readonly kind: 'confirmed'; readonly reproduced: NonEmpty<ReproducedClaim> }
  /** A round confirmed nothing, so there is no set to intersect. */
  | { readonly kind: 'unconfirmed'; readonly round: 1 | 2 }
  /** Both rounds confirmed, but no identity twice. */
  | {
      readonly kind: 'round2_divergence'
      readonly round1: NonEmpty<ConfirmedClaim>
      readonly round2: NonEmpty<ConfirmedClaim>
    }
  | PremiseConflict

/** The exact identity of a claim (JSON: no field value can spell another field's boundary). */
const identityOf = (c: ConfirmedClaim): string =>
  JSON.stringify([c.kernelOracle, c.mode, c.citedProbeId])

const contradicts = (a: ConfirmedClaim, b: ConfirmedClaim): boolean =>
  a.citedProbeId === b.citedProbeId &&
  a.premise !== 'unstated' &&
  b.premise !== 'unstated' &&
  a.premise !== b.premise

/**
 * One round's confirmations by exact identity, the first in menu order standing for its repeats. A repeat is the same
 * kernel verdict under another route, so only distinct identities can contradict each other.
 */
export function resolveRound(claims: readonly ConfirmedClaim[]): RoundResolution {
  const byIdentity = new Map<string, ConfirmedClaim>()
  for (const c of claims) if (!byIdentity.has(identityOf(c))) byIdentity.set(identityOf(c), c)
  const distinct = [...byIdentity.values()]
  if (!isNonEmpty(distinct)) return { kind: 'unconfirmed' }
  for (const [i, a] of distinct.entries()) {
    const b = distinct.slice(i + 1).find(other => contradicts(a, other))
    if (b !== undefined) return { kind: 'conflict', claims: [a, b] }
  }
  return { kind: 'confirmed', distinct }
}

/**
 * The confirmations a two-round proof keeps: every identity of `K1 ∩ K2`, in round 1's order. A conflict in either round
 * withholds the whole set, whether or not the other round repeats it.
 */
export function resolveConfirmedSet(
  round1: readonly ConfirmedClaim[],
  round2: readonly ConfirmedClaim[],
): ConfirmedSetResolution {
  const k1 = resolveRound(round1)
  const k2 = resolveRound(round2)
  if (k1.kind === 'conflict') return k1
  if (k2.kind === 'conflict') return k2
  if (k1.kind === 'unconfirmed') return { kind: 'unconfirmed', round: 1 }
  if (k2.kind === 'unconfirmed') return { kind: 'unconfirmed', round: 2 }
  const second = new Map(k2.distinct.map(c => [identityOf(c), c]))
  const reproduced = k1.distinct.flatMap((c): ReproducedClaim[] => {
    const again = second.get(identityOf(c))
    return again === undefined ? [] : [{ round1: c, round2: again }]
  })
  return isNonEmpty(reproduced)
    ? { kind: 'confirmed', reproduced }
    : { kind: 'round2_divergence', round1: k1.distinct, round2: k2.distinct }
}
