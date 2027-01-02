/**
 * The non-codec Kernel-Input Snapshot: a rejected proof round that left no replayable kernel input. It seals the round's
 * recorded wire facts under the route's oracle name and the reject code, tagged with why no input exists
 * ({@link NonCodecCustody}). `evaluateSnapshot` answers `null` for it and `check-kis-flips` counts each custody apart, so
 * neither can read as a kernel veto shift.
 *
 * One constructor for both directions: the reader rebuilds a persisted row through the capture's own `sealRound`, so a
 * row in any other shape (a confirmation, a kernel body beside the tag, an uncited probe) is refused, never coerced.
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import type { ProtocolStateOracleId } from '../../kernel/oracles/protocol-state-helpers.ts'
import type { SealedDeliveryFact } from '../../core/ports/sealed-effect-witness.ts'
import type { CapsuleCustody } from '../coding-prove/prove-prior-run-custody.ts'
import type { ScopedCrossCandidateVeto } from '../coding-prove/scoped-candidate-veto.ts'
import { PREFIXED_ORACLE_IDS } from '../leads/reject-lattice.ts'
import { capturedCustodyOf, decodeCustodyPlane } from './kernel-input-custody-codec.ts'
import { isRec, isStr } from './kis-capsule-arms.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisClaims,
  KisFact,
  KisSnapshotEnvelope,
  KisReadbackCaptureMeta,
} from './kernel-input-snapshot.ts'
import {
  jarTakeoverListOf,
  withJarTakeovers,
  type KisJarTakeoverPlane,
} from './kis-takeover-db-codecs.ts'
import {
  decodeKisSealedClaims,
  withSealedClaims,
  type KisSealedClaimsPlane,
} from './kis-sealed-claims-codec.ts'
import {
  decodeKisUnfetchedListing,
  withUnfetchedListing,
  type KisUnfetchedListingPlane,
} from './kis-unfetched-listing-codec.ts'
import {
  decodeKisCrossSiteRedirect,
  withCrossSiteRedirect,
  type KisCrossSiteRedirectPlane,
} from './kis-cross-site-redirect-codec.ts'
import {
  withZeroMutationPosts,
  zeroMutationPostListOf,
  type KisZeroMutationPostPlane,
} from './kis-zero-mutation-post-codec.ts'

/**
 * Why a rejected round has no replayable kernel input:
 *   - `host_gap`: the HOST rejected it before any kernel oracle ran (an unarmed write, a missing arm);
 *   - `kernel_direct`: a kernel oracle with no capsule codec judged it;
 *   - `kernel_capsule_lost`: a kernel oracle judged it, but the store kept no capsule of that evaluation (over the capsule
 *     cap, clipped by the run's storage ceiling, or a failed write).
 */
export type NonCodecCustody = 'host_gap' | 'kernel_direct' | 'kernel_capsule_lost'
const isNonCodecCustody = (v: unknown): v is NonCodecCustody =>
  v === 'host_gap' || v === 'kernel_direct' || v === 'kernel_capsule_lost'

/** A protocol-state sub-oracle; the family's own name states none of them. */
type ProtocolStateSub = Exclude<ProtocolStateOracleId, 'protocol_state'>

/**
 * What a sealed round claims. The capsule's `oracle` is its one persisted spelling ({@link sealedOracleOf}):
 *   - `route`: the name the route's own kernel capsules are sealed under;
 *   - `protocol_state`: one sub-oracle of that family. They share a route and are still separate defects, so a round of
 *     one neither duplicates nor refutes a round of another;
 *   - `protocol_state_unresolved`: the family alone. The round named no sub-oracle, or its row was persisted before
 *     sub-oracles were sealed. It is a claim of its own and never speaks for a named sub-oracle.
 */
export type NonCodecClaim =
  | { readonly kind: 'route'; readonly sealedAs: string }
  | { readonly kind: 'protocol_state'; readonly sub: ProtocolStateSub }
  | { readonly kind: 'protocol_state_unresolved' }

const PROTOCOL_STATE_FAMILY = 'protocol_state' satisfies ProtocolStateOracleId

/** The `oracle` a claim is sealed under; {@link nonCodecClaimOf} reads it back. */
export function sealedOracleOf(claim: NonCodecClaim): string {
  switch (claim.kind) {
    case 'route':
      return claim.sealedAs
    case 'protocol_state':
      return claim.sub
    case 'protocol_state_unresolved':
      return PROTOCOL_STATE_FAMILY
    default:
      return assertNever(claim, 'NonCodecClaim')
  }
}

/** The claim a persisted oracle identity states: a causal capsule's family and a sealed sub-oracle of one name are one. */
export function nonCodecClaimOf(oracle: string): NonCodecClaim {
  const id = PREFIXED_ORACLE_IDS.find(known => known === oracle)
  if (id === undefined) return { kind: 'route', sealedAs: oracle }
  return id === PROTOCOL_STATE_FAMILY
    ? { kind: 'protocol_state_unresolved' }
    : { kind: 'protocol_state', sub: id }
}

export { claimHeldBy } from './kis-oracle-claim.ts'

/** Whether a kernel oracle judged a sealed round, and what the capsule kept of that evaluation. */
export type KernelJudgment =
  | 'judged_replayable'
  | 'judged_direct'
  | 'judged_capsule_lost'
  | 'unjudged_host_gap'

/** The one reading of a capsule's custody tag: an absent tag is a replayable kernel input, never "no judgment". */
export function kernelJudgmentOf(s: KernelInputSnapshotV1): KernelJudgment {
  const { custody } = s
  switch (custody) {
    case undefined:
      return 'judged_replayable'
    case 'kernel_direct':
      return 'judged_direct'
    case 'kernel_capsule_lost':
      return 'judged_capsule_lost'
    case 'host_gap':
      return 'unjudged_host_gap'
    default:
      return assertNever(custody, 'NonCodecCustody')
  }
}

/** A rejected round with no replayable input: never confirmed, never replayed, never carrying a kernel input. */
export interface KisHostGapSnapshotV1 extends KisSnapshotEnvelope {
  readonly custody: NonCodecCustody
  readonly outcome: 'rejected'
  readonly reasonCode: string
  readonly headerContract?: never
  readonly causal?: never
  readonly scenario?: never
}

/** What the host holds of a rejected round that left no kernel capsule. */
export interface HostGapRound {
  /** The round's claim as it is sealed (`sealedOracleOf`). */
  readonly oracle: string
  /** The reject code of the host (`causal_write_unarmed`, ...) or of the kernel that judged it. */
  readonly reasonCode: string
  readonly reason: string
  readonly missingFact: string | null
  /** The round's recorded exchanges in host order; `claims.probe` cites one of them. */
  readonly facts: readonly KisFact[]
  readonly claims: KisClaims
  readonly canaries: readonly KisCanary[]
}

/** A rejected round as the host closes it, with the run's custody and the claims whose policy its wire left open. */
export interface RejectedRoundGap extends HostGapRound {
  /** Sealed name of every claim no kernel can settle (`effect_policy_open`): `oracle` itself, other candidates, or none. */
  readonly openClaims: readonly string[]
  /**
   * `folds_into_open_claim`: the round's own rejection only says that one AuthZ attempt fell short beside a sibling AuthZ
   * claim the review admits, so where no kernel judged the round, that claim's capsule stands for both.
   */
  readonly rejection: 'own_capsule' | 'folds_into_open_claim'
  /** The wire facts that dropped a claim its candidate had left open, one per dropped claim. */
  readonly scopedVetoes: readonly ScopedCrossCandidateVeto[]
  readonly custody: CapsuleCustody &
    KisJarTakeoverPlane &
    KisZeroMutationPostPlane &
    KisUnfetchedListingPlane &
    KisCrossSiteRedirectPlane
  /** The mails and webhooks its probe alone caused; persisted beside the capsule, never in it. */
  readonly deliveries: readonly SealedDeliveryFact[]
}

/** What the capture of a non-codec round may seal beside it. */
type NonCodecCaptureMeta = KisReadbackCaptureMeta & KisCrossSiteRedirectPlane

/** A round the host rejected before any kernel oracle ran; only such a one may seal several claims. */
export const captureHostGapSnapshot = (
  round: HostGapRound,
  meta: NonCodecCaptureMeta & KisSealedClaimsPlane = {},
): KisHostGapSnapshotV1 => withSealedClaims(sealWithPlanes('host_gap', round, meta), meta)

/** A round a codec-less kernel oracle judged and rejected. */
export const captureKernelDirectSnapshot = (
  round: HostGapRound,
  meta: NonCodecCaptureMeta = {},
): KisHostGapSnapshotV1 => sealWithPlanes('kernel_direct', round, meta)

/** A round a kernel oracle judged and rejected, whose own capsule the store did not keep. */
export const captureKernelCapsuleLostSnapshot = (
  round: HostGapRound,
  meta: NonCodecCaptureMeta = {},
): KisHostGapSnapshotV1 => sealWithPlanes('kernel_capsule_lost', round, meta)

/** One non-codec round under every plane its host attested. */
function sealWithPlanes(
  custody: NonCodecCustody,
  round: HostGapRound,
  meta: NonCodecCaptureMeta,
): KisHostGapSnapshotV1 {
  const sealed = sealRound(custody, round, meta, capturedCustodyOf(meta))
  const read = withZeroMutationPosts(withJarTakeovers(sealed, meta), meta)
  return withCrossSiteRedirect(withUnfetchedListing(read, meta), meta)
}

function sealRound(
  custody: NonCodecCustody,
  round: HostGapRound,
  meta: Pick<KisReadbackCaptureMeta, 'opId' | 'failedStage' | 'personas'>,
  plane: Pick<
    KisSnapshotEnvelope,
    | 'runGrantCustody'
    | 'jarTakeovers'
    | 'zeroMutationPostReads'
    | 'unfetchedListing'
    | 'crossSiteRedirect'
    | 'sealedClaims'
  >,
): KisHostGapSnapshotV1 {
  const { oracle, reasonCode, reason, missingFact, facts, claims, canaries } = round
  return {
    schemaVersion: 1,
    custody,
    oracle,
    opId: meta.opId ?? null,
    outcome: 'rejected',
    reasonCode,
    failedStage: meta.failedStage ?? null,
    facts,
    personas: [...(meta.personas ?? [])],
    claims,
    canaries,
    policyPremise: null,
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason, missingFact },
    ...plane,
  }
}

const isText = (v: unknown): v is string => isStr(v) && v !== ''
const isNullableText = (v: unknown): v is string | null => v === null || isStr(v)

const isClaims = (v: unknown): v is KisClaims =>
  isRec(v) &&
  isText(v.probe) &&
  Array.isArray(v.anonControls) &&
  Array.isArray(v.controls) &&
  (v.transcript === null || Array.isArray(v.transcript))

/** A persisted non-codec row back as its capsule; `null` unless it is exactly what the constructor writes. */
export function parseHostGapCapsule(
  v: Readonly<Record<string, unknown>>,
): KisHostGapSnapshotV1 | null {
  const { custody, oracle, opId, reasonCode, failedStage } = v
  const { facts, personas, claims, canaries, verdict } = v
  if (!isNonCodecCustody(custody)) return null
  if (!isText(oracle) || !isText(reasonCode)) return null
  if (!isNullableText(opId) || !isNullableText(failedStage)) return null
  if (!isRec(verdict) || typeof verdict.reason !== 'string') return null
  const { reason, missingFact } = verdict
  if (!isNullableText(missingFact)) return null
  if (!Array.isArray(facts) || !Array.isArray(personas) || !Array.isArray(canaries)) return null
  if (!isClaims(claims) || !facts.some(f => isRec(f) && f.exchangeId === claims.probe)) return null
  const held = decodeCustodyPlane(v)
  if (held.kind === 'malformed') return null
  // By shape here; the capsule reader resolves the cited exchanges once every fact passed its gate.
  const takeovers = jarTakeoverListOf(v.jarTakeovers)
  if (takeovers.kind === 'malformed') return null
  const postReads = zeroMutationPostListOf(v.zeroMutationPostReads)
  if (postReads.kind === 'malformed') return null
  const unfetched = decodeKisUnfetchedListing({ claims, unfetchedListing: v.unfetchedListing })
  if (unfetched.kind === 'malformed') return null
  const { crossSiteRedirect } = v
  const redirect = decodeKisCrossSiteRedirect({
    oracle,
    reasonCode,
    claims,
    facts,
    crossSiteRedirect,
  })
  if (redirect.kind === 'malformed') return null
  const sealed = decodeKisSealedClaims({ oracle, reasonCode, sealedClaims: v.sealedClaims })
  if (sealed.kind === 'malformed' || (sealed.kind === 'recorded' && custody !== 'host_gap'))
    return null
  const gap = sealRound(
    custody,
    { oracle, reasonCode, reason, missingFact, facts, claims, canaries },
    { opId, failedStage, personas },
    {
      ...(held.kind === 'recorded' ? { runGrantCustody: held.plane } : {}),
      ...(takeovers.kind === 'recorded' ? { jarTakeovers: takeovers.facts } : {}),
      ...(postReads.kind === 'recorded' ? { zeroMutationPostReads: postReads.reads } : {}),
      ...(unfetched.kind === 'recorded' ? { unfetchedListing: unfetched.listing } : {}),
      ...(redirect.kind === 'recorded' ? { crossSiteRedirect: redirect.redirect } : {}),
      ...(sealed.kind === 'recorded' ? { sealedClaims: sealed.claims } : {}),
    },
  )
  return isDeepStrictEqual(gap, v) ? gap : null
}
