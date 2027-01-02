/** The raw facts `RunSurfaceLedger` records and the snapshot it returns: never a verdict, a rank or a rewritten key. */
import { assertNever } from '../../run-status.ts'
import type { DeclaredParam, ParamName } from '../../protocol/param-name-types.ts'
import { s0EpochOf, type S0Epoch } from '../ids/state-plane.ts'
import type {
  CredentialIssuance,
  RecordedCredentialIssuance,
} from '../http/credential-response-types.ts'
import type { RedirectTargetFact } from '../http/redirect-target-types.ts'
import type { CanonicalOrigin } from '../ports/floor-and-load.ts'
import type { NonceReflection } from './nonce-reflection.ts'
import type { ObligationOutcome } from '../ports/kovo-scan-runtime.ts'
import type {
  OperationIdentity,
  OperationSpelling,
  ScopedOperationKey,
} from './operation-identity.ts'

/**
 * How the run learned of an operation: the repo's spec, a spec served live, a browser frame, a source reading, or the sign-in
 * and token refresh requests the host itself made before the run, with where they were redirected (`auth_custody`).
 */
export type SurfaceDiscoverySource =
  | 'declared_spec'
  | 'served_spec'
  | 'wire_index'
  | 'source_attested'
  | 'auth_custody'

export interface SurfaceDiscovery extends OperationSpelling {
  readonly source: SurfaceDiscoverySource
}

/**
 * The universe a tapped hop reached: the live target or one lab fork of it. A fork names both what it alone holds
 * (`forkId`: every record created there) and the start it shares with its sibling forks (`baselineEpoch`), so each
 * comparison picks one: `answersByUniverse` or `answersByBaseline`.
 */
export type AttestedSightingUniverse =
  | { readonly kind: 'canonical' }
  | { readonly kind: 'fork'; readonly forkId: string; readonly baselineEpoch: S0Epoch }

/**
 * The state universe an answer was drawn from, or `unattested` (no tapped hop shows which, or the row predates the field).
 * An unattested answer is comparable with no other.
 */
export type SightingUniverse = AttestedSightingUniverse | { readonly kind: 'unattested' }

/** The universe a hop reached, off its host-stamped fork dial (none: the live target). */
export const sightingUniverseOf = (
  fork: { readonly forkId: string; readonly s0Epoch: string | null } | null | undefined,
): AttestedSightingUniverse =>
  fork
    ? { kind: 'fork', forkId: fork.forkId, baselineEpoch: s0EpochOf(fork.s0Epoch) }
    : { kind: 'canonical' }

/** What the host read off the full `Location` of a redirect to a route, which its template alone no longer tells. */
export type RedirectReading = Pick<
  Extract<RedirectTargetFact, { readonly kind: 'route' }>,
  'relation' | 'effect'
>

/**
 * What a `2xx` GraphQL answer with a non-empty `errors` still served (GraphQL spec §7.1). `refused`: no selected root field.
 * `partial`: some of them, or all with an error below one. `erroredFields`: the selected root fields it did not serve.
 */
export interface GraphqlErrorReading {
  readonly kind: 'refused' | 'partial'
  readonly erroredFields: readonly string[]
}

/**
 * What signed a request in, as the broker recorded it on the wire: `cookie_only` is what a browser attaches by itself, so
 * another site's page can send it too; `mixed`: a cookie and a credential header. `anonymous`: no credential of a persona.
 * `unattested`: no record says.
 */
export type RequestAuthCarrier = 'cookie_only' | 'non_cookie' | 'mixed' | 'anonymous' | 'unattested'

/**
 * What a signed-out request presented that an app could read as a key: the names (never a value) of its headers that are
 * neither transport, request shaping nor anti-forgery, and of its recorded credential parameters. A cookie the server
 * hands any visitor is none. `bare`: nothing. `carrierNames`: lowercased, sorted and distinct, never empty.
 */
export type AnonymousCarrierFootprint =
  | { readonly kind: 'bare' }
  | { readonly kind: 'presented'; readonly carrierNames: readonly string[] }

/** The carriers a footprint names (`[]`: a bare request). */
export function carrierNamesOf(f: AnonymousCarrierFootprint): readonly string[] {
  switch (f.kind) {
    case 'bare':
      return []
    case 'presented':
      return f.carrierNames
    default:
      return assertNever(f)
  }
}

/** Whether `a` presented only carriers `b` did too, and left at least one of them out. */
export function presentsFewerCarriers(
  a: AnonymousCarrierFootprint,
  b: AnonymousCarrierFootprint,
): boolean {
  const [mine, theirs] = [carrierNamesOf(a), new Set(carrierNamesOf(b))]
  return mine.length < theirs.size && mine.every(name => theirs.has(name))
}

/**
 * What an answer has to do with a credential, never a value of one. `issued`: the answers of its row handed one over
 * (`responseCredentialIssuance`). `issuing_exchange`: its request set a value that the later exchange `exchangeId` sent and
 * was answered with a credential (`credentialLinkReader`). `none`: neither, or no tapped hop shows it.
 */
export type CredentialBearing =
  | { readonly kind: 'none' }
  | { readonly kind: 'issued'; readonly carrier: RecordedCredentialIssuance }
  | { readonly kind: 'issuing_exchange'; readonly exchangeId: string }

export const NO_CREDENTIAL: CredentialBearing = Object.freeze({ kind: 'none' })

/** What an answer that issued `carrier` has to do with a credential. */
export const issuedCredentialOf = (carrier: CredentialIssuance): CredentialBearing =>
  carrier === 'none' ? NO_CREDENTIAL : { kind: 'issued', carrier }

/** `issuingExchangeId` sent a value that `writeExchangeId` had set, and was answered with a credential. */
export interface CredentialLink {
  readonly writeExchangeId: string
  readonly issuingExchangeId: string
}

/** What one answered request showed, bound to its host fact-log exchange. */
export interface SurfaceSighting {
  readonly exchangeId: string
  readonly universe: SightingUniverse
  /** The persona id the host sent it as (the roster's own id for an anonymous send). */
  readonly persona: string
  /** Host-attested: the persona is an `authenticated` roster persona (`false`: anonymous or not on the roster). */
  readonly authenticated: boolean
  readonly status: number
  /** The scrubbed route a `3xx` answer pointed at (`null`: no redirect, or no `Location`). */
  readonly locationTemplate: string | null
  /** The redirect handed over a query or fragment value (`RedirectTargetFact.carriesValue`); left out: none, or no tapped hop shows it. */
  readonly locationCarriesValue?: true | undefined
  /** Left out: no redirect to a route, no tapped hop shows it, or the row predates the field. */
  readonly redirectTarget?: RedirectReading | undefined
  readonly credentialBearing: CredentialBearing
  /** What signed the request in. Left out: `unattested`, or the row predates the field. */
  readonly requestAuth?: Exclude<RequestAuthCarrier, 'unattested'> | undefined
  /** What a signed-out request presented. Left out: the request was signed in, no record says, or the row predates the field. */
  readonly anonymousCarriers?: AnonymousCarrierFootprint | undefined
  /** Left out: no GraphQL answer with errors, no tapped hop shows it, or the row predates the field. */
  readonly graphqlErrors?: GraphqlErrorReading | undefined
  /**
   * The query or body parameters whose sent value was the id of an object the app had already served, sorted and distinct (names
   * only; `[]`: none, or no tapped hop shows the request).
   */
  readonly wireObservedServedIdParams: readonly string[]
  /**
   * The roster personas whose host canary the answer's full body showed the sender (`[]`: the host attests no owner of what
   * was served, which never means the sender owns it).
   */
  readonly attestedOwners: readonly string[]
  readonly workerId: string
  readonly roundId: string
}

/** One answered request on one operation. */
export interface SurfaceExchange extends OperationSpelling, SurfaceSighting {
  /** The concrete path it proves live (`null`: not a `2xx`, answered by a lab fork, or a host value was scrubbed). */
  readonly liveExemplar: string | null
}

/**
 * What a sealed round still says of its claims, by the names their capsules are sealed under. One on access control settles
 * all of it for the round's persona and carriers. `unnamed`: the host named none (a row saved before it did). `dropped`: the
 * review dropped the case, so the round settles nothing.
 */
export type SealedClaims =
  | { readonly kind: 'named' | 'dropped'; readonly claims: readonly string[] }
  | { readonly kind: 'unnamed' }

/** The claims the host sealed, whether or not they still stand (`[]`: it named none). */
export const claimNamesOf = (sealed: SealedClaims): readonly string[] =>
  sealed.kind === 'unnamed' ? [] : sealed.claims

/** A sealed case the policy review dropped: the one record of it, which the run's leads and operations both read. */
export interface DroppedProof {
  /** The exchange the case rested on: it names the proof. */
  readonly probeExchangeId: string
  /** The raw requests that changed the copy it ran on. */
  readonly changedBy: readonly string[]
  /** How the board says that it reopened a lead (`seq`: of the line it posts). */
  readonly announce: (line: string) => { readonly seq: number }
}

/**
 * How one prove round ended on its operation. `confirmed` carries the host receipt that proves it. `kernel_judged`: a kernel
 * ruled on the claim without confirming it (`open`: it left the claim open). `policy_sealed`: the wire left the policy open
 * and the host sealed the round's live effect for the policy review, which decides it. `host_unarmed`: no kernel judged it, because
 * the host could not arm or attest the round, it failed transiently, or a prerequisite was missing, so the operation stays
 * as unproved as it was.
 */
export type ProofSettlementState =
  | { readonly kind: 'confirmed'; readonly receiptId: string }
  | {
      readonly kind: 'kernel_judged'
      readonly outcome: 'enforced_control' | 'not_applicable' | 'open'
    }
  | {
      readonly kind: 'policy_sealed'
      readonly outcome: 'open'
      readonly sealed: SealedClaims
      /** The exchanges of each standing round on the row (an older row names none), by which a dropped case finds its own. */
      readonly rounds: readonly (readonly string[])[]
    }
  | {
      readonly kind: 'host_unarmed'
      readonly outcome: 'open' | 'blocked_missing_prereq' | 'transient_error'
    }

/** How a proof settled, without what a sealed one holds of its rounds. */
export type ShownSettlement =
  | Exclude<ProofSettlementState, { readonly kind: 'policy_sealed' }>
  | Pick<Extract<ProofSettlementState, { readonly kind: 'policy_sealed' }>, 'kind' | 'outcome'>

/** The obligation outcome a verdict stands for (an `open` one was judged and left open, or never judged). */
export const surfaceOutcomeOf = (v: ShownSettlement): ObligationOutcome =>
  v.kind === 'confirmed' ? 'confirmed' : v.outcome

/**
 * The parameters a prove round tested, read off the host's record of its requests (`probedInputOf`). `unattributed`: that
 * record names none, so the round may have tested a path segment, or one of several parameters.
 */
export type ProbedInput =
  | { readonly kind: 'params'; readonly params: readonly ParamName[] }
  | { readonly kind: 'unattributed' }

/** One settled kernel prove round on one operation, as the host classified its verdict. */
export interface SurfaceProve extends OperationSpelling {
  readonly oracle: string
  /** The prober: who sent the decisive probe. */
  readonly persona: string
  /**
   * The other personas the host recorded as owners of the round's object (`[]`: it attested none). Never the script's
   * word, and no proof that the probe selected their object: it settles nothing.
   */
  readonly attestedOwners: readonly string[]
  /** What the decisive probe presented signed out (`SurfaceSighting.anonymousCarriers`): the round settles access with those alone. */
  readonly anonymousCarriers?: AnonymousCarrierFootprint | undefined
  /** `SurfaceSighting.wireObservedServedIdParams` of the decisive probe: the round settles that set alone. */
  readonly wireObservedServedIdParams: readonly string[]
  readonly verdict: ProofSettlementState
  readonly reasonCode: string | null
  /** A browser round's host fact beside its code; left out, it is `unattested`, which settles nothing. */
  readonly nonceReflection?: NonceReflection | undefined
  /** Left out, it is `unattributed`, which proves no named parameter. A name may be data: only a declared one is shown or saved. */
  readonly probedInput?: ProbedInput | undefined
}

/**
 * When a fact was observed: in this session (`live`), in an earlier session of the same run (`resumed`), or by another run
 * whose checkpoint this one started from (`prior_run`: never one of this run's own answers or verdicts).
 */
export type SurfacePhase = 'live' | 'resumed' | 'prior_run'

/** Whether this run saw it, in this session or an earlier one of it (a prior run reports its own). */
export const isOwnFact = ({ phase }: { readonly phase: SurfacePhase }): boolean =>
  phase !== 'prior_run'

/**
 * Where a mount path was seen: the base path a served spec declares, the path the root `GET /` redirected to, or an
 * attested auth pathname. Recorded beside the operations; no operation is ever re-keyed under one.
 */
export type ObservedMountKind = 'served_spec' | 'root_redirect' | 'auth_path'

/** One mount sighting as its producer reports it. */
export interface MountObservation {
  readonly kind: ObservedMountKind
  readonly origin: string
  readonly path: string
}

/** One recorded mount sighting; `path` is the observed pathname (query and fragment dropped). */
export interface ObservedMountFact {
  readonly kind: ObservedMountKind
  readonly origin: CanonicalOrigin
  readonly path: string
}

/**
 * The literal query a request sent to a REST write that its operation's key leaves out, because nothing had declared it
 * (`undeclaredActionOf`). The ledger reads it off the request itself, never off a producer's word. Left out: it sent none,
 * or the row predates the field.
 */
interface SentAction {
  readonly undeclaredAction?: string | undefined
}

/**
 * One distinct `(universe, persona, request credential carrier, signed-out carriers, status, redirect target, undeclared
 * action, served-id parameters, attested owners)` answer and the first exchange that showed it.
 */
export interface SurfaceAnswer extends SurfaceSighting, SentAction {
  readonly phase: SurfacePhase
}

/** Whether an answer served the operation: a `2xx`, unless its GraphQL body holds errors and no field it was asked for. */
export const isServedAnswer = (a: Pick<SurfaceSighting, 'status' | 'graphqlErrors'>): boolean =>
  a.status >= 200 && a.status < 300 && a.graphqlErrors?.kind !== 'refused'

/** One distinct prove verdict and how many rounds ended on it. */
export interface SurfaceProof extends Omit<SurfaceProve, keyof OperationSpelling>, SentAction {
  readonly phase: SurfacePhase
  readonly attempts: number
}

/** One request parameter a spec declares on an operation: its name and where it rides (`path`, `query`, `body`, ...). */
export interface DeclaredParamSlot {
  readonly name: string
  readonly location: string
}

/** A parameter requests sent an operation. */
export interface SentParam extends ParamName {
  /** Some request that sent it, outside a prove round, was answered `2xx` / `3xx`; a refused one says nothing of its input. */
  readonly explored: boolean
}

/** The parameter names the run holds on one operation, each list in first-seen order. */
export interface OperationParams {
  /** What a GraphQL schema or a page's form declares there; a spec's parameters are `paramSlots`. */
  readonly declaredParams: readonly DeclaredParam[]
  /** What requests sent there. A name may be data, so it is only ever subtracted: never shown to a worker or saved as sent. */
  readonly sentParams: readonly SentParam[]
  /** Requests there whose names the host could not all read. */
  readonly unreadRequests: number
  /**
   * How many undeclared sent inputs no verdict had tested when an earlier session's checkpoint dropped their names (a name may
   * be data). `sentParams` holds this session's alone, so one sent again counts in both: the work stays owed, never closed.
   */
  readonly undeclaredSentCount: number
}

/** {@link OperationParams} while the ledger grows it, one name per plane and spelling. */
export interface ParamEntry {
  readonly declared: Map<string, DeclaredParam>
  readonly sent: Map<string, SentParam>
  unreadRequests: number
  undeclaredSentCount: number
}

/** One operation with everything recorded about it, each list in first-seen order. */
export interface SurfaceOperationRecord extends OperationParams {
  readonly identity: OperationIdentity
  readonly sources: readonly SurfaceDiscoverySource[]
  /** The host read the operation's words in the source file a registration anchored it at (never the worker's word). */
  readonly spelledInSource: boolean
  /** Every `path:line` (repo-relative) a source route was registered at: the host saw the line exists. First-seen order. */
  readonly handlers: readonly string[]
  /** What workers wrote on the route's guards at those registrations, first-seen order (`[]`: nothing). */
  readonly guardNotes: readonly string[]
  readonly answers: readonly SurfaceAnswer[]
  readonly proofs: readonly SurfaceProof[]
  /**
   * The distinct request parameters every spec that names it declares, first-seen order (`[]`: no spec declares one). This
   * session's only: a resumed run reads its specs again.
   */
  readonly paramSlots: readonly DeclaredParamSlot[]
  /** The first concrete path this run saw answer `2xx`, including the transport of a placed GraphQL operation. */
  readonly liveExemplar: string | null
  /**
   * The operation's `2xx` paths, on the target or a lab fork, as evidence of a numeric mount (`numericSlotPathOf`): one per
   * number, and no more than the two that already prove it a record id. Read by mount inference alone, never exported.
   */
  readonly mountPaths: readonly string[]
}

export type SurfaceRejection =
  | 'invalid_origin'
  | 'invalid_operation'
  | 'invalid_mount_path'
  | 'unbound_exchange'

type SurfaceRefusal = { readonly kind: 'rejected'; readonly reason: SurfaceRejection }

export type SurfaceRecordResult =
  | { readonly kind: 'recorded'; readonly key: ScopedOperationKey }
  | SurfaceRefusal

export type SurfaceExchangeResult =
  | {
      readonly kind: 'recorded'
      readonly key: ScopedOperationKey
      /** No earlier exchange of this run showed this answer on the operation. */
      readonly fresh: boolean
    }
  | SurfaceRefusal

export type MountRecordResult =
  | { readonly kind: 'recorded'; readonly fact: ObservedMountFact }
  | SurfaceRefusal

export interface RunSurfaceSnapshot {
  readonly operations: readonly SurfaceOperationRecord[]
  readonly mounts: readonly ObservedMountFact[]
  /** Distinct operations a spec names, the repo's or a served one (`0`: the run has seen no spec operation). */
  readonly declaredSpecOps: number
  /**
   * Repo-relative files that sit in the directory of a route's handler file and hold no registered route themselves,
   * sorted. Raw directory entries, whatever they contain; this session's registrations only.
   */
  readonly unanchoredSiblingFiles: readonly string[]
  /** Observations refused, per reason: an empty ledger with rejections is not an empty surface. */
  readonly rejected: Readonly<Record<SurfaceRejection, number>>
}
