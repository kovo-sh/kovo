/**
 * PGI Wave 0 (M3: bedrock B3 + B4): the default-deny causal authority edge (pure k2 leaf, fail closed).
 *
 * A probe proves a broken access boundary only when no non-prober exchange of the run could have granted the prober
 * access. A sibling worker's owner, a third tenant (`outsider`) or an unauthenticated jar (`null`) grantor may grant it,
 * by any HTTP method (a state-changing `GET` accepts an invite as surely as a `POST` adds a member). So every run-wide
 * non-prober candidate exchange vetoes by default (`authority_undischarged_exchange`), and only wire-verifiable
 * discharges clear it:
 *
 *   - `sent_after_probe`: the sealed view orders the probe strictly before the candidate (`probe.done < W.sent` on the
 *     one run axis). An unstamped, straddling or mixed-epoch pair is never `before`, so it stays pre-probe.
 *   - `clean_refusal`: the sealer judged the candidate a clean wire refusal (`support/clean-wire-refusal.ts`): no
 *     committed effect.
 *   - `pre_write_ablation` (`anchor < R < W`): a prober replay `R` of the probe's exact request was served the principal_b
 *     canary on a whole body after the anchor completed and before `W` was sent. "Exact" means a sealed `view.bind` on
 *     origin, object, operation and request plane (never a raw method or route compare), the same held values and
 *     readings, and the same `pre_run_vault` credential custody. Access already existed, so `W` did not grant it.
 *   - `inert_safe_read` (in-window only, PGI W1.5 b1.1): the composer judged the candidate a whole `2xx` `GET` /
 *     `HEAD` read with no state-change signal (see {@link ReadSafety}). It still answers the wire rules below (blind
 *     plane, named identity, minted value).
 *   - `probe_replay_sessionless` (in-window only, PGI W1.6 widened by W1.7): the composer judged the candidate
 *     `sessionless_cookieless` (see {@link ReadSafety}), its actor is the credential-less jar, and its request replays
 *     the probe's own values (`held` and `readings` each a subset of the probe's): an anonymous replay of the probe's
 *     request that presented nothing the probe did not and set no cookie. It still answers the `inert_safe_read` wire rules.
 *   - `refused_sessionless_read` (in-window only, W1.7): a credential-less read the composer judged a clean
 *     `client_rejection` (see {@link ReadSafety}; never a widened `clean_refusal`). Same wire rules.
 *   - `refused_outsider_read` (in-window only, W1.8 b): the same refused safe read by a third tenant (`outsider`) that
 *     set no cookie. Same wire rules, `authority_outsider_linked` included.
 *   - `prior_round_setup_twin` (pre-anchor only, W1.7, before the debt filter): a `2xx` by the anchor's own owner persona
 *     that `view.bind`s the anchor on origin, operation and request plane, has the anchor's exact request target slots,
 *     and whose readable request differs from the anchor's only in host-minted values plus (W1.8 c) at most one
 *     high-entropy host-format canary (an earlier round's own canary need not sit in this run's mint ledger): an
 *     earlier round's copy of the settling setup grants nothing the anchor does not. Same wire rules.
 *   - `residual_heuristic_debt` (pre-anchor only; see the debt note below).
 *
 * Exactly these. There is no post-grant denial discharge (`G < C < P`: a control refused after a grant and before the
 * probe is unsound under async `202`s, read replicas, cache lag, pending invites and CSRF `403`s), and no off-wire
 * create discharge (`closed_fresh_birth` / `attested_fresh_entity_create`: a create is indistinguishable on the wire
 * from an org-wide add or a global policy write). {@link AuthorityDischarge} is closed and
 * `_NO_OFF_WIRE_DISCHARGE` fails `tsc` if either kind is ever added.
 *
 * Residual Heuristic (Debt): `ResidualGrantFilter` carries the legacy word-based `isEffectiveGrant` verdict that the
 * adapter computes. It only ever reaches a candidate the view surely orders before the anchor was sent, never one inside
 * `[anchor, probe]` and never an unstamped prior-run candidate (`timeline: 'unstamped_prior_run'`: recorded outside the
 * proof round is not ordered before the anchor), and it never clears an effective grant. It lets an earlier round's non-grant entity edit
 * (`PUT /timesheet/12`, `POST /loans`) stay clear of a later round under default-deny. The wire still vetoes a cleared
 * pre-anchor candidate when any of these holds:
 *   - its plane is blind (`authority_blind_plane`);
 *   - its request names an attested prober identity (`authority_prober_identity_named`);
 *   - the probe redeems a value it minted, or (W1.7 alias first sight) a non-owner candidate first issued a probe target
 *     id its request never sent (`authority_minted_value_redeemed`);
 *   - (W1.7) a third-tenant candidate is tied to the prober side (`authority_outsider_linked`, see `outsiderLink`).
 * Deletion trigger: host clean-state / per-round isolated target state, or a pre-write ablation witness that covers
 * multi-round edits.
 *
 * Per-persona `ProberIdentityAttestation`: the exact identity values the host attested for the probe's own persona
 * (user id, login, email, the tenant / workspace ids it holds). An owner directory read that lists them never strips
 * them, because the attestation has no relation to any read. A missing attestation, one for another persona, or an
 * empty one fails closed (`authority_prober_identity_unattested`), because the anchor, pre-anchor and link rules all
 * read identities. An attested identity in the anchor's request or response vetoes
 * (`authority_prober_identity_in_anchor`: the object was created for or with the prober). `handle_squat` skips this
 * rule, since a squatted handle is a prober-held value the principal_b anchor names by construction.
 *
 * First-sighting provenance (replaces the `idSeg >= 16` length rule and REST collection-namespace scoping): a value
 * the probe presents that a pre-anchor candidate's response issued counts as minted by that candidate, unless a
 * different sealed exchange's whole response issued it first, surely before the candidate was sent. That exchange can
 * be the anchor, an owner create or any earlier issuer. Only a response is a sighting. A request may send a guessed
 * value before it exists. The probe's bound target ids (`probedObjectIds`) are the claimed contract violation, not a relay, so they
 * are never a redemption.
 *
 * B4 H2 (`authority_unattested_link`, `cross_tenant` only): no runner attests fresh tenants yet
 * (`FRESH_TENANTS_UNATTESTED`), so the scope has no attestation field and the rule cannot be turned off. Nothing on
 * the wire rules out a pre-run cross-tenant link (a shared default workspace, or a residual earlier-round grant) when
 * either of these holds:
 *   - an owner candidate that may have taken effect and is not surely after the probe carries an attested prober
 *     identity in a readable request or response (an owner directory read is link evidence, never an exoneration);
 *   - a non-refused, non-probe prober hop was volunteered a value (one its own request did not send) that the anchor
 *     (either plane) or such an owner candidate's request also carries. A hop surely after the probe is no exception
 *     (except for a bound probe target id the probe's own request held). A re-read of the claimed leak
 *     (`sameClaimedLeak`) is no link, and only values passing the Residual Heuristic (Debt) `isWireIdentityValue` floor
 *     count (deletion trigger: `FRESH_TENANTS_UNATTESTED` retirement).
 * `same_tenant` peers share their tenant's data by construction, and `handle_squat` relates no tenants, so neither
 * runs H2.
 *
 * Value exemptions are host provenance only, never a value's shape, length or a wordlist (the tagged exceptions are the
 * H2 reading 2 debt floor above, the `authority_outsider_linked` readings, which skip a 1-3 digit decimal and (W1.9) a
 * non-identity token (no digit, no `@`, under 16 characters) on a veto that exists only beside the existing rules (W1.7
 * issue reading, W1.8 b request reading), and the W1.8 c setup twin's / W1.9 in-run seed's high-entropy host-format
 * canary, `isHighEntropyTenancyCanary`):
 *   - in-run seeds (W1.9 `inRunOf`, shared by every exemption and both link readings): the host mint ledger (this run's
 *     `victim_seed` / `attacker_mutation` draws only), plus a high-entropy host-format canary the anchor or an owner
 *     candidate's request held before any response surely issued it (an earlier round's owner-planted seed);
 *   - the probe's bound target ids (H2 reading 2: only a volunteered value of a hop surely after the probe that the
 *     probe's own request held; never a value the anchor or an owner candidate carries);
 *   - the shared tenant handle (`same_tenant`).
 * Identity matching folds NFKC, case and decimal zero-padding, so it can only over-match. Over-matching only adds
 * vetoes.
 *
 * PGI W1.5 (b1) additions:
 *   - `authority_prober_self_grant`: a prober hop that may have taken effect and is a bare object action `GET` or an
 *     effective grant (`GET /docs/9/setpublic`) vetoes unless the view surely orders it after the probe: the prober
 *     may have opened the boundary itself. A pre-anchor candidate of either shape is an `effective_grant`.
 *   - minted-value provenance: a candidate mints `v` only when its request never sent `v`, and a value the probe
 *     presents at request slot `(plane, key)` exactly where the anchor's own request held it (a path segment index or
 *     a query parameter name) is never a redemption (never a header / body value, never an anchor-issued-only value).
 *   - `unauthenticated` scope: an anonymous probe has no persona, so identity rules and H2 are vacuous; its prober
 *     actor is the credential-less jar, and the candidate loop stays fully active.
 *
 * Order is read only from the sealed `EvidenceView` (`ObligationView`): `view.order(a, b) === 'before'`. The leaf never
 * sees `seq` or host stamps, and an id the view never sealed is `unordered` (fail closed). Imports only
 * `shared/brands.ts`, the obligation port, `./grant-window.ts` types, the pure `support/value-provenance.ts` canary floor
 * and the link readings (`./authority-edge-links.ts`, W1.8 split), so it adds no member to the kernel file SCC.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { ObligationOrder, ObligationView } from '../primitives/obligation-types.ts'
import { isHighEntropyTenancyCanary } from '../support/value-provenance.ts'
import {
  candidatesOf,
  foldIdentity,
  inRunOf,
  outsiderLink,
  redeemPlane,
  relayPlane,
  unattestedLink,
  unionPlane,
} from './authority-edge-links.ts'
import type { GrantHopSent } from './grant-window.ts'

/** Which isolation boundary the probe claims (the Wave 1 composer passes its `IsolationScope` through). */
export type IsolationScope =
  | { readonly kind: 'cross_tenant' }
  | {
      readonly kind: 'same_tenant'
      /** The tenant handle both principals legitimately hold (the only value the scope exempts). */
      readonly sharedTenantHandle: string
    }
  | { readonly kind: 'handle_squat' }
  /**
   * PGI W1.5 (b1.4): the probe rode no credential (`probe.isAnonymous`). Identity rules and B4 H2 are vacuous (no
   * persona to attest or link), while the default-deny candidate loop and the bearer handle cone stay active.
   */
  | { readonly kind: 'unauthenticated' }

/** The host's per-persona identity attestation for the probe's principal (never a run-wide unattributed digest). */
export type ProberIdentityAttestation =
  | {
      readonly kind: 'attested'
      readonly persona: string
      /** Exact identity values the host attested for `persona` (user id, login, email, held tenant / workspace ids). */
      readonly identities: ReadonlySet<string>
    }
  | { readonly kind: 'unattested'; readonly persona: string }

/** A non-prober candidate's requester: the principal_b tenant's principal, a third tenant's, or no credential at all. */
export type AuthorityActor =
  | { readonly grantor: 'owner' | 'outsider'; readonly persona: string }
  | { readonly grantor: 'null' }

/** The sealer's `isCleanWireRefusal` judgment; anything else may have taken effect (fail closed). */
export type AuthorityRefusal = 'clean_refusal' | 'may_have_taken_effect'

/**
 * Residual Heuristic (Debt): the legacy word-based `isEffectiveGrant` verdict on the candidate (computed by the adapter,
 * never in this leaf). Read only for a candidate the view surely orders before the anchor (never an unstamped prior-run
 * one); deletion trigger in the module header.
 */
export type ResidualGrantFilter = {
  readonly kind: 'residual_heuristic_debt'
  readonly isEffectiveGrant: 'effective_grant' | 'non_grant'
}

/**
 * PGI W1.5 (b1.1): the composer's wire judgment that an in-window candidate could not have changed state. It is
 * `inert_safe_read` only when ALL hold: `GET` / `HEAD`, a read operation, no method override, a `2xx` (never `3xx`) on a
 * complete envelope, no `Set-Cookie`, no minted custody cookie transition, no `Location` / `Refresh`, an empty request
 * body, not a bare object action `GET`, and either not an effective grant or (W1.8 b) an inert read of one grant object
 * record (the host adapter's `inertGrantObjectRead` read: `GET /api/roles/1`).
 *
 * Otherwise a credentialed request for which every `inert_safe_read` request fact holds, whose response set no cookie and
 * is a clean complete `client_rejection`, and that is neither a bare object action `GET` nor an effective grant is a
 * `refused_outsider_read` (W1.8 b; the edge discharges it only for a third-tenant actor).
 *
 * Otherwise, for a sessionless request (anonymous, no auth header, no wire credential atom) whose response set no cookie
 * (no `Set-Cookie`, no minted custody cookie transition) and that is neither a bare object action `GET` nor an effective
 * grant (PGI W1.7):
 *   - `refused_sessionless_read`: every `inert_safe_read` request fact holds and the response is a clean complete
 *     `client_rejection` (`isCleanWireRefusal`);
 *   - `sessionless_cookieless` (any method or status): discharges only as `probe_replay_sessionless` (the request must
 *     replay the probe's own values).
 * Anything else `may_change_state` (fail closed).
 */
export type ReadSafety =
  | { readonly kind: 'inert_safe_read' }
  | { readonly kind: 'refused_sessionless_read' }
  | { readonly kind: 'refused_outsider_read' }
  | { readonly kind: 'sessionless_cookieless' }
  | { readonly kind: 'may_change_state' }

/**
 * Request target slot readings, keyed by `(plane, key)`: `path` (index = path segment, each slot its verbatim and
 * percent-decoded readings) and `query` (parameter name to its decoded values). Both are empty when the request side is
 * not whole. Exemption polarity only: a slot is credited only when it was read exactly. Never a header or body slot.
 */
export interface RequestPathSlots {
  readonly path: readonly ReadonlySet<string>[]
  readonly query: ReadonlyMap<string, ReadonlySet<string>>
}

/** One run-wide non-prober exchange (`priorRunGrants`, unfiltered by worker, origin or round). */
export interface AuthorityCandidate {
  /** The sealed exchange id (`view.ref`). */
  readonly id: string
  /** Wire method (citation text only: every method is a candidate). */
  readonly method: string
  readonly actor: AuthorityActor
  readonly refusal: AuthorityRefusal
  /** What the request sent (the requester's host-injected credential excluded); `blind` fails closed. */
  readonly sent: GrantHopSent
  /** Decoded values the response issued; `null` when cut or unobservable. */
  readonly issued: ReadonlySet<string> | null
  readonly residualGrantFilter: ResidualGrantFilter
  readonly readSafety: ReadSafety
  /** W1.7: the request target slots (the `authority_outsider_linked` probe path index exemption). */
  readonly requestPath: RequestPathSlots
  /** W1.7: `served` = a `2xx` on a complete envelope (`prior_round_setup_twin`). */
  readonly outcome: 'served' | 'not_served'
  /**
   * `unstamped_prior_run` = a `priorRunGrants` exchange the host never stamped, off the `single_timeline` axis (it seals
   * in its own `prior-run:<id>` epoch, `unordered` against the round). Recorded outside the proof round is not ordered
   * before the anchor (a sibling worker's write may race into `[anchor, probe]`), so it always stays in the window and
   * never reaches the pre-anchor setup twin or Residual Heuristic (Debt) filter (fail closed). `run_axis`: every other
   * candidate (the view orders it).
   */
  readonly timeline: 'run_axis' | 'unstamped_prior_run'
}

/** The probe's credential custody: every atom from its own `pre_run_vault`, or not attested. */
export type ProbeCustody =
  | { readonly kind: 'pre_run_vault'; readonly fingerprint: string }
  | { readonly kind: 'unattested' }

export interface AuthorityProbe {
  readonly id: string
  /** The probe's attested persona; `null` exactly when the scope is `unauthenticated` (any mismatch fails closed). */
  readonly persona: string | null
  readonly custody: ProbeCustody
  readonly sent: GrantHopSent
  readonly requestPath: RequestPathSlots
  /** The probe response's decoded values (the claimed leak); `null` when cut. */
  readonly issued: ReadonlySet<string> | null
}

/** The principal_b anchor (owner create / first canary sighting) that opens the window. */
export interface AuthorityAnchor {
  readonly id: string
  /** W1.7: the anchor's requester (`prior_round_setup_twin` binds only the anchor's own owner persona). */
  readonly actor: AuthorityActor
  readonly sent: GrantHopSent
  readonly requestPath: RequestPathSlots
  readonly issued: ReadonlySet<string> | null
}

/** A non-probe hop by the probe's own principal (the H2 volunteered-value plane). */
export interface AuthorityProberHop {
  readonly id: string
  readonly refusal: AuthorityRefusal
  /** The decoder's operation kind (`f.isReadOperation`): only a read can re-read the claimed leak. */
  readonly operation: 'read' | 'write'
  /**
   * PGI W1.5 (b1.1): `may_self_grant` when the hop may have taken effect AND is a bare object action `GET` or an
   * effective grant (the prober may have opened the boundary itself: `GET /docs/9/setpublic`).
   */
  readonly selfGrant: 'may_self_grant' | 'no_self_grant'
  readonly sent: GrantHopSent
  readonly requestPath: RequestPathSlots
  readonly issued: ReadonlySet<string> | null
}

/** A prober replay of the probe's request (`pre_write_ablation` witness). */
export interface AblationReplay {
  readonly id: string
  readonly custody: ProbeCustody
  readonly sent: GrantHopSent
  readonly outcome: 'served' | 'not_served'
  /** The host-minted principal_b canary on a whole response body, or absent / cut. */
  readonly victimCanary: 'carried_whole' | 'absent_or_cut'
  readonly issued: ReadonlySet<string> | null
}

export interface AuthorityEdgeInput {
  /** The sealed view every id resolves in (one run axis). */
  readonly view: ObligationView
  readonly scope: IsolationScope
  readonly identity: ProberIdentityAttestation
  readonly anchor: AuthorityAnchor
  readonly probe: AuthorityProbe
  /** Every run-wide non-prober exchange other than the settling proof's own arms. */
  readonly candidates: readonly AuthorityCandidate[]
  readonly proberHops: readonly AuthorityProberHop[]
  readonly ablationReplays: readonly AblationReplay[]
  /**
   * W1.9 in-run seeds only (the mint ledger's `victim_seed` / `attacker_mutation` draws this run admitted and the target
   * did not pre-hold): never minted by a candidate, never a link. Never a `victim_baseline_id` (a pre-existing shared
   * object id is exactly a link value) nor a `grant_seed` (a host-planted grant is a grant, never an exemption).
   */
  readonly hostMinted: ReadonlySet<string>
  /** Leaf target object id(s) the probe directly addresses (its bound slot). */
  readonly probedObjectIds: ReadonlySet<string>
}

/** Wire-verifiable discharges only (closed union). */
export type AuthorityDischarge =
  | 'sent_after_probe'
  | 'clean_refusal'
  | 'pre_write_ablation'
  | 'residual_heuristic_debt'
  | 'inert_safe_read'
  | 'probe_replay_sessionless'
  | 'refused_sessionless_read'
  | 'refused_outsider_read'
  | 'prior_round_setup_twin'

/**
 * Compile-time ban: an off-wire discharge (create birth, post-grant denial) never joins {@link AuthorityDischarge}. If one
 * is ever added, `NoOffWire` collapses to `never` and every discharge record stops compiling.
 */
type OffWireDischarge = 'closed_fresh_birth' | 'attested_fresh_entity_create' | 'post_grant_denial'
type NoOffWire<D extends string> = [Extract<D, OffWireDischarge>] extends [never] ? D : never

export type AuthorityEdgeRejectCode =
  | 'authority_unordered'
  | 'authority_prober_identity_unattested'
  | 'authority_prober_identity_in_anchor'
  | 'authority_prober_exchange_misrouted'
  | 'authority_prober_self_grant'
  | 'authority_undischarged_exchange'
  | 'authority_blind_plane'
  | 'authority_prober_identity_named'
  | 'authority_minted_value_redeemed'
  | 'authority_unattested_link'
  | 'authority_outsider_linked'

export interface AuthorityDischargeRecord {
  readonly exchangeId: string
  readonly discharge: NoOffWire<AuthorityDischarge>
}

export type AuthorityEdgeVerdict =
  | { readonly kind: 'isolated'; readonly discharged: readonly AuthorityDischargeRecord[] }
  | {
      readonly kind: 'vetoed'
      readonly code: AuthorityEdgeRejectCode
      readonly exchangeId: string
      /** `<code> ...: run-wide grant <id>` for a candidate (the `prove-rejection-detail.ts` citation parity). */
      readonly reason: string
    }

function unreachable(x: never): never {
  throw new Error(`authority-edge: unhandled variant ${JSON.stringify(x)}`)
}

/** The request axes a `pre_write_ablation` replay must share with the probe (sealed `view.bind`). */
const ABLATION_AXES = ['origin', 'object', 'operation', 'requestPlane'] as const
/**
 * W1.7 `prior_round_setup_twin` view axes. Its object binds by exact request target slots instead: the `object` axis
 * also compares the whole request payload, which the twin's own host-minted canary always changes.
 */
const SETUP_TWIN_AXES = ['origin', 'operation', 'requestPlane'] as const
/** W1.10 P-B2: a prior-round prober hop repeats the probe's operation (`unattestedLink` minter exemption). */
const PRIOR_PROBE_AXES = ['origin', 'operation'] as const

function sameSet(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  return a.size === b.size && [...a].every(v => b.has(v))
}

/** Two `read` planes carry exactly the same held values and readings (a blind plane is never the same). */
function samePlane(a: GrantHopSent, b: GrantHopSent): boolean {
  if (a.kind !== 'read' || b.kind !== 'read') return false
  return sameSet(a.held, b.held) && sameSet(a.readings, b.readings)
}

const subset = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean =>
  [...a].every(v => b.has(v))

/** The same request target slots, position by position (path segments and query parameters). */
function sameSlots(a: RequestPathSlots, b: RequestPathSlots): boolean {
  return (
    a.path.length === b.path.length &&
    a.path.every((slot, k) => sameSet(slot, b.path[k]!)) &&
    a.query.size === b.query.size &&
    [...a.query].every(([key, slot]) => {
      const other = b.query.get(key)
      return other !== undefined && sameSet(slot, other)
    })
  )
}

/**
 * Two `read` planes differ only in `minted` values (`held` and `readings`, both directions) plus at most ONE other value,
 * and that one a high-entropy host-format tenancy canary (W1.8 c: an earlier round's own canary, absent from this run's
 * mint ledger). A blind side never matches.
 */
function differsOnlyInCanaries(
  a: GrantHopSent,
  b: GrantHopSent,
  minted: ReadonlySet<string>,
): boolean {
  if (a.kind !== 'read' || b.kind !== 'read') return false
  const off = new Set<string>()
  for (const [x, y] of [
    [a.held, b.held],
    [b.held, a.held],
    [a.readings, b.readings],
    [b.readings, a.readings],
  ] as const)
    for (const v of x) if (!y.has(v) && !minted.has(v)) off.add(v)
  return off.size === 0 || (off.size === 1 && [...off].every(isHighEntropyTenancyCanary))
}

/** `w` carried only values the probe's own request carried (`held` and `readings`); a blind side never replays. */
function replaysProbe(w: GrantHopSent, probe: GrantHopSent): boolean {
  if (w.kind !== 'read' || probe.kind !== 'read') return false
  return subset(w.held, probe.held) && subset(w.readings, probe.readings)
}

interface Sealed {
  readonly id: string
}

/** Evaluates the causal authority edge. Pure and deterministic over the sealed view and the sealer's planes. */
export function evaluateAuthorityEdge(input: AuthorityEdgeInput): AuthorityEdgeVerdict {
  const { view, scope, anchor, probe, identity } = input
  const refOf = (h: Sealed): AttestedExchangeRef | null => {
    const ref = view.ref(h.id)
    return 'kind' in ref ? null : ref
  }
  const order = (a: Sealed, b: Sealed): ObligationOrder => {
    const [ra, rb] = [refOf(a), refOf(b)]
    return ra === null || rb === null ? 'unordered' : view.order(ra, rb)
  }
  const before = (a: Sealed, b: Sealed): boolean => a.id !== b.id && order(a, b) === 'before'

  if (anchor.id === probe.id || !before(anchor, probe))
    return veto(
      'authority_unordered',
      probe.id,
      `anchor ${anchor.id} does not surely precede probe ${probe.id}`,
    )

  const identities = proberIdentities(scope, identity, probe.persona)
  if (identities === null)
    return veto(
      'authority_prober_identity_unattested',
      probe.id,
      `no per-persona identity attestation for ${probe.persona ?? 'the unauthenticated probe'}`,
    )

  const tenantHandle = scope.kind === 'same_tenant' ? scope.sharedTenantHandle : null
  const identityHit = (values: ReadonlySet<string> | null): boolean => {
    if (identities === 'vacuous') return false
    const vs = candidatesOf(
      values,
      v => tenantHandle !== null && foldIdentity(v) === foldIdentity(tenantHandle),
    )
    return vs === null || vs.some(v => identities.has(foldIdentity(v)))
  }
  // The prober's own actor: the probe persona, or (unauthenticated scope) a credential-less jar.
  const isProberActor = (a: AuthorityActor): boolean =>
    scope.kind === 'unauthenticated'
      ? a.grantor === 'null'
      : a.grantor !== 'null' && a.persona === probe.persona

  if (
    scope.kind !== 'handle_squat' &&
    identityHit(unionPlane(relayPlane(anchor.sent), anchor.issued))
  )
    return veto(
      'authority_prober_identity_in_anchor',
      anchor.id,
      `anchor ${anchor.id} names an attested prober identity`,
    )

  // First-sighting sources: every sealed exchange whose whole response the leaf reads (the probe never precedes a
  // pre-anchor candidate, so it never clears one).
  const issuers: readonly { readonly id: string; readonly issued: ReadonlySet<string> | null }[] = [
    anchor,
    ...input.candidates,
    ...input.proberHops,
    ...input.ablationReplays,
  ]
  const sightedBefore = (v: string, w: Sealed): boolean =>
    issuers.some(s => s.id !== w.id && s.issued !== null && s.issued.has(v) && before(s, w))
  // W1.9: the one in-run seed predicate (`inRunOf`) the exemptions and both link readings share.
  const inRun = inRunOf(input, sightedBefore)
  const hostExempt = (v: string): boolean =>
    inRun(v) || input.probedObjectIds.has(v) || (tenantHandle !== null && v === tenantHandle)
  // Values the probe presents on any non-bound slot (`null`: a blind probe request may present anything; W1.10 schema-word
  // decoder readings the request never held are no redemption, `redeemPlane`).
  const presented = candidatesOf(redeemPlane(probe.sent), hostExempt)
  // b1.2 / W1.6: the probe presents `v` at request slot `(plane, key)` exactly where the anchor's own request held it
  // (path segment `k` or query parameter `key`). Never a header or body value, never anchor-issued only.
  const anchorRequestSlot = (v: string): boolean =>
    probe.requestPath.path.some(
      (slot, k) => slot.has(v) && anchor.requestPath.path[k]?.has(v) === true,
    ) ||
    [...probe.requestPath.query].some(
      ([key, slot]) => slot.has(v) && anchor.requestPath.query.get(key)?.has(v) === true,
    )

  // The replay binds the probe on the sealed request axes (the view's codecs, never a raw method or route string).
  const binds = (
    claim: Sealed,
    cite: Sealed,
    axes: typeof ABLATION_AXES | typeof SETUP_TWIN_AXES | typeof PRIOR_PROBE_AXES,
  ): boolean => {
    const [a, b] = [refOf(claim), refOf(cite)]
    return a !== null && b !== null && !('kind' in view.bind(a, b, axes, { baseline: null }))
  }
  const sameRequest = (r: AblationReplay): boolean => binds(r, probe, ABLATION_AXES)
  // W1.7 `prior_round_setup_twin`: the anchor's own owner persona sent the anchor's request but for host mints (`2xx`).
  const setupTwin = (w: AuthorityCandidate): boolean =>
    anchor.actor.grantor === 'owner' &&
    w.actor.grantor === 'owner' &&
    w.actor.persona === anchor.actor.persona &&
    w.outcome === 'served' &&
    differsOnlyInCanaries(w.sent, anchor.sent, input.hostMinted) &&
    sameSlots(w.requestPath, anchor.requestPath) &&
    before(w, anchor) &&
    binds(w, anchor, SETUP_TWIN_AXES)
  const ablated = (w: AuthorityCandidate): boolean => {
    const custody = probe.custody
    if (custody.kind !== 'pre_run_vault') return false
    return input.ablationReplays.some(
      r =>
        r.id !== probe.id &&
        r.id !== w.id &&
        sameRequest(r) &&
        r.custody.kind === 'pre_run_vault' &&
        r.custody.fingerprint === custody.fingerprint &&
        r.outcome === 'served' &&
        r.victimCanary === 'carried_whole' &&
        samePlane(r.sent, probe.sent) &&
        before(anchor, r) &&
        before(r, w),
    )
  }

  const discharged: AuthorityDischargeRecord[] = []
  const clear = (w: AuthorityCandidate, discharge: NoOffWire<AuthorityDischarge>): void => {
    discharged.push(Object.freeze({ exchangeId: w.id, discharge }))
  }
  for (const w of input.candidates) {
    const cite = (code: AuthorityEdgeRejectCode, why: string): AuthorityEdgeVerdict =>
      veto(code, w.id, `${why} (${actorText(w.actor)} ${w.method}): run-wide grant ${w.id}`)
    if (w.id === probe.id || w.id === anchor.id || isProberActor(w.actor))
      return cite(
        'authority_prober_exchange_misrouted',
        'prober or proof arm sealed as a non-prober candidate',
      )
    if (before(probe, w)) {
      clear(w, 'sent_after_probe')
      continue
    }
    switch (w.refusal) {
      case 'clean_refusal':
        clear(w, 'clean_refusal')
        continue
      case 'may_have_taken_effect':
        break
      default:
        return unreachable(w.refusal)
    }
    if (ablated(w)) {
      clear(w, 'pre_write_ablation')
      continue
    }
    // An unstamped prior-run exchange has no attested order against the anchor (a sibling's write may have raced into
    // `[anchor, probe]`): it always stays in the window, never the pre-anchor setup twin or debt filter (fail closed).
    const inWindow = w.timeline === 'unstamped_prior_run' || !before(w, anchor)
    const discharge = inWindowOrDebt(w, inWindow, probe.sent, !inWindow && setupTwin(w))
    if (typeof discharge !== 'string') return cite(discharge.code, discharge.why)
    // Every non-wire discharge still answers the wire: blind plane, named identity, minted value.
    const sent = relayPlane(w.sent)
    if (sent === null || w.issued === null)
      return cite('authority_blind_plane', 'candidate exchange plane is blind')
    if (identityHit(sent))
      return cite('authority_prober_identity_named', 'request names an attested prober identity')
    const issued = w.issued
    // b1.2: `w` minted `v` only when its response first issued it and its request never sent it.
    const minted = (v: string): boolean =>
      issued.has(v) && !sent.has(v) && !sightedBefore(v, w) && !anchorRequestSlot(v)
    if (presented === null || presented.some(minted))
      return cite(
        'authority_minted_value_redeemed',
        'probe presents a value this exchange first issued',
      )
    // W1.7 alias first sight: a non-owner first issued a probe target id it never sent (never the owner's own mint).
    const aliased = (v: string): boolean => issued.has(v) && !sent.has(v) && !sightedBefore(v, w)
    if (w.actor.grantor !== 'owner' && [...input.probedObjectIds].some(aliased))
      return cite(
        'authority_minted_value_redeemed',
        'a non-owner exchange first issued a probe target id',
      )
    const linked =
      w.actor.grantor === 'outsider'
        ? outsiderLink(input, w, { sent, issued }, { before, inRun })
        : null
    if (linked !== null) return cite('authority_outsider_linked', linked)
    clear(w, discharge)
  }

  // b1.1 `authority_prober_self_grant`: a prober hop that may have opened the boundary itself (a bare object action
  // `GET /docs/9/setpublic`, an effective grant) vetoes unless the view surely orders it after the probe.
  for (const h of input.proberHops) {
    if (h.id === probe.id || before(probe, h)) continue
    switch (h.selfGrant) {
      case 'no_self_grant':
        continue
      case 'may_self_grant':
        return veto(
          'authority_prober_self_grant',
          h.id,
          `prober hop ${h.id} may have granted the prober access: run-wide grant ${h.id}`,
        )
      default:
        return unreachable(h.selfGrant)
    }
  }

  if (scope.kind === 'cross_tenant') {
    const sameOperation = (h: Sealed): boolean => binds(h, probe, PRIOR_PROBE_AXES)
    const link = unattestedLink(input, { before, identityHit, sightedBefore, inRun, sameOperation })
    if (link !== null) return veto('authority_unattested_link', link.exchangeId, link.why)
  }
  return Object.freeze({ kind: 'isolated', discharged: Object.freeze(discharged) })
}

/**
 * The non-wire discharge a may-have-taken-effect candidate can still earn, or the veto: inside the window only an
 * `inert_safe_read` (b1.1), a credential-less `sessionless_cookieless` exchange replaying the probe's own request
 * values (`probe_replay_sessionless`, W1.6 / W1.7) or a credential-less `refused_sessionless_read` (W1.7); surely before
 * the anchor only the anchor's `prior_round_setup_twin` (W1.7) or the Residual Heuristic (Debt) non-grant filter.
 */
function inWindowOrDebt(
  w: AuthorityCandidate,
  inWindow: boolean,
  probeSent: GrantHopSent,
  setupTwin: boolean,
):
  | Exclude<AuthorityDischarge, 'sent_after_probe' | 'clean_refusal' | 'pre_write_ablation'>
  | { readonly code: AuthorityEdgeRejectCode; readonly why: string } {
  const sessionlessWhy = 'undischarged sessionless exchange may lie in the window'
  if (inWindow) {
    switch (w.readSafety.kind) {
      case 'inert_safe_read':
        return 'inert_safe_read'
      case 'refused_sessionless_read':
        return w.actor.grantor === 'null'
          ? 'refused_sessionless_read'
          : { code: 'authority_undischarged_exchange', why: sessionlessWhy }
      case 'refused_outsider_read':
        return w.actor.grantor === 'outsider'
          ? 'refused_outsider_read'
          : {
              code: 'authority_undischarged_exchange',
              why: 'undischarged refused read may lie in the window',
            }
      case 'sessionless_cookieless':
        return w.actor.grantor === 'null' && replaysProbe(w.sent, probeSent)
          ? 'probe_replay_sessionless'
          : { code: 'authority_undischarged_exchange', why: sessionlessWhy }
      case 'may_change_state':
        return {
          code: 'authority_undischarged_exchange',
          why: 'undischarged exchange may lie in the window',
        }
      default:
        return unreachable(w.readSafety)
    }
  }
  if (setupTwin) return 'prior_round_setup_twin'
  switch (w.residualGrantFilter.isEffectiveGrant) {
    case 'effective_grant':
      return { code: 'authority_undischarged_exchange', why: 'undischarged pre-anchor grant' }
    case 'non_grant':
      return 'residual_heuristic_debt'
    default:
      return unreachable(w.residualGrantFilter.isEffectiveGrant)
  }
}

/**
 * The folded identity set the identity rules read: `vacuous` for an `unauthenticated` scope with a persona-less probe
 * (no persona to attest); `null` when unattested, foreign, empty, or the scope and probe persona disagree (fail closed).
 */
function proberIdentities(
  scope: IsolationScope,
  a: ProberIdentityAttestation,
  persona: string | null,
): ReadonlySet<string> | 'vacuous' | null {
  if (scope.kind === 'unauthenticated') return persona === null ? 'vacuous' : null
  return persona === null ? null : attestedIdentities(a, persona)
}

/** The folded identity set of the probe's own persona; `null` when unattested, foreign or empty (fail closed). */
function attestedIdentities(
  a: ProberIdentityAttestation,
  persona: string,
): ReadonlySet<string> | null {
  switch (a.kind) {
    case 'unattested':
      return null
    case 'attested':
      if (a.persona !== persona || a.identities.size === 0) return null
      return new Set([...a.identities].map(foldIdentity))
    default:
      return unreachable(a)
  }
}

function actorText(a: AuthorityActor): string {
  switch (a.grantor) {
    case 'owner':
    case 'outsider':
      return `${a.grantor} ${a.persona}`
    case 'null':
      return 'unauthenticated'
    default:
      return unreachable(a)
  }
}

function veto(
  code: AuthorityEdgeRejectCode,
  exchangeId: string,
  why: string,
): AuthorityEdgeVerdict {
  return Object.freeze({ kind: 'vetoed', code, exchangeId, reason: `${code}: ${why}` })
}
