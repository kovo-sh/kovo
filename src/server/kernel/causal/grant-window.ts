/**
 * C108 Change 5 (Wave 0): the RBAC / tenancy grant window as one scoped, pure k2 primitive (fail closed).
 *
 * A read or write by the prober proves a broken access boundary only when nothing between the owner's anchor and the
 * probe could have granted the prober access. This leaf answers that question from host order and wire value flow
 * only, never from English route, key or operation words:
 *
 *   - `grant_window_unordered`: the anchor does not surely complete before the probe is sent (no window to inspect).
 *   - `grant_window_write`: a write by ANY principal (c111 W1-C1, the `cleanGrantWindow` scope: prober, grantor, third
 *     tenant or unauthenticated jar) that was not refused may lie in the window (a role grant, share, invite acceptance
 *     or membership change may have committed).
 *   - `grant_window_redirect_read`: a safe read by any principal that may lie in the window was redirected or was not
 *     observed. A redirecting or unanswered GET may have redeemed a link (GET-302 invite / magic-link redemption).
 *     Plain served safe reads stay outside this rule; they veto through the value-flow rules below.
 *   - `grant_window_set_cookie` (c111 W1-C1, the `poisons()` rule): an unrefused hop by any principal that may lie in
 *     the window set a cookie (a session or role upgrade may ride it).
 *   - `grant_window_token_relay`: a value any non-prober response (grantor, third tenant or the unauthenticated jar)
 *     issued (plain 200 safe reads included)
 *     that a served prober hop in the window, or the probe itself, sends back. The anchor is an issuer for every prober
 *     hop except the probe, which addresses the proof object by the anchor's handles. An unreadable prober request or
 *     a cut issuer response vetoes whenever the other side may hold a candidate.
 *   - `grant_window_single_use_redemption`: a served prober hop in the window (or the probe) sends a value that a later
 *     prober hop surely after it sends again and is not provably served (refused, redirected or unobserved: it may have
 *     been refused). The first hop spent a single-use grant.
 *   - `grant_window_unattested_link` (`cross_tenant` only): a value the server volunteered to the prober in a served,
 *     non-probe hop (a hop surely after the probe too, unless `valueBirth` proves the value `born_in_proof`), which a
 *     grantor exchange also carries. With `FRESH_TENANTS_UNATTESTED` kept on, nothing on the wire rules out a pre-run
 *     cross-tenant link behind it. An earlier round's probe of the same claimed contract violation (`isPriorRoundProbe`: a prober
 *     hop surely before the anchor binding the probe's origin and operation whose target path leaf addresses an
 *     object an earlier grantor write freshly minted) never volunteers a value the settling probe response also
 *     issues: both responses carry the same claimed leak, so dropping that hop leaves the verdict unchanged (the H2
 *     rule's prior-round exemption, `support/tenancy-grant-provenance.ts`).
 *
 * Scope (`GrantWindowScope`): `cross_tenant` has no attestation field, so Wave 0 cannot turn the link rule off.
 * `same_tenant` (intra-tenant RBAC) drops only the link rule, because peers of one tenant share its data by
 * construction. It also exempts exactly one value, the shared tenant handle, from the relay and single-use rules.
 *
 * Value exemptions are host provenance only, never a value's shape, length or a wordlist (c111 W1-C1): host-minted
 * canaries, the probe's leaf target ids, and (relay and single-use rules only) persona-static values the prober itself
 * held on the wire in a hop that surely completed before the anchor was sent.
 *
 * Plane polarity (`GrantHopSent`): every rule that can only veto reads a request's whole relay plane (`held` plus its
 * speculative decoder `readings`); every exemption (persona-static, the link rule's echo) reads `held` alone. Widening
 * `readings` therefore only ever adds vetoes.
 *
 * Order is read only from the sealed `EvidenceView` (the `ObligationView` port): `view.order(a, b) === 'before'` (the
 * reading that mints `Before<A, B>`) and `view.placeIn(x, { open: anchor, close: probe })`. The leaf never sees `seq` or
 * host stamps. An exchange id the view never sealed is placed `unplaced` and ordered `unordered` (fail closed): an
 * unsealed anchor or probe is `grant_window_unordered`, and any other unsealed exchange may lie in the window.
 *
 * Veto polarity: a verdict either admits or vetoes, citing the intervening sealed exchange. It never selects a control,
 * baseline or readback to credit, so evidence binding (which narrows a citation) has nothing to bind; binding a veto
 * candidate could only lift a veto.
 *
 * c111 W2-A: the cross-tenant causal authz bridge consults it conjunctively beside `poisons()` (sealed hops built by
 * `adapters/grant-window-hops.ts`). Every existing cross-tenant and plain-200 safe-read veto in `tenancy-visibility.ts` /
 * `tenancy-handle-veto.ts` stays authoritative (the H1 cutover is held for sign-off).
 * Imports only `shared/brands.ts` and the `primitives/obligation-types.ts` port, so it adds no member to the kernel
 * file SCC.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { ObligationOrder, ObligationView } from '../primitives/obligation-types.ts'
import {
  NO_PROVABLE_CREATE_SLOT,
  valueBirth,
  type BirthCustody,
} from '../support/prior-round-mint-slot.ts'

/** Which grant boundary the window guards. */
export type GrantWindowScope =
  | {
      /**
       * Evaluated under `FRESH_TENANTS_UNATTESTED` (`support/tenancy-grant-provenance.ts`): no runner attests fresh
       * tenants yet, so the scope carries no attestation and the link rule always runs. An attested off-switch lands
       * with its producer.
       */
      readonly kind: 'cross_tenant'
    }
  | {
      readonly kind: 'same_tenant'
      /** The tenant handle both principals legitimately hold (the only value the scope exempts). */
      readonly sharedTenantHandle: string
    }

/** What the hop's response showed: typed refusal, plain served, redirected, or not observed (no / cut / 5xx reply). */
export type GrantHopOutcome = 'refused' | 'served' | 'redirected' | 'unobserved'

/**
 * What a hop's request sends, as two planes of opposite polarity (`blind`: the seal cannot show the request, fail
 * closed: it may relay any candidate and holds nothing).
 *  - `held`: the whole decoded wire values the request literally carries (target segments and query values, JSON body
 *    leaves, non-custody header values, unattested credential values). Host provenance that the sender held the value:
 *    the ONLY plane an exemption reads.
 *  - `readings`: every further value a server or client decoder may read out of `held` (nested-link closure, fragment
 *    cuts, base64 / RFC 7617 halves). A relay candidate only, never an exemption.
 */
export type GrantHopSent =
  | { readonly kind: 'blind' }
  | {
      readonly kind: 'read'
      readonly held: ReadonlySet<string>
      readonly readings: ReadonlySet<string>
    }

/** One sealed proof exchange as the caller's custody view reads it. */
export interface GrantWindowHop {
  /** The sealed exchange id (`view.ref`); host order is read only from the view. */
  readonly id: string
  /** The probe's principal, the owner / higher-privilege principal, a third tenant, or an unauthenticated requester. */
  readonly principal: 'prober' | 'grantor' | 'outsider' | 'public'
  /** A safe-method read, or any other (or method-overridden) exchange. */
  readonly effect: 'safe_read' | 'write'
  readonly outcome: GrantHopOutcome
  /** What the request sends, excluding the credential the host injected for the requester. */
  readonly sent: GrantHopSent
  /**
   * The object the request target addresses: its last non-empty decoded path segment, never a query value, header or
   * body leaf (`null`: no segment, or an undecodable one). Read only by the prior-round exemption (narrowing only).
   */
  readonly addressed: string | null
  /** Decoded wire values the response issued (body leaves, redirect target, cookies). `null` when cut / unobservable. */
  readonly issued: ReadonlySet<string> | null
  /**
   * c111 W1-C1: the response set a cookie (`issued`; an unreadable or repeated-plane `Set-Cookie` is `issued` too, fail
   * closed), or provably set none. A new cookie may carry a session or role upgrade (the `poisons()` rule).
   */
  readonly setCookie: 'none' | 'issued'
}

export interface GrantWindowInput {
  /** The sealed view every hop id resolves in (a foreign ref throws in the view). */
  readonly view: ObligationView
  readonly scope: GrantWindowScope
  readonly anchor: GrantWindowHop
  readonly probe: GrantWindowHop
  /** Every other sealed exchange of the settling proof (the anchor and the probe are skipped by id). */
  readonly others: readonly GrantWindowHop[]
  /** Host-minted run canaries (the mint ledger): issued in-run by construction, never a grant token. */
  readonly hostMinted: ReadonlySet<string>
  /** Leaf target object id(s) the probe directly addresses (never ancestor segments, headers or query filters). */
  readonly probedObjectIds: ReadonlySet<string>
}

export type GrantWindowRejectCode =
  | 'grant_window_unordered'
  | 'grant_window_write'
  | 'grant_window_set_cookie'
  | 'grant_window_redirect_read'
  | 'grant_window_token_relay'
  | 'grant_window_single_use_redemption'
  | 'grant_window_unattested_link'

export type GrantWindowVerdict =
  | { readonly kind: 'admitted' }
  | { readonly kind: 'vetoed'; readonly code: GrantWindowRejectCode; readonly hopId: string }

function unreachableOutcome(outcome: never): never {
  throw new Error(`grant-window: unhandled outcome ${String(outcome)}`)
}

/** A refused hop redeemed nothing; every other outcome may have taken effect (fail closed). */
function mayHaveTakenEffect(outcome: GrantHopOutcome): boolean {
  switch (outcome) {
    case 'refused':
      return false
    case 'served':
    case 'redirected':
    case 'unobserved':
      return true
    default:
      return unreachableOutcome(outcome)
  }
}

/** A safe read whose outcome may hide a state transition: redirected, or never observed. */
function readMayHaveRedeemed(outcome: GrantHopOutcome): boolean {
  switch (outcome) {
    case 'refused':
    case 'served':
      return false
    case 'redirected':
    case 'unobserved':
      return true
    default:
      return unreachableOutcome(outcome)
  }
}

/**
 * Veto polarity (the dual of {@link mayHaveTakenEffect}): a later replay may have been refused unless it was provably
 * served again. A clean `refused` exempts nothing here, so tightening the refusal definition only ever adds vetoes.
 */
function replayMayHaveBeenRefused(outcome: GrantHopOutcome): boolean {
  switch (outcome) {
    case 'served':
      return false
    case 'refused':
    case 'redirected':
    case 'unobserved':
      return true
    default:
      return unreachableOutcome(outcome)
  }
}

function unreachableSent(sent: never): never {
  throw new Error(`grant-window: unhandled request plane ${JSON.stringify(sent)}`)
}

/** Every value the request may relay (`held` and its `readings`); `null` = blind (fail closed). Veto rules only. */
function relayPlane(sent: GrantHopSent): ReadonlySet<string> | null {
  switch (sent.kind) {
    case 'blind':
      return null
    case 'read':
      return new Set([...sent.held, ...sent.readings])
    default:
      return unreachableSent(sent)
  }
}

const HELD_NOTHING: ReadonlySet<string> = new Set()

/** The values the request literally carried (a blind request holds nothing). The ONLY plane an exemption reads. */
function heldPlane(sent: GrantHopSent): ReadonlySet<string> {
  switch (sent.kind) {
    case 'blind':
      return HELD_NOTHING
    case 'read':
      return sent.held
    default:
      return unreachableSent(sent)
  }
}

const veto = (code: GrantWindowRejectCode, hop: GrantWindowHop): GrantWindowVerdict =>
  Object.freeze({ kind: 'vetoed', code, hopId: hop.id })

const ADMITTED: GrantWindowVerdict = Object.freeze({ kind: 'admitted' })

/**
 * Every value a hop sends or issues that host provenance does not exempt; `null` = blind plane. c111 W1-C1: no value
 * shape, length or wordlist floor decides what may carry a grant (a 4-digit invite PIN relays one as surely as a UUID);
 * only host provenance exempts a value.
 */
function candidates(
  values: ReadonlySet<string> | null,
  exempt: (v: string) => boolean,
): string[] | null {
  return values === null ? null : [...values].filter(v => !exempt(v))
}

/** Two value planes may share a candidate; a blind plane shares whenever the other may hold one (fail closed). */
function mayShare(a: readonly string[] | null, b: readonly string[] | null): boolean {
  if (a === null) return b === null || b.length > 0
  if (b === null) return a.length > 0
  return a.some(v => b.includes(v))
}

/** A hop's relay plane (`relayPlane`), computed once per hop. */
type RelayOf = (h: GrantWindowHop) => ReadonlySet<string> | null

/** Sealed host order of two hops: an id the view never sealed is `unordered` (never `before`). */
type HostOrder = (a: GrantWindowHop, b: GrantWindowHop) => ObligationOrder

/** `a` surely completed before `b` was sent, read only from the sealed view. */
const precedes = (order: HostOrder, a: GrantWindowHop, b: GrantWindowHop): boolean =>
  order(a, b) === 'before'

/** Evaluates the grant window between the anchor and the probe. Pure and deterministic over the sealed view. */
export function evaluateGrantWindow(input: GrantWindowInput): GrantWindowVerdict {
  const { anchor, probe, scope, view } = input
  const refOf = (h: GrantWindowHop): AttestedExchangeRef | null => {
    const ref = view.ref(h.id)
    return 'kind' in ref ? null : ref
  }
  const order: HostOrder = (a, b) => {
    const [ra, rb] = [refOf(a), refOf(b)]
    return ra === null || rb === null ? 'unordered' : view.order(ra, rb)
  }
  const [anchorRef, probeRef] = [refOf(anchor), refOf(probe)]
  if (anchor.id === probe.id || anchorRef === null || probeRef === null)
    return veto('grant_window_unordered', probe)
  if (view.order(anchorRef, probeRef) !== 'before') return veto('grant_window_unordered', probe)
  // Only a placement provably outside the window clears a hop; `inside`, `overlapping` and `unplaced` may lie in it.
  const inWindow = (h: GrantWindowHop): boolean => {
    const ref = refOf(h)
    if (ref === null) return true
    const placement = view.placeIn(ref, { open: anchorRef, close: probeRef })
    return placement !== 'before' && placement !== 'after'
  }
  const others = input.others.filter(h => h.id !== anchor.id && h.id !== probe.id)
  const relayMemo = new Map<GrantWindowHop, ReadonlySet<string> | null>()
  const relay: RelayOf = h => {
    if (!relayMemo.has(h)) relayMemo.set(h, relayPlane(h.sent))
    return relayMemo.get(h) ?? null
  }
  // Persona-static: a value the prober itself held on the wire in a hop that surely completed before the anchor was
  // sent. The prober held it before the window opened, so no exchange inside the window can have granted it. Only the
  // `held` plane exempts: a speculative decoder reading is a relay candidate, never proof the prober held the value.
  const personaStatic = new Set<string>()
  for (const h of others)
    if (h.principal === 'prober' && precedes(order, h, anchor))
      for (const v of heldPlane(h.sent)) personaStatic.add(v)
  const hostExempt = (v: string): boolean =>
    input.hostMinted.has(v) ||
    input.probedObjectIds.has(v) ||
    (scope.kind === 'same_tenant' && v === scope.sharedTenantHandle)
  const exempt = (v: string): boolean => hostExempt(v) || personaStatic.has(v)

  // Any principal (the `cleanGrantWindow` scope): a third tenant's or an unauthenticated jar's write, redirected read or
  // new cookie may redeem a pending grant as surely as the prober's or the grantor's. Only a typed refusal clears it.
  for (const h of others) {
    if (!inWindow(h)) continue
    if (h.effect === 'write' && mayHaveTakenEffect(h.outcome)) return veto('grant_window_write', h)
    if (h.effect === 'safe_read' && readMayHaveRedeemed(h.outcome))
      return veto('grant_window_redirect_read', h)
    if (h.setCookie === 'issued' && mayHaveTakenEffect(h.outcome))
      return veto('grant_window_set_cookie', h)
  }

  // Redeemers: the probe, plus every prober hop in the window that was not refused.
  const redeemers = [
    probe,
    ...others.filter(h => h.principal === 'prober' && inWindow(h) && mayHaveTakenEffect(h.outcome)),
  ]
  // Issuers: every non-prober principal, the unauthenticated (`public`) jar included: a token a public response hands
  // out (a share or invite link) relays a grant to the prober as surely as one the grantor's own response issued.
  const issuers = [anchor, ...others.filter(h => h.principal !== 'prober')].filter(i =>
    mayHaveTakenEffect(i.outcome),
  )
  for (const r of redeemers) {
    const sent = candidates(relay(r), exempt)
    for (const i of issuers) {
      // The probe addresses the proof object by the handles the anchor issued (the claimed target, not a relay).
      if (i.id === r.id || (r === probe && i === anchor) || precedes(order, r, i)) continue
      if (mayShare(sent, candidates(i.issued, exempt))) return veto('grant_window_token_relay', r)
    }
  }

  const refusedProber = others.filter(
    h => h.principal === 'prober' && replayMayHaveBeenRefused(h.outcome),
  )
  for (const r of redeemers) {
    const sent = candidates(relay(r), exempt)
    for (const later of refusedProber) {
      if (!precedes(order, r, later)) continue
      if (mayShare(sent, candidates(relay(later), exempt)))
        return veto('grant_window_single_use_redemption', r)
    }
  }

  switch (scope.kind) {
    case 'same_tenant':
      return ADMITTED
    case 'cross_tenant':
      // A prober that already sent a grantor-carried value before the anchor is itself a sign of a pre-run link, so
      // the link rule never takes the persona-static exemption.
      return (
        unattestedLink(view, others, probe, anchor, hostExempt, order, relay, input.hostMinted) ??
        ADMITTED
      )
    default:
      return unreachableScope(scope)
  }
}

function unreachableScope(scope: never): never {
  throw new Error(`grant-window: unhandled scope ${JSON.stringify(scope)}`)
}

/**
 * `cross_tenant` with fresh tenants unattested: a volunteered prober value an owner exchange carries is a link. A hop
 * surely after the probe is no exception (EP-PROBE-ISO M3): only a value the shared `valueBirth` custody proves
 * `born_in_proof` is exempt there, exactly as in `support/tenancy-grant-provenance.ts`.
 */
function unattestedLink(
  view: ObligationView,
  others: readonly GrantWindowHop[],
  probe: GrantWindowHop,
  anchor: GrantWindowHop,
  exempt: (v: string) => boolean,
  order: HostOrder,
  relay: RelayOf,
  hostMinted: ReadonlySet<string>,
): GrantWindowVerdict | null {
  const owners = [anchor, ...others.filter(h => h.principal === 'grantor')]
  const carries = (o: GrantWindowHop, v: string): boolean => {
    const sent = relay(o)
    return sent === null || o.issued === null || sent.has(v) || o.issued.has(v)
  }
  const maySend = (x: GrantWindowHop, v: string): boolean => {
    const sent = relay(x)
    return sent === null || sent.has(v)
  }
  const birth: BirthCustody<GrantWindowHop> = {
    exchanges: [anchor, probe, ...others],
    ownerWrites: owners.filter(o => o.effect === 'write' && mayHaveTakenEffect(o.outcome)),
    idOf: x => x.id,
    before: (a, b) => precedes(order, a, b),
    sendsHostCanary: c => [...heldPlane(c.sent)].some(v => hostMinted.has(v)),
    returns: (c, v) => c.issued !== null && c.issued.has(v),
    maySend,
    mayCarry: carries,
    createSlots: NO_PROVABLE_CREATE_SLOT,
  }
  const priorRound: PriorRoundProbe = {
    view,
    anchor,
    probe,
    all: [anchor, probe, ...others],
    order,
    carries,
    relay,
  }
  for (const p of others) {
    if (p.principal !== 'prober' || !mayHaveTakenEffect(p.outcome)) continue
    const received = candidates(p.issued, exempt)
    // A cut prober response may hold a value the anchor (always an owner carrier) carries.
    if (received === null) return veto('grant_window_unattested_link', p)
    // An echo is a value the prober held on the wire; a speculative decoder reading never excuses a volunteered one.
    const held = heldPlane(p.sent)
    const afterProbe = precedes(order, probe, p)
    // The settling probe's own disclosure (a cut probe response discloses nothing provably: no exemption).
    const sameLeak = isPriorRoundProbe(priorRound, p) ? probe.issued : null
    const volunteered = received.filter(
      v =>
        !held.has(v) &&
        !(sameLeak !== null && sameLeak.has(v)) &&
        !(afterProbe && valueBirth(birth, v, p).kind === 'born_in_proof'),
    )
    if (volunteered.some(v => owners.some(o => carries(o, v))))
      return veto('grant_window_unattested_link', p)
  }
  return null
}

/** The sealed reads `isPriorRoundProbe` needs (one settling grant window). */
interface PriorRoundProbe {
  readonly view: ObligationView
  readonly anchor: GrantWindowHop
  readonly probe: GrantWindowHop
  /** The anchor, the probe and every other sealed hop of the window's ledger. */
  readonly all: readonly GrantWindowHop[]
  readonly order: HostOrder
  /** `o` sends or issues `v` (a blind or cut plane may: fail closed). */
  readonly carries: (o: GrantWindowHop, v: string) => boolean
  readonly relay: RelayOf
}

/**
 * The wire axes an earlier round's probe shares with the settling probe: one claimed operation (as the H2 rule's
 * `sameOperationAsProbe`). The principal is the hop's attested `prober` actor, never a header-plane reading.
 */
const PRIOR_PROBE_AXES = ['origin', 'operation'] as const

/**
 * `p` is an earlier round's probe of the same claimed attack: a served prober hop that surely completed before the
 * anchor was sent, binds the probe on origin and operation (sealed `bind`, never a path or key word), and addresses
 * (`addressed`: its target path leaf, held on the wire) a value `u` that a served grantor write freshly minted. A
 * minted id riding a body leaf, query filter or header of a write to ANOTHER object never binds (R3-05 review, as the
 * H2 rule's `isPriorRoundLeakRead`): that hop addressed the other object. That write issued `u` while
 * its readable request never sent it, it surely completed before `p` was sent, and every other hop that may carry `u`
 * surely follows it. `u` is neither one of this proof's objects (the anchor never carries it) nor a value the probe
 * may send, so `p` addressed an EARLIER owner object. A pre-existing shared object, which no in-run grantor write minted, never
 * qualifies (fail closed): its served same-operation read stays a volunteered link.
 */
function isPriorRoundProbe(i: PriorRoundProbe, p: GrantWindowHop): boolean {
  const [pRef, probeRef] = [i.view.ref(p.id), i.view.ref(i.probe.id)]
  if ('kind' in pRef || 'kind' in probeRef) return false
  if (p.outcome !== 'served' || !precedes(i.order, p, i.anchor)) return false
  if ('kind' in i.view.bind(pRef, probeRef, PRIOR_PROBE_AXES, { baseline: null })) return false
  const probeSent = i.relay(i.probe)
  if (probeSent === null) return false
  const freshlyMinted = (o: GrantWindowHop, u: string): boolean => {
    const sent = i.relay(o)
    return (
      o.principal === 'grantor' &&
      o.effect === 'write' &&
      o.outcome === 'served' &&
      o.issued !== null &&
      o.issued.has(u) &&
      sent !== null &&
      !sent.has(u) &&
      precedes(i.order, o, p) &&
      i.all.every(e => e === o || !i.carries(e, u) || precedes(i.order, o, e))
    )
  }
  const u = p.addressed
  return (
    u !== null &&
    heldPlane(p.sent).has(u) &&
    !probeSent.has(u) &&
    !i.carries(i.anchor, u) &&
    i.all.some(o => o.id !== p.id && freshlyMinted(o, u))
  )
}
