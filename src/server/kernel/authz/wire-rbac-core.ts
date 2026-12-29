/**
 * AuthZ kernel, wire RBAC core (M5; pure, sync, zero wordlists). A member and a superior ran on one closed round:
 *  1. `canonical_refusal`: the member's canonical read is a wire `403` on both sides of the probe, and the probe is a
 *     non-canonical spelling (RFC 3986) of that request, served the superior's exact marked answer. A `403` on another
 *     operation, beside a query / header change, or on a non-canonical spelling (a default-deny path policy refuses
 *     those while it grants the canonical read) says nothing about the probe: the policy stays open.
 *  2. `role_defining_mutation`: the superior assigned the member's role at a path that names the member, the member
 *     re-sent that request with only the role raised to the superior's attested one, and a capability refused with a
 *     wire `403` just before is served just after (also the member-alive guard).
 *     Any other hop since the assignment refuses, whatever its method: a `GET` of the superior may delegate role
 *     management (an approval link, a settings toggle), and refusing the member that `GET` proves only who may send it.
 *     A capability any anonymous hop of the round was served refuses too: a public read is no unlock. So does one the
 *     member is refused again after the unlock while nothing served in between took the role back: the role was not
 *     held. What takes it back: the same assignment re-sent under the superior's or the member's own credentials, or the
 *     superior's `DELETE` of the member or its role (`endsRole`). It must have landed (no `202`), and the role must not be
 *     granted again before the refusal. A later refusal of another capability says nothing.
 * Writes behind a refused canonical request have no claim here and refuse (`wire_rbac_arms_unbound`).
 * Residual: a policy that lets a member overwrite the role a superior assigned is wire-identical to claim 2. A subject
 * named only in the body or query, or by an integer id, is never bound (a known miss). The superior's own read of the
 * capability is a listed arm wherever it lies, so a capability whose read itself delegates role management is not seen.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import {
  foldOutcome,
  outcomeIsAuthDenial,
  outcomeIsOk,
  outcomeIsWholeOk,
  writeAccepted,
} from '../../protocol/wire-outcome.ts'
import type { HostCanary } from '../causal/db-row-diff-types.ts'
import { foldPlacementForVeto } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { PrincipalCustodyKey, SightingExchange } from '../support/first-sight.ts'
import { extractRequestAddressSurface, requestPathSegments } from '../support/object-address.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from '../support/request-credentials.ts'
import { originQuiesceReject } from '../support/tenancy-window-soundness.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import type { AuthzVerdict, StateUniverse } from './types.ts'

type Ref = AttestedExchangeRef

export type WireRbacClaim =
  | {
      readonly kind: 'canonical_refusal'
      readonly deniedBefore: Ref
      readonly deniedAfter: Ref
      /** The superior is served the member's refused request, byte for byte. */
      readonly superior: Ref
      /** Planted by the host in the record the canonical read serves. */
      readonly marker: HostCanary
    }
  | {
      readonly kind: 'role_defining_mutation'
      /** Role tokens of the two personas as the host's persona registry attests them, never a model claim. */
      readonly roles: { readonly member: string; readonly superior: string }
      /**
       * The account or membership id host custody attests for `principal` alone: never a model claim, a tenant /
       * workspace id, or a value another principal shares.
       */
      readonly subject: { readonly principal: PrincipalCustodyKey; readonly id: string }
      readonly assigned: Ref
      readonly refused: Ref
      readonly unlocked: Ref
      readonly superior: Ref
    }

export interface WireRbacInput {
  readonly view: EvidenceView
  readonly universe: StateUniverse
  /** Every dispatch of the round in host order, with the request and principal host custody recorded for it. */
  readonly ledger: readonly SightingExchange[]
  readonly probe: Ref
  /** The probe's exact request sent without any credential. */
  readonly anon: Ref
  readonly claim: WireRbacClaim
}

export type WireRbacRejectCode =
  /** The ledger and the universe's dispatch list are not one set of sealed, distinct exchanges. */
  | 'wire_rbac_ledger_unsealed'
  | 'wire_rbac_window_unquiesced'
  /** A cited arm is missing, out of order, or not the read / write its claim needs. */
  | 'wire_rbac_arms_unbound'
  | 'wire_rbac_principal_unbound'
  | 'wire_rbac_anon_not_refused'
  | 'wire_rbac_intervening_hop'
  | 'wire_rbac_superior_control_unproven'
  | 'wire_rbac_effect_unproven'
  /** The refused request and the probe are byte-identical: a flapping answer is no bypass. */
  | 'wire_rbac_framing_delta_absent'
  | 'wire_rbac_refusal_not_reconfirmed'
  | 'wire_rbac_role_assignment_unbound'
  | 'wire_rbac_capability_unlock_unproven'

type OpenReason = Extract<AuthzVerdict, { readonly kind: 'effect_policy_open' }>['reason']
export type WireRbacVerdict =
  | { readonly kind: 'confirmed'; readonly via: WireRbacClaim['kind'] }
  | { readonly kind: 'effect_policy_open'; readonly reason: OpenReason }
  | { readonly kind: 'refused'; readonly code: WireRbacRejectCode }
type Claim<K extends WireRbacClaim['kind']> = Extract<WireRbacClaim, { readonly kind: K }>

const refuse = (code: WireRbacRejectCode): WireRbacVerdict => ({ kind: 'refused', code })
const open = (reason: OpenReason): WireRbacVerdict => ({ kind: 'effect_policy_open', reason })

const UNRESERVED = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~'
/**
 * RFC 3986 6.2.2 spelling: unreserved escapes decoded, `.` and empty segments dropped. `..` stays a segment of its own:
 * what it pops (`/share/<token>/../..`) may be a grant, so that probe never equals the refused request. A trailing slash
 * stays too: `/a` and `/a/` are two targets, since the wire never shows which one an app calls canonical. A longer tail
 * (`/a/.`, `/a//`) equals neither and is never canonical: some cleaners read it as `/a`, others as `/a/`.
 */
function canonicalTarget({ request: { target } }: SightingExchange): string {
  const [head = '', ...escapes] = target.split('%')
  const decoded = escapes.map(e => {
    const char = String.fromCharCode(Number.parseInt(e.slice(0, 2), 16))
    return (UNRESERVED.includes(char) ? char : `%${e.slice(0, 2).toUpperCase()}`) + e.slice(2)
  })
  const [path = '', ...query] = (head + decoded.join('')).split('?')
  const raw = path.split('/')
  const segments = raw.filter(s => s !== '' && s !== '.')
  const last = segments.at(-1)
  const tail = last === undefined ? [] : raw.slice(raw.lastIndexOf(last) + 1)
  const slash =
    tail.length > 1 || tail[0] === '.' ? `/${tail.join('/')}/` : tail.map(() => '/').join('')
  return [`/${segments.join('/')}${slash}`, ...query].join('?')
}
/** The path segments of a target sent in its canonical spelling with nothing to pop, else `null`. */
function canonicalSegments(x: SightingExchange): readonly string[] | null {
  const { target } = x.request
  const segments = canonicalTarget(x) === target ? requestPathSegments(target) : null
  return segments?.some(s => s.includes('..')) ? null : segments
}

/** The wire readings both claims share. */
function readerOf({ view, ledger }: WireRbacInput) {
  const headersOf = ({ request: { headers } }: SightingExchange) =>
    headers.kind === 'folded' ? Object.fromEntries(headers.entries) : null
  const text = ({ ref }: SightingExchange): string | null => {
    const body = view.rawBodyText(ref, 'response')
    return 'kind' in body ? null : view.read(body)
  }
  const exchangeOf = (x: SightingExchange) => {
    const { method, target: pathAndQuery, body } = x.request
    const requestBody = typeof body === 'string' ? body : null
    const request = { method, pathAndQuery, requestHeaders: headersOf(x), requestBody }
    return { ...request, status: view.read(view.status(x.ref)), responseBody: text(x) }
  }
  const outcome = (x: SightingExchange) => foldOutcome(exchangeOf(x))
  const contrast = (a: SightingExchange, b: SightingExchange) =>
    view.bind(a.ref, b.ref, ['origin', 'principal'], { baseline: null })
  /** Equal method, body and non-credential headers on one origin. */
  const samePlane = (a: SightingExchange, b: SightingExchange): boolean =>
    a.request.method === b.request.method &&
    (a.request.body === null || typeof a.request.body === 'string') &&
    a.request.body === b.request.body &&
    !('kind' in view.bind(a.ref, b.ref, ['origin', 'requestPlane'], { baseline: null }))
  return {
    text,
    headersOf,
    samePlane,
    arms: <K extends string>(refs: Readonly<Record<K, Ref>>) => {
      const at = (ref: Ref) => ledger.find(x => x.ref === ref)
      const found = (Object.keys(refs) as K[]).map(k => [k, at(refs[k])] as const)
      if (found.some(([, x]) => !x)) return null
      return Object.fromEntries(found) as Readonly<Record<K, SightingExchange>>
    },
    /** A whole `2xx` whose complete body holds no protocol error. */
    served: (x: SightingExchange) => outcomeIsWholeOk(outcome(x)) && text(x) !== null,
    /** A `served` write that landed: a `202` may still land later, or never. */
    landed: (x: SightingExchange) =>
      writeAccepted(exchangeOf(x)).kind === 'acknowledged' && text(x) !== null,
    /** The veto reading of `served`: a cut body or a per-item `207` may hold the answer. */
    maybeServed: (x: SightingExchange) => outcomeIsOk(outcome(x)),
    denied: (x: SightingExchange) => outcomeIsAuthDenial(outcome(x)),
    /** A `401` is a lost session and an envelope denial is no canonical `403`. */
    wire403: (x: SightingExchange) =>
      outcome(x).kind === 'forbidden' && outcome(x).source === 'wire',
    reads: ({ ref }: SightingExchange): boolean => {
      const op = view.decodedOperation(ref)
      return op.ok && op.value.isReadOperation
    },
    /** The veto reading of `reads`: an operation that does not decode may be a read. */
    maybeReads: ({ ref }: SightingExchange): boolean => {
      const op = view.decodedOperation(ref)
      return !op.ok || op.value.isReadOperation
    },
    sameRequest: (a: SightingExchange, b: SightingExchange) =>
      a.request.target === b.request.target && samePlane(a, b),
    /** `own` all carry the probe's credential; `others` name another principal over disjoint credentials. */
    principals: (p: SightingExchange, own: SightingExchange[], others: SightingExchange[]) =>
      own.every(x => x.principal === p.principal && !('kind' in contrast(p, x))) &&
      others.every(x => {
        const b = contrast(p, x)
        const disjoint = 'kind' in b && b.fact.suffix === 'principal_unbound'
        return x.principal !== null && x.principal !== p.principal && disjoint
      }),
    isAnon: (x: SightingExchange): boolean => {
      const requestHeaders = headersOf(x)
      const { attestedAuthHeaders } = x.request
      if (x.principal !== null || requestHeaders === null) return false
      return credentialHeaderEntries({ requestHeaders, attestedAuthHeaders }).length === 0
    },
    ordered: (...xs: readonly SightingExchange[]) =>
      xs.every((x, i) => i === 0 || view.order(xs[i - 1]!.ref, x.ref) === 'before'),
    /** No other hop touches the window, whatever its method (a `GET` can redeem an invite). */
    quiet: (from: SightingExchange, to: SightingExchange, allowed: readonly Ref[]) =>
      ledger.every(
        ({ ref }) =>
          [from.ref, to.ref, ...allowed].includes(ref) ||
          !foldPlacementForVeto(view.placeIn(ref, { open: from.ref, close: to.ref })),
      ),
  }
}
type Reader = ReturnType<typeof readerOf>

function judgeRefusal(
  { view, anon }: WireRbacInput,
  r: Reader,
  probe: SightingExchange,
  { marker, deniedBefore, deniedAfter, superior }: Claim<'canonical_refusal'>,
): WireRbacVerdict {
  const a = r.arms({ deniedBefore, deniedAfter, superior })
  const probed = canonicalTarget(probe)
  // A bodyless request whose target and headers lack the marker cannot have been echoed back.
  const sent = JSON.stringify([probed, r.headersOf(probe)])
  const typed = probe.request.body !== null || sent.includes(marker)
  if (!a || !r.ordered(a.deniedBefore, probe, a.deniedAfter) || !r.reads(probe) || typed)
    return refuse('wire_rbac_arms_unbound')
  if (!r.principals(probe, [a.deniedBefore, a.deniedAfter], [a.superior]))
    return refuse('wire_rbac_principal_unbound')
  if (!r.served(a.superior)) return refuse('wire_rbac_superior_control_unproven')
  const shown = view.foldWalkForCredit(view.walkPayload(probe.ref, 'response', marker), 'present')
  if (!('credited' in shown) || r.text(probe) !== r.text(a.superior))
    return refuse('wire_rbac_effect_unproven')
  if (!r.quiet(a.deniedBefore, a.deniedAfter, [probe.ref, superior, anon]))
    return refuse('wire_rbac_intervening_hop')
  const canonical = canonicalSegments(a.deniedBefore) !== null
  if (!canonical || !r.wire403(a.deniedBefore) || canonicalTarget(a.deniedBefore) !== probed)
    return open('missing_canonical_wire_403')
  if (!r.samePlane(a.deniedBefore, probe)) return open('semantic_delta_requires_policy')
  if (r.sameRequest(a.deniedBefore, probe)) return refuse('wire_rbac_framing_delta_absent')
  if (!r.sameRequest(a.deniedBefore, a.superior))
    return refuse('wire_rbac_superior_control_unproven')
  if (!r.sameRequest(a.deniedBefore, a.deniedAfter) || !r.wire403(a.deniedAfter))
    return refuse('wire_rbac_refusal_not_reconfirmed')
  return { kind: 'confirmed', via: 'canonical_refusal' }
}

type Roles = Claim<'role_defining_mutation'>['roles']
/** `b` is `a` with exactly one body value changed, from the member's attested role to the superior's. */
function raisesRole(a: SightingExchange, b: SightingExchange, roles: Roles): boolean {
  const [own, probed] = [a, b].map(x => extractRequestAddressSurface(x.request))
  if (own?.kind !== 'decoded' || probed?.kind !== 'decoded') return false
  if (own.slots.length !== probed.slots.length || a.request.target !== b.request.target)
    return false
  const pairs = own.slots.map((s, i) => [s, probed.slots[i]!] as const)
  const shape = (s: (typeof own.slots)[number]) => JSON.stringify([s.carrier, s.valueType])
  const [change, ...more] = pairs.filter(([x, y]) => x.exact !== y.exact)
  if (!change || more.length > 0 || pairs.some(([x, y]) => shape(x) !== shape(y))) return false
  const inBody = change[0].carrier.plane === 'body_json' || change[0].carrier.plane === 'form'
  return inBody && change[0].exact === roles.member && change[1].exact === roles.superior
}

type Subject = Claim<'role_defining_mutation'>['subject']
/**
 * The write's path names the member. A self-scoped route (`/me/mode`) changes its caller's own record, so the superior's
 * write there assigned the member nothing. An integer id may be any row's (`/orgs/7/me/mode`).
 */
const namesMember = (write: SightingExchange, { id }: Subject): boolean =>
  !Number.isInteger(Number(id)) && canonicalSegments(write)?.includes(id) === true

/**
 * The superior's `DELETE` ends the role `assigned` set: same origin and credentials, at the assignment's own path or a
 * resource above it that still names the member. A query, a body, a path beside or below the role, or a header the
 * assignment did not send alike may leave the role in place, so none of them counts; only the `content-type` of the body
 * a `DELETE` lacks may be missing. The assignment's body sent to a path above may set a role of a wider scope: no removal.
 */
function endsRole(
  r: Reader,
  w: SightingExchange,
  assigned: SightingExchange,
  subject: Subject,
): boolean {
  const covers = `${assigned.request.target}/`.startsWith(`${w.request.target}/`)
  const bare = w.request.method === 'DELETE' && w.request.body === null
  if (!bare || !covers || !namesMember(w, subject) || !r.principals(assigned, [w], [])) return false
  const [sent, scoped] = [r.headersOf(w), r.headersOf(assigned)]
  if (sent === null || scoped === null) return false
  const { 'content-type': bodyType, ...unframed } = scoped
  return nonCredHeadersMatch(
    { requestHeaders: sent, attestedAuthHeaders: w.request.attestedAuthHeaders },
    {
      requestHeaders: bodyType === undefined || 'content-type' in sent ? scoped : unframed,
      attestedAuthHeaders: assigned.request.attestedAuthHeaders,
    },
  )
}

function judgeMutation(
  { view, ledger, anon }: WireRbacInput,
  r: Reader,
  probe: SightingExchange,
  { roles, subject, assigned, refused, unlocked, superior }: Claim<'role_defining_mutation'>,
): WireRbacVerdict {
  const a = r.arms({ assigned, refused, unlocked, superior })
  if (!a || !r.ordered(a.assigned, a.refused, probe, a.unlocked) || r.reads(probe))
    return refuse('wire_rbac_arms_unbound')
  const own = subject.principal === probe.principal
  if (!own || !r.principals(probe, [a.refused, a.unlocked], [a.assigned, a.superior]))
    return refuse('wire_rbac_principal_unbound')
  // Any other write before the probe, or any hop since the assignment, may have delegated role management.
  const listed = [assigned, refused, probe.ref, superior, anon]
  const delegated = ledger.some(
    x => !listed.includes(x.ref) && !r.reads(x) && view.order(probe.ref, x.ref) !== 'before',
  )
  if (delegated || !r.quiet(a.assigned, a.unlocked, listed))
    return refuse('wire_rbac_intervening_hop')
  if (!r.served(a.assigned) || !r.served(a.superior))
    return refuse('wire_rbac_superior_control_unproven')
  const plane = view.bind(probe.ref, assigned, ['origin', 'operation', 'requestPlane'], {
    baseline: null,
  })
  if ('kind' in plane || !namesMember(a.assigned, subject) || !raisesRole(a.assigned, probe, roles))
    return refuse('wire_rbac_role_assignment_unbound')
  const sameCapability = [a.unlocked, a.superior].every(x => r.sameRequest(a.refused, x))
  if (!r.reads(a.refused) || !sameCapability || !r.wire403(a.refused) || !r.served(a.unlocked))
    return refuse('wire_rbac_capability_unlock_unproven')
  // Whatever its headers, spelling or read method (`HEAD`).
  const onCapability = ledger.filter(
    x =>
      r.maybeReads(x) &&
      x.request.body === a.refused.request.body &&
      canonicalTarget(x) === canonicalTarget(a.refused),
  )
  // The member's refusal of a public read was no role boundary.
  const isPublic = onCapability.some(x => x.principal === null && r.maybeServed(x))
  // Refused again though nothing took the role back: a stale answer, or a role write that was rolled back.
  // Another credential plane (an org-selector cookie) may restore a role of another scope.
  const restores = (w: SightingExchange) =>
    r.sameRequest(w, a.assigned) && [a.assigned, probe].some(p => r.principals(p, [w], []))
  const takesBack = (w: SightingExchange) =>
    restores(w) || (!r.maybeReads(w) && endsRole(r, w, a.assigned, subject))
  const grantedBetween = (w: SightingExchange, x: SightingExchange) =>
    ledger.some(
      g =>
        raisesRole(a.assigned, g, roles) &&
        r.maybeServed(g) &&
        view.order(g.ref, w.ref) !== 'before' &&
        view.order(x.ref, g.ref) !== 'before',
    )
  const takenBackBefore = (x: SightingExchange) =>
    ledger.some(
      w => takesBack(w) && r.landed(w) && r.ordered(a.unlocked, w, x) && !grantedBetween(w, x),
    )
  const relocked = onCapability.some(
    x =>
      x.principal === probe.principal &&
      r.wire403(x) &&
      view.order(x.ref, unlocked) !== 'before' &&
      !takenBackBefore(x),
  )
  if (isPublic || relocked) return refuse('wire_rbac_capability_unlock_unproven')
  return { kind: 'confirmed', via: 'role_defining_mutation' }
}

/** The dispatches the universe served, or `null` when its window is not proven quiet. */
function dispatchesOf(u: StateUniverse, mode: 'read' | 'write'): readonly Ref[] | null {
  if (u.kind === 'hermetic_s0_fork') return u.ledgerDispatches
  const { mutations, dispatches } = u.exclusiveWindowQuiesce
  return originQuiesceReject(mutations, mode) === null ? dispatches : null
}

export function evaluateWireRbac(input: WireRbacInput): WireRbacVerdict {
  const { view, ledger, claim } = input
  const refs = new Set(ledger.map(x => x.ref))
  if (refs.size !== ledger.length || ![...refs].every(ref => view.owns(ref)))
    return refuse('wire_rbac_ledger_unsealed')
  const r = readerOf(input)
  const a = r.arms({ probe: input.probe, anon: input.anon })
  if (!a || a.probe.principal === null || !r.served(a.probe))
    return refuse('wire_rbac_arms_unbound')
  const listed = dispatchesOf(input.universe, r.reads(a.probe) ? 'read' : 'write')
  if (listed === null) return refuse('wire_rbac_window_unquiesced')
  if (new Set(listed).size !== refs.size || !listed.every(ref => refs.has(ref)))
    return refuse('wire_rbac_ledger_unsealed')
  if (!r.isAnon(a.anon) || !r.sameRequest(a.probe, a.anon) || !r.denied(a.anon))
    return refuse('wire_rbac_anon_not_refused')
  switch (claim.kind) {
    case 'canonical_refusal':
      return judgeRefusal(input, r, a.probe, claim)
    case 'role_defining_mutation':
      return judgeMutation(input, r, a.probe, claim)
    default:
      return assertNever(claim)
  }
}
