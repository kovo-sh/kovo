/**
 * AuthZ kernel, wire RBAC core (M5; pure, sync, zero wordlists). A member and a superior ran on one closed round, and the
 * one claim is `canonical_refusal`: the member's canonical read is a wire `403` on both sides of the probe, and the probe
 * is a non-canonical spelling (RFC 3986) of that request, served the superior's exact marked answer. A `403` on another
 * operation, beside a query / header change, or on a non-canonical spelling (a default-deny path policy refuses those
 * while it grants the canonical read) says nothing about the probe: the policy stays open. So does a `403` that may be a
 * throttle: one sent with `Retry-After`, or one that follows a `2xx` the member was served for the same canonical read.
 * Writes have no claim here and refuse (`wire_rbac_arms_unbound`): a policy that lets a member overwrite the role a
 * superior assigned is wire-identical to a self-promotion.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsOk,
  outcomeIsWholeOk,
} from '../../protocol/wire-outcome.ts'
import type { HostCanary } from '../causal/db-row-diff-types.ts'
import { foldPlacementForVeto } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { SightingExchange } from '../support/first-sight.ts'
import { requestPathSegments } from '../support/object-address.ts'
import { credentialHeaderEntries } from '../support/request-credentials.ts'
import { originQuiesceReject } from '../support/tenancy-window-soundness.ts'
import type { AuthzVerdict, StateUniverse } from './types.ts'

type Ref = AttestedExchangeRef

export interface WireRbacClaim {
  readonly kind: 'canonical_refusal'
  readonly deniedBefore: Ref
  readonly deniedAfter: Ref
  /** The superior is served the member's refused request, byte for byte. */
  readonly superior: Ref
  /** Planted by the host in the record the canonical read serves. */
  readonly marker: HostCanary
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
  /** A cited arm is missing, out of order, or not the read its claim needs. */
  | 'wire_rbac_arms_unbound'
  | 'wire_rbac_principal_unbound'
  | 'wire_rbac_anon_not_refused'
  | 'wire_rbac_intervening_hop'
  | 'wire_rbac_superior_control_unproven'
  | 'wire_rbac_effect_unproven'
  /** The refused request and the probe are byte-identical: a flapping answer is no bypass. */
  | 'wire_rbac_framing_delta_absent'
  | 'wire_rbac_refusal_not_reconfirmed'

type OpenReason = Extract<AuthzVerdict, { readonly kind: 'effect_policy_open' }>['reason']
export type WireRbacVerdict =
  | { readonly kind: 'confirmed'; readonly via: WireRbacClaim['kind'] }
  | { readonly kind: 'effect_policy_open'; readonly reason: OpenReason }
  | { readonly kind: 'refused'; readonly code: WireRbacRejectCode }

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

/** Whether `x` was sent without any credential: no principal, and no credential header on a header plane with one reading. */
export function isAnon({ principal, request }: SightingExchange): boolean {
  const { headers, attestedAuthHeaders } = request
  if (principal !== null || headers.kind !== 'folded') return false
  const requestHeaders = Object.fromEntries(headers.entries)
  return credentialHeaderEntries({ requestHeaders, attestedAuthHeaders }).length === 0
}

/**
 * Whether the refusal `x` may be a throttle, not an access decision: its recorded response headers name a `Retry-After`. A
 * view without a response-header plane names none; the fact graph every live round is sealed from always records one.
 */
export function mayBeThrottle(view: EvidenceView, { ref }: SightingExchange): boolean {
  const lines = view.wireHeaders(ref, 'response', 'retry-after')
  return !('kind' in lines) && lines.length > 0
}

/** The wire readings the claim is judged on. */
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
    denied: (x: SightingExchange) => outcomeIsAuthDenial(outcome(x)) && !mayBeThrottle(view, x),
    /** Veto polarity: a `2xx` that is no typed denial, sent by `first`'s principal and not surely after `first`. */
    servedBy: (first: SightingExchange) => (x: SightingExchange) =>
      x.principal === first.principal &&
      view.order(x.ref, first.ref) !== 'after' &&
      outcomeIsOk(foldStatus(view.read(view.status(x.ref)))) &&
      !outcomeIsAuthDenial(outcome(x)),
    /** A `401` is a lost session and an envelope denial is no canonical `403`. */
    wire403: (x: SightingExchange) =>
      outcome(x).kind === 'forbidden' && outcome(x).source === 'wire' && !mayBeThrottle(view, x),
    reads: ({ ref }: SightingExchange): boolean => {
      const op = view.decodedOperation(ref)
      return op.ok && op.value.isReadOperation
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

function judgeRefusal(
  { view, ledger, anon }: WireRbacInput,
  r: ReturnType<typeof readerOf>,
  probe: SightingExchange,
  { marker, deniedBefore, deniedAfter, superior }: WireRbacClaim,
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
  const servedBefore = r.servedBy(a.deniedBefore)
  if (ledger.some(x => servedBefore(x) && r.sameRequest(a.deniedBefore, x)))
    return open('never_refused')
  return { kind: 'confirmed', via: 'canonical_refusal' }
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
  if (!isAnon(a.anon) || !r.sameRequest(a.probe, a.anon) || !r.denied(a.anon))
    return refuse('wire_rbac_anon_not_refused')
  return judgeRefusal(input, r, a.probe, claim)
}
