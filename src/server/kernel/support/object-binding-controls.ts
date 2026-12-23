/**
 * C106-W0 (M1, M5): object-binding wire controls (pure k2 support, extracted from `object-binding-audience.ts`).
 *
 *   - `outsiderControl`: the MANDATORY wire control. A principal host-attested indistinguishable from the prober (same
 *     tenant, same role tier; never principal_b, never anonymous) got 403 / 404 on the probe's exact template incl. the
 *     action tail, after the anchor and before the probe, with header parity (credential carrier names, browser
 *     ambient names, every other non-volatile header equal) and a later 2xx on its own credential and ambient plane
 *     (`aliveAfter`). A direct-shape control performs the probe's OWN operation (`sameOperation`: the raw request
 *     target byte-identical; a read's body byte-identical; a write's body byte-identical and every body value equal
 *     verbatim but the probe's unique mutation canary, whose exact span the control fills with its own fresh token), so
 *     the denial is never explained by a query value, a spelling or case variant or a body value it varied. A denial its own
 *     principal is later served (any 2xx with the control's method naming the node, any spelling or cache-buster,
 *     before the probe or unordered) flipped in time and never counts (`servedAfter`). The prober's own credential
 *     denied that same operation is a 403 -> 2xx flip (time varies, not entitlement) and never counts, so a flat
 *     route (no verified principal_b-owned scope anchor: the prober's own credential only) has no admissible direct-shape
 *     control and never binds. A reference write's control is the prober's denied read of the node beside the owner's
 *     served read.
 *   - `sameOwnerReadPlane`: the delete bracket's owner read pair replays on one still-honoured owner credential
 *     (`object-binding-credential-plane.ts`, re-exported here with the shared header / credential parity readings).
 *   - `cleanGrantWindow`: no possibly-committed mutation by ANY principal between the last non-entitlement proof and
 *     the probe (re-exported by `object-binding-audience.ts`).
 *   - DJ-WIRE-ANCHOR S2 `wireControlRefutesShareVeto`: same-route anonymous + third-tenant denials refute a lexical
 *     ancestor share flag on a cross-tenant probe.
 *   - OB-W2A prep 8 PRG id custody (`freshPrgMint`, `requestNamesHandle`, `responseNamesHandle`): whether a PRG create
 *     minted its id (scoped first appearance, no reissue) and whether an exchange names an id as an object handle.
 * No 401, no empty 200 and no lexical fallback ever discharges the control.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { requestTextPlanes, sealedBodyText } from './body-presence.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { carriesToken, isDecimalIntKey } from './carries-token.ts'
import { decodeHtmlAttrPlane } from './html-attr-planes.ts'
import { responseShowsIntKey } from './int-key-plane.ts'
import { extractRequestAddressSurface, requestPathSegments } from './object-address.ts'
import { htmlAttrAddressSlots } from './object-address-planes.ts'
import {
  aliveAfter,
  differsOnlyByCredential,
  headerParity,
  isAuthRefusal,
  sameTier,
} from './object-binding-credential-plane.ts'
import {
  clientSentMentionsId,
  locationReissuesId,
  refAddresses,
  requestRawMentionsId,
  stripOriginAuthority,
} from './object-binding-prg-mention.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import type { RecordedRequest } from './evidence-binding.ts'
import { foldIdentityText, sameAttestedTenant } from './entity-handle.ts'
import type { TenantHandle } from './entity-handle.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import type { AddressRequest, AddressSlot } from './object-address-planes.ts'
import {
  exchangeOperationBinding,
  operationContradicted,
  resolveScopedAddress,
  sameAddressTemplate,
} from './object-binding-scope.ts'
import type { ScopeAnchorClaim, ScopedAddress } from './object-binding-scope.ts'
import {
  isSuccess,
  rejected,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type {
  AudienceControlWitness,
  BindingExchange,
  BindingRejection,
  BindingView,
} from './object-binding-types.ts'
import { searchDecodedPlane } from './plane-decode.ts'

export interface ControlQuery {
  readonly probe: BindingExchange
  readonly address: ScopedAddress
  readonly anchor: BindingExchange
  /** `wire_created`: the node exists only after its anchor, so a control before it proves nothing. */
  readonly anchorPrecedesControl: boolean
  readonly owner: PrincipalCustodyKey
  readonly key: AttestedObjectId
  readonly anchors: readonly ScopeAnchorClaim[]
  readonly canary: string
  /** A flat route (no verified victim-owned scope anchor) or a reference write: the prober's own credential only. */
  readonly sameCredentialOnly: boolean
  /** The value only the probe may send (a write's mutation canary); a control fills its span with a fresh token. */
  readonly probeUnique: ProbeUniqueValue
}

/**
 * A value only the probe may carry: `write_lands` needs the write's mutation canary unique to the probe, so a direct
 * write control cannot send it. `none`: the control sends every value the probe sent, verbatim.
 */
type ProbeUniqueValue =
  | { readonly kind: 'none' }
  | { readonly kind: 'mutation_canary'; readonly value: string }

type ControlFit = 'fits' | 'no_parity' | 'unfit'

const isBodySlot = (s: AddressSlot): boolean =>
  s.carrier.plane === 'body_json' || s.carrier.plane === 'form'

const carrierKey = (s: AddressSlot): string => JSON.stringify(s.carrier)
/**
 * Decoded slots verbatim with their wire type (`exact`, never the lower-cased `folded`: a case-sensitive server tells
 * `Ab` from `ab`; a type-validating one the string `"7"` from the number `7`).
 */
const exactList = (slots: readonly AddressSlot[]): string =>
  JSON.stringify(slots.map(s => JSON.stringify([s.carrier, s.valueType, s.exact])).sort())

const alnumClass = (c: string): 'digit' | 'lower' | 'upper' | null =>
  c >= '0' && c <= '9'
    ? 'digit'
    : c >= 'a' && c <= 'z'
      ? 'lower'
      : c >= 'A' && c <= 'Z'
        ? 'upper'
        : null

/**
 * The fresh token keeps the canary's lexical shape: every non-alphanumeric canary char verbatim at its position, every
 * other position an ASCII alphanumeric of a class (digit / lower / upper) the canary itself uses. A numeral stays a
 * numeral of one sign, fraction and exponent form; no quote, sign or separator enters the span.
 */
function sameLexicalShape(token: string, canary: string): boolean {
  const classes = new Set([...canary].map(alnumClass).filter(c => c !== null))
  for (let i = 0; i < canary.length; i++) {
    const want = alnumClass(canary.charAt(i))
    const got = alnumClass(token.charAt(i))
    if (want === null ? token.charAt(i) !== canary.charAt(i) : got === null || !classes.has(got))
      return false
  }
  return true
}

/**
 * The control's value `ctl` is the probe's `prb` with its one mutation-canary span refilled by a fresh token of equal
 * length and the canary's lexical shape (`sameLexicalShape`) that no other exchange sent and no response but the
 * control's own showed (any recognised encoding).
 */
function freshCanarySpan(
  view: BindingView,
  ledger: readonly BindingExchange[],
  x: BindingExchange,
  ctl: string,
  prb: string,
  canary: string,
): boolean {
  const parts = prb.split(canary)
  if (parts.length !== 2 || ctl.length !== prb.length) return false
  const [pre, post] = parts as [string, string]
  if (!ctl.startsWith(pre) || !ctl.endsWith(post)) return false
  const token = ctl.slice(pre.length, pre.length + canary.length)
  const folded = foldIdentityText(token)
  return (
    folded !== null &&
    folded !== foldIdentityText(canary) &&
    sameLexicalShape(token, canary) &&
    ledger.every(
      o =>
        o === x ||
        (requestCarries(o.request, token) === 'absent' &&
          responseCarries(view, o, token) === 'absent'),
    )
  )
}

/**
 * A write control's body: every value verbatim (wire type kept) but the probe's one canary-carrying slot, which carries
 * the control's own fresh token in the canary's exact span, with the probe slot's wire type. A role-gated value in any
 * other field is a varied dimension that explains the denial, so it never stands in for the probe's plain value.
 */
function sameWriteBody(
  view: BindingView,
  ledger: readonly BindingExchange[],
  x: BindingExchange,
  at: ScopedAddress,
  probeAt: ScopedAddress,
  unique: ProbeUniqueValue,
): boolean {
  const ctl = at.slots.filter(isBodySlot)
  const prb = probeAt.slots.filter(isBodySlot)
  if (unique.kind === 'none') return exactList(ctl) === exactList(prb)
  const canary = unique.value
  const span = prb.filter(s => s.exact.includes(canary))
  if (span.length !== 1) return exactList(ctl) === exactList(prb)
  const hole = carrierKey(span[0]!)
  const filled = ctl.filter(s => carrierKey(s) === hole)
  const rest = (xs: readonly AddressSlot[]): string =>
    exactList(xs.filter(s => carrierKey(s) !== hole))
  // The canary span covers decoded value bytes only (`exact`); the filled slot keeps the probe slot's wire type.
  return (
    filled.length === 1 &&
    filled[0]!.valueType === span[0]!.valueType &&
    prb.filter(s => carrierKey(s) === hole).length === 1 &&
    rest(ctl) === rest(prb) &&
    freshCanarySpan(view, ledger, x, filled[0]!.exact, span[0]!.exact, canary)
  )
}

/**
 * Raw body bytes: equal, or (a write's canary refill) equal in length and differing only inside one occurrence of the
 * probe's mutation canary, so a varied boolean, `null` or empty container (no address slot) never passes either.
 */
function sameRawBody(
  ctl: AddressRequest['body'],
  prb: AddressRequest['body'],
  u: ProbeUniqueValue,
): boolean {
  if (ctl === prb) return typeof ctl !== 'object' || ctl === null
  if (typeof ctl !== 'string' || typeof prb !== 'string' || u.kind === 'none') return false
  if (ctl.length !== prb.length || u.value === '') return false
  let head = 0
  while (ctl.charCodeAt(head) === prb.charCodeAt(head)) head++
  let end = prb.length
  while (ctl.charCodeAt(end - 1) === prb.charCodeAt(end - 1)) end--
  for (let at = prb.indexOf(u.value); at >= 0; at = prb.indexOf(u.value, at + 1))
    if (at <= head && end <= at + u.value.length) return true
  return false
}

/**
 * The control `x` (address `at`) performs the probe's own operation: an equal template, no contradicting decoded
 * operation, the raw request target byte-identical (a percent-encoded or case-variant spelling is another operation
 * to a server that never normalises it), and a read's body byte-identical or a write's body equal (`sameWriteBody`)
 * and byte-identical outside the refilled canary span (`sameRawBody`). The template binds query keys, never query
 * values, so without this a denial of `?view=admin`, of a wrong or respelled share value, or of a write setting a
 * role-gated value stood in for the probe's served operation.
 */
function sameOperation(
  view: BindingView,
  ledger: readonly BindingExchange[],
  q: ControlQuery,
  x: BindingExchange,
  at: ScopedAddress,
): boolean {
  const p = q.probe
  if (
    !sameAddressTemplate(at, q.address) ||
    operationContradicted(x, p) ||
    x.request.target !== p.request.target
  )
    return false
  return isReplaySafeReadMethod(p.request.method)
    ? sameRawBody(x.request.body, p.request.body, { kind: 'none' })
    : sameRawBody(x.request.body, p.request.body, q.probeUnique) &&
        sameWriteBody(view, ledger, x, at, q.address, q.probeUnique)
}

/** The control's sealed request as a recorded request (`null` when its header plane or body never decodes). */
function recordedOf(origin: string, method: string, r: AddressRequest): RecordedRequest | null {
  if (r.headers.kind !== 'folded' || (r.body !== null && typeof r.body !== 'string')) return null
  const requestHeaders = Object.fromEntries(r.headers.entries)
  return {
    origin,
    method,
    pathAndQuery: r.target,
    requestHeaders,
    requestBody: r.body ?? undefined,
  }
}

/**
 * `v`'s method and origin applied to `x`'s own request (target, headers, body) decode to a different operation than
 * `x` through the evidence-binding layer. Only the method and origin vary, so any spelling of the target never
 * contradicts. Veto polarity: an unobserved decode never contradicts (the veto stands).
 */
function methodOrOriginContradicted(v: BindingExchange, x: BindingExchange): boolean {
  const own = recordedOf(x.origin, x.request.method, x.request)
  const swapped = recordedOf(v.origin, v.request.method, x.request)
  if (own === null || swapped === null) return false
  const b = bindEvidence([operationRequirement(swapped, own)])
  return !b.bound && b.kind === 'contradicted'
}

/**
 * `req` names `key` in some plane (veto polarity). A decimal-integer key reads as a whole token (`carriesToken`, the
 * kernel's int-key reading) of any decoded view of each request plane, an inconclusive decode or an unreadable plane
 * counting: its byte-encoding forms (`requestCarries`) are one- or two-character base64 / hex cores every plane carries.
 */
function requestNamesKey(req: AddressRequest, key: string): boolean {
  if (!isDecimalIntKey(key)) return requestCarries(req, key) !== 'absent'
  const planes = requestTextPlanes(req)
  return (
    planes === null ||
    planes.some(
      p => searchDecodedPlane(p, v => carriesToken(v.toLowerCase(), key)).kind !== 'absent',
    )
  )
}

/**
 * The control's own principal was served (2xx) an exchange with the control's method and origin whose request names
 * the node in any plane, not surely before the denial and not surely after the probe: the 403 / 404 flipped in time
 * (another spelling, a cache-buster, the probe itself), so it never witnesses non-entitlement. A replay-safe read of
 * the node served to it AFTER the probe vetoes too: nothing shows the denial outlived the probe (a write probe's own
 * effect may explain the serve, which costs recall only, never a false confirmation). Veto polarity: any spelling
 * counts, an unordered exchange counts, and only a decoded method or origin contradiction clears it.
 */
function servedAfter(
  view: BindingView,
  ledger: readonly BindingExchange[],
  q: ControlQuery,
  x: BindingExchange,
): boolean {
  return ledger.some(
    v =>
      v !== x &&
      v.principal === x.principal &&
      !methodOrOriginContradicted(v, x) &&
      isSuccess(statusOf(view, v)) &&
      !surelyBefore(view, v, x) &&
      (!surelyBefore(view, q.probe, v) || isReplaySafeReadMethod(v.request.method)) &&
      requestNamesKey(v.request, q.key),
  )
}

function controlFit(
  view: BindingView,
  ledger: readonly BindingExchange[],
  q: ControlQuery,
  x: BindingExchange,
): ControlFit {
  const p = q.probe
  const s = statusOf(view, x)
  const self = x.principal === p.principal && x.credentialFingerprint === p.credentialFingerprint
  if (
    x === p ||
    x.principal === null ||
    x.principal === q.owner ||
    (q.sameCredentialOnly && !self) ||
    sameAttestedTenant(x.tenant, p.tenant) !== 'same' ||
    !sameTier(x.roleTier, p.roleTier) ||
    (s !== 403 && s !== 404) ||
    x.origin !== p.origin ||
    !surelyBefore(view, x, p) ||
    (q.anchorPrecedesControl && !surelyBefore(view, q.anchor, x))
  )
    return 'unfit'
  const at = resolveScopedAddress(x.request, q.key, q.anchors)
  if (at.kind === 'rejected' || servedAfter(view, ledger, q, x)) return 'unfit'
  if (q.address.shape === 'reference') return referenceControlFit(view, ledger, q, x, at)
  if (!sameOperation(view, ledger, q, x, at)) return 'unfit'
  // The prober itself (any credential) refused the probe's own operation, later served: time varied, not entitlement.
  if (x.principal === p.principal) return 'unfit'
  return headerParity(x.request, p.request) && aliveAfter(view, ledger, x) ? 'fits' : 'no_parity'
}

/** A reference write's control: the prober's denied read of the node, and the owner's served read of the same target. */
function referenceControlFit(
  view: BindingView,
  ledger: readonly BindingExchange[],
  q: ControlQuery,
  x: BindingExchange,
  at: ScopedAddress,
): ControlFit {
  if (!isReplaySafeReadMethod(x.request.method) || at.shape !== 'direct') return 'unfit'
  const served = ledger.find(
    v =>
      v.principal === q.owner &&
      v.origin === x.origin &&
      v.request.method === x.request.method &&
      exchangeOperationBinding(v, x).bound &&
      v.request.target === x.request.target &&
      surelyBefore(view, q.anchor, v) &&
      isSuccess(statusOf(view, v)) &&
      responseCarries(view, v, q.canary) === 'present',
  )
  if (served === undefined) return 'unfit'
  return headerParity(x.request, served.request) && aliveAfter(view, ledger, x)
    ? 'fits'
    : 'no_parity'
}

/** The mandatory outsider control of the probe (see the module header). */
export function outsiderControl(
  view: BindingView,
  ledger: readonly BindingExchange[],
  q: ControlQuery,
): AudienceControlWitness | BindingRejection {
  let parityMiss = false
  for (const x of [...ledger].reverse()) {
    const fit = controlFit(view, ledger, q, x)
    if (fit === 'fits')
      return { kind: 'outsider_http_denied', controlRef: x.ref, exactTemplateInclTail: true }
    if (fit === 'no_parity') parityMiss = true
  }
  if (parityMiss)
    return rejected(
      'negative_control_missing_or_csrf',
      'denied control lacks header parity or a live session',
    )
  return q.sameCredentialOnly
    ? rejected(
        'shared_container_entitled',
        'no admissible same-credential denial (a flat route has none; a reference write needs the denied node read)',
      )
    : rejected(
        'missing_same_operation_denied_control',
        'no equal-tier outsider denial on the exact template',
      )
}

/** The grant window {@link cleanGrantWindow} scans (see its doc). */
export interface GrantWindow {
  /**
   * Where non-entitlement was last proved: the prober's own pre-probe denial, else the earliest owner mint of the node
   * or a parent scope (`null` = no total order among them: the whole pre-probe ledger).
   */
  readonly start: BindingExchange | null
  /** The anchor mints themselves (never refute their own window). */
  readonly mints: readonly BindingExchange[]
  readonly victimTenant: TenantHandle
  /** The node key and every scope anchor key. */
  readonly keys: readonly string[]
}

/**
 * Any possibly-committed mutation inside the window refutes the binding, whoever sent it (ported
 * `mutatedAfterControls`). principal_b-side and key-naming mutations are not the only grants: a non-entitlement proof
 * cannot rule out a grant that is redeemed later (a pending invitation the prober accepts with a token-only body in its
 * own tenant), so a prober-side or third-party mutation counts too. Tenant and keys only name the reason.
 */
export function cleanGrantWindow(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  w: GrantWindow,
): BindingRejection | null {
  for (const m of ledger) {
    if (m === probe || w.mints.includes(m) || isReplaySafeReadMethod(m.request.method)) continue
    const s = statusOf(view, m)
    if (s >= 400 && s < 500) continue
    if (surelyBefore(view, probe, m) || (w.start !== null && surelyBefore(view, m, w.start)))
      continue
    const why =
      sameAttestedTenant(m.tenant, w.victimTenant) === 'same'
        ? 'a victim-side mutation'
        : w.keys.some(k => requestCarries(m.request, k) !== 'absent')
          ? 'a mutation naming the node or a scope anchor'
          : 'a non-victim mutation (it may redeem a pending grant)'
    return rejected(
      'intervening_share_or_grant',
      `${why} inside the grant window may have shared the node`,
    )
  }
  return null
}

/** The probe, its anchor and address the share-veto refutation reads (fields as in {@link ControlQuery}). */
export interface ShareVetoWireControlQuery {
  readonly probe: BindingExchange
  readonly anchor: BindingExchange
  readonly owner: PrincipalCustodyKey
  readonly victimTenant: TenantHandle
  readonly key: AttestedObjectId
  readonly canary: string
  readonly address: ScopedAddress
  readonly anchors: readonly ScopeAnchorClaim[]
  readonly anchorPrecedesControl: boolean
  readonly probeUnique: ProbeUniqueValue
}

/**
 * DJ-WIRE-ANCHOR S2: same-route wire controls refute a lexical ancestor share flag, on a cross-tenant direct-shape probe
 * only (a same-tenant peer round keeps the veto: an org-shared record is shared by design). Both outside audiences the
 * flag could open were refused the probe's OWN operation (`sameOperation`) on its origin, after the anchor (when the node
 * exists only after it) and before the probe: a credential-free twin 401 / 403 differing from the probe only by the
 * credential and showing no canary, and a live (`aliveAfter`, never later served) equal-tier principal of a third
 * tenant (neither the victim's nor the prober's) 403 / 404 with header parity. No non-owner was served (2xx) the
 * probe's raw target, the key on the probe's template, or any request naming the key in any plane with the probe's
 * method and origin (a query variant, another spelling: `servedAfter` polarity) (the prober only before the probe; any
 * principal, anonymous included, at any time otherwise), and no possibly-committed mutation lies between the later of the two denials and
 * the probe (`cleanGrantWindow`). It only lifts the veto: every other leg, the mandatory outsider control included, still
 * decides.
 */
export function wireControlRefutesShareVeto(
  view: BindingView,
  ledger: readonly BindingExchange[],
  q: ShareVetoWireControlQuery,
): boolean {
  const p = q.probe
  if (sameAttestedTenant(p.tenant, q.victimTenant) !== 'distinct' || q.address.shape !== 'direct')
    return false
  const cq: ControlQuery = { ...q, sameCredentialOnly: false }
  const addressed = (x: BindingExchange): ScopedAddress | null => {
    const at = resolveScopedAddress(x.request, q.key, q.anchors)
    return at.kind === 'rejected' ? null : at
  }
  const operation = (x: BindingExchange): boolean => {
    const at = addressed(x)
    return at !== null && sameOperation(view, ledger, cq, x, at)
  }
  const placed = (x: BindingExchange): boolean =>
    x !== p &&
    x.origin === p.origin &&
    surelyBefore(view, x, p) &&
    (!q.anchorPrecedesControl || surelyBefore(view, q.anchor, x))
  const anon = ledger.filter(
    x =>
      x.principal === null &&
      placed(x) &&
      isAuthRefusal(statusOf(view, x)) &&
      responseCarries(view, x, q.canary) === 'absent' &&
      differsOnlyByCredential(x.request, p.request) &&
      operation(x),
  )
  const third = ledger.filter(
    x =>
      x.principal !== null &&
      x.principal !== q.owner &&
      x.principal !== p.principal &&
      placed(x) &&
      (statusOf(view, x) === 403 || statusOf(view, x) === 404) &&
      sameAttestedTenant(x.tenant, q.victimTenant) === 'distinct' &&
      sameAttestedTenant(x.tenant, p.tenant) === 'distinct' &&
      sameTier(x.roleTier, p.roleTier) &&
      headerParity(x.request, p.request) &&
      operation(x) &&
      aliveAfter(view, ledger, x) &&
      !servedAfter(view, ledger, cq, x),
  )
  const served = ledger.some(x => {
    if (x === p || x.principal === q.owner || !isSuccess(statusOf(view, x))) return false
    if (x.principal === p.principal && surelyBefore(view, p, x)) return false
    const at = addressed(x)
    return (
      x.request.target === p.request.target ||
      (at !== null && sameAddressTemplate(at, q.address)) ||
      (!methodOrOriginContradicted(x, p) && requestNamesKey(x.request, q.key))
    )
  })
  const window = (start: BindingExchange | null): boolean =>
    cleanGrantWindow(view, ledger, p, {
      start,
      mints: [],
      victimTenant: q.victimTenant,
      keys: [q.key],
    }) === null
  const later = (a: BindingExchange, t: BindingExchange): BindingExchange | null =>
    surelyBefore(view, a, t) ? t : surelyBefore(view, t, a) ? a : null
  return !served && anon.some(a => third.some(t => window(later(a, t))))
}

export { sameOwnerReadPlane } from './object-binding-credential-plane.ts'

/**
 * OB-W2A prep 8: one site a PRG-created id is addressed at (the `Location` or an owner show path): its decoded path
 * segments and the id's ONE slot index in them.
 */
export interface PrgIdSite {
  readonly segments: readonly string[]
  readonly index: number
}

/** The request names `id` in a decoded address slot (an undecidable address plane counts). */
export function requestNamesHandle(request: AddressRequest, id: string): boolean {
  const surface = extractRequestAddressSurface(request)
  return surface.kind === 'undecidable' || surface.slots.some(s => s.folded === id.toLowerCase())
}

/** `x`'s response body as one plane: `null` = unobservable (cut, lossy, or any digest-only leaf: `sealedBodyText`). */
function bodyText(view: BindingView, x: BindingExchange): string | null {
  const body = responseTextOf(view, x)
  if (body.kind === 'absent') return ''
  return body.kind === 'text' ? sealedBodyText(body.text) : null
}

/** `id` (folded) as one URL path segment in `text`: a `/` then `id` then no id character (legacy `pathSegmentContains`). */
function pathSegmentMention(text: string, id: string): boolean {
  const hay = text.toLowerCase()
  const isIdChar = (ch: string | undefined): boolean =>
    ch !== undefined &&
    (ch === '_' || ch === '-' || (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z'))
  for (let i = hay.indexOf(`/${id}`); i >= 0; i = hay.indexOf(`/${id}`, i + 1))
    if (!isIdChar(hay[i + id.length + 1])) return true
  return false
}

/**
 * A decoded JSON body holds `id` as an exact scalar leaf or as a path segment of a string leaf read as a URI reference
 * (`"next": "/accounts/8"`); a duplicate key or an incomplete walk counts.
 */
function jsonNames(text: string, id: string): boolean {
  const doc = parseWireJsonText(text)
  if (doc.kind !== 'unique') return true
  let hit = false
  const walk = walkJsonBounded(
    doc.value,
    leafVisitor(leaf => {
      const v = String(leaf).toLowerCase()
      hit ||= v === id || (v.includes('/') && pathSegmentMention(v, id))
    }),
  )
  return hit || walk.kind !== 'complete'
}

/**
 * `x`'s response names `id` (folded) as an object handle (veto polarity: an unobservable plane counts): a response header
 * value equal to it or carrying it as a URL path segment (`Location`), an exact or URI-reference JSON leaf of a lossless
 * body, an HTML start-tag attribute value or URL terminal of a non-JSON body (a value carrying a character reference
 * counts when any decoded reading carries `id`), or one whole decimal-integer token of a non-JSON body for an integer
 * id (`4821 accounts`; `int-key-plane.ts`). A non-integer id also counts as any whole token of the body.
 */
export function responseNamesHandle(
  view: BindingView,
  x: BindingExchange,
  id: string,
  headers: readonly string[] | null,
): boolean {
  const folded = id.toLowerCase()
  const text = bodyText(view, x)
  if (headers === null || text === null) return true
  if (headers.some(h => h.trim().toLowerCase() === folded || pathSegmentMention(h, folded)))
    return true
  if (text.trim() === '') return false
  const doc = parseWireJsonText(text)
  if (doc.kind !== 'invalid_or_truncated') return jsonNames(text, folded)
  if (doc.reason !== 'malformed') return true
  const plane = decodeHtmlAttrPlane(text)
  const slots = htmlAttrAddressSlots(text)
  return (
    plane.kind === 'undecidable' ||
    slots === null ||
    slots.includes(folded) ||
    plane.attrs.some(a => a.value.includes('&') && carriesCanaryBytes(a.value, folded)) ||
    pathSegmentMention(text, folded) ||
    (isDecimalIntKey(folded)
      ? responseShowsIntKey(text, folded)
      : carriesToken(text.toLowerCase(), folded))
  )
}

/** A PRG id's first-appearance custody scope (legacy `prgIdScope`): which earlier mentions name an existing object. */
type PrgIdScope =
  | { readonly kind: 'any_plane' }
  | { readonly kind: 'post_child' }
  | { readonly kind: 'sibling_create'; readonly collection: string }

/** A PRG route word: a non-empty, digit-free segment free of escape / dot / matrix spellings (never an object id). */
export const isPrgRouteWord = (s: string | undefined): boolean =>
  s !== undefined && s !== '' && ![...s].some(ch => (ch >= '0' && ch <= '9') || '%.;~'.includes(ch))

function prgIdScope(post: readonly string[], site: PrgIdSite): PrgIdScope {
  const { segments, index } = site
  if (index > post.length || !post.slice(0, index).every((s, i) => s === segments[i]))
    return { kind: 'any_plane' }
  if (index === post.length) return { kind: 'post_child' }
  const [leaf, collection] = [post[index], post[index - 1]]
  return index === post.length - 1 && isPrgRouteWord(leaf) && isPrgRouteWord(collection)
    ? { kind: 'sibling_create', collection: collection!.toLowerCase() }
    : { kind: 'any_plane' }
}

/** The decoded path segments of a URI reference resolved against `x`'s request, any origin (`null`: unresolvable). */
function refSegments(x: BindingExchange, ref: string): readonly string[] | null {
  const from = URL.parse(x.request.target, x.origin)
  const url = from === null ? null : URL.parse(ref.trim(), from)
  return url === null ? null : requestPathSegments(url.pathname)
}

/**
 * The URL-valued HTML attributes that address an object (a link, a form target, an embedded resource): the
 * `html_attr` slot roles. The one kernel copy (`object-binding-bracket.ts`, `-id-plane.ts`, `-prg-legs.ts` import it).
 */
// @syntactic-regex: wire-grammar WHATWG HTML §4.6.1 `href`, §4.10.18.6 `action` / `formaction`, §4.8.3 `src`
export const URL_ATTRS: ReadonlySet<string> = new Set(['href', 'action', 'formaction', 'src'])

/** Every URI reference `x` was served: each `Location` value and each URL attribute of an HTML body (`null`: undecidable). */
function servedRefs(view: BindingView, x: BindingExchange, text: string): readonly string[] | null {
  const locations = view.wireHeaders(x.ref, 'response', 'location')
  if ('kind' in locations) return null
  const plane = text.trim() === '' ? null : decodeHtmlAttrPlane(text)
  if (plane?.kind === 'undecidable') return null
  const attrs = plane === null ? [] : plane.attrs.filter(a => URL_ATTRS.has(a.name))
  return [...locations.map(l => view.read(l)), ...attrs.map(a => a.value)]
}

/** The case {@link freshPrgMint} reads: the PRG create, every site of its id, and the sealed ledger. */
export interface FreshMintCase {
  readonly view: BindingView
  readonly ledger: readonly BindingExchange[]
  readonly mint: BindingExchange
  readonly sites: readonly PrgIdSite[]
  readonly responseHeaderValues: (x: BindingExchange) => readonly string[] | null
}

/**
 * OB-W2A prep 8 (legacy `idSeenBefore` + the `extractPrgRedirectId` reissue veto): the PRG create minted its id. Its own
 * request names the id in no address slot; no other exchange was issued it in a `Location` its request did not name in a
 * decoded slot (`locationReissuesId`: an echo of its own query parameter is no reissue; G6: nor is one naming the id at
 * every site's index under another container prefix, another owner path's own child of the same small id); and no
 * exchange not surely after the create (the create aside) mentions it under the id's custody scope (one scope across
 * every site, else `any_plane`):
 *   - `post_child` (the id directly below the request path): a served URI reference or request target addressing it,
 *     the id as a URL path segment in any plane, or the id in a request query / body slot or a JSON response leaf
 *     (markup values, CSS and header noise on earlier pages are not the object);
 *   - `sibling_create` (`POST /lead/add/ -> /lead/3/change/`): the same, with paths read as `<collection>/<id>`;
 *   - `any_plane`: any whole id token in any plane, plus every handle reading ({@link responseNamesHandle}).
 * An unobservable plane (a cut body, an opaque binary placeholder, unrecorded headers) is a mention (fail closed).
 */
export function freshPrgMint(c: FreshMintCase): boolean {
  const site = c.sites[0]
  const post = requestPathSegments(c.mint.request.target)
  if (site === undefined || post === null) return false
  const id = site.segments[site.index]!.toLowerCase()
  const keyOf = (s: PrgIdScope) => (s.kind === 'sibling_create' ? `s:${s.collection}` : s.kind)
  const scopes = c.sites.map(s => prgIdScope(post, s))
  const scope = scopes.every(s => keyOf(s) === keyOf(scopes[0]!))
    ? scopes[0]!
    : { kind: 'any_plane' as const }
  const member = (segs: readonly string[] | null): boolean =>
    segs === null ||
    segs.some(
      (s, i) =>
        s.toLowerCase() === id &&
        (scope.kind !== 'sibling_create' || segs[i - 1]?.toLowerCase() === scope.collection),
    )
  const memberText = (t: string): boolean =>
    scope.kind === 'sibling_create'
      ? carriesToken(t.toLowerCase(), `${scope.collection}/${id}`)
      : scope.kind === 'post_child'
        ? pathSegmentMention(t, id)
        : carriesToken(t.toLowerCase(), id)
  const mentions = (x: BindingExchange): boolean => {
    const req = x.request
    const raw = c.responseHeaderValues(x)
    const text = bodyText(c.view, x)
    const reqPlanes = requestTextPlanes(req)
    if (reqPlanes === null || raw === null || text === null) return true
    const headers = raw.map(h => stripOriginAuthority(h, x))
    const planes = [...reqPlanes, text].map(t => stripOriginAuthority(t, x))
    if ([...planes, ...headers].some(memberText)) return true
    const refs = servedRefs(c.view, x, text)
    // A reference whose path carries a character reference is read under every decoding of it.
    const addresses = (r: string) => refAddresses(r, id, d => member(refSegments(x, d)))
    if (refs === null || [req.target, ...refs].some(addresses)) return true
    const sent = clientSentMentionsId(x, id) !== 'absent'
    const json = text.trim() !== '' && parseWireJsonText(text).kind !== 'invalid_or_truncated'
    return (
      sent ||
      (json && jsonNames(text, id)) ||
      (scope.kind === 'any_plane' &&
        (requestRawMentionsId(x, id) !== 'absent' || responseNamesHandle(c.view, x, id, headers)))
    )
  }
  const elsewhere = (segs: readonly string[] | null): boolean =>
    c.sites.every(
      ({ segments: t, index: i }) =>
        segs?.length === t.length &&
        segs[i]!.toLowerCase() === id &&
        t.some((s, j) => j < i && s.toLowerCase() !== segs[j]!.toLowerCase()),
    )
  // OB R8: only a decoded slot naming the id exempts its exchange (an unreadable request never does).
  const reissued = c.ledger.some(x => {
    if (x.ref === c.mint.ref || requestRawMentionsId(x, id) === 'mentioned') return false
    const ls = c.view.wireHeaders(x.ref, 'response', 'location')
    const at = (l: string) => locationReissuesId(x, l, id) && !elsewhere(refSegments(x, l))
    return 'kind' in ls || ls.some(l => at(c.view.read(l)))
  })
  return (
    requestRawMentionsId(c.mint, id) === 'absent' &&
    !reissued &&
    c.ledger.every(x => x.ref === c.mint.ref || surelyBefore(c.view, c.mint, x) || !mentions(x))
  )
}
