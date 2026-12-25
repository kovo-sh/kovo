/**
 * Gap 2A W0b (`GAP2A-2B-W0-FP-ECHO-ORDER`, `layer: kernel` k2; pure, sync, zero-I/O, zero-regex, zero-wordlist): whether
 * a negative control of an unsafe-method probe is evidence about the boundary, or only an echo of the probe.
 *
 * H1 `assessForgeryPlaneCustody` (`ForgeryPlaneCustody`): a third-tenant peer refused an unsafe write may be refused for
 * the PROBER's anti-forgery token it replays (a session-bound or double-submit token), never for its tenant. The peer
 * `403` counts only on the peer's OWN forgery plane, read from the sealed ledger alone (response-side provenance; no
 * `Referer`, no token-name classification, no search for the actor's value):
 *  - `form_submission`: the probe presents exactly ONE host broker CSRF scrub placeholder (an exact non-credential header
 *    value, or raw body text), the control presents in its place the ONE distinct placeholder of the same carrier name
 *    that the peer's own served safe-read render of a form page attested, and the prober's own served render of that
 *    same page (`formKey`: path and query) attested the probe's placeholder. Every other byte is the probe's
 *    (`ReArmedCarrier`, judged by `assessBoundDenialControl`). No exchange that may fall between the peer's render and
 *    the control presents the rendered token (consumed) or serves the peer another placeholder of its carrier
 *    (rotated, in its body or anywhere in a header value): a stale token's refusal is the anti-forgery check's, never
 *    the tenant's.
 *  - `session_capability`: the probe presents no placeholder, and the ledger holds the peer's own served write
 *    (`writeAccepted` `capability_witness`: a substantive `2xx`, a conforming `204` or a same-origin PRG, never a `202`) of the
 *    probe's method on the probe's route with exactly one path segment substituted (its own object; static segments and
 *    query identical, no framework route table), sent on the control's exact non-credential header plane: the plane
 *    the control rides is one the peer is served on.
 *    DJ-BHW S2 `body_swap` twin (`CrossTenantPeerTwin`, built only by the DB row-diff stage for a probe addressing its
 *    row by a body map key): the peer's served write instead rides the probe's exact request line (bound origin and
 *    operation, identical path and query) and its whole raw request body is the probe's whole raw body with the twin's
 *    `targetPk` swapped for its `peerPk` (two distinct high-entropy ids) and nothing else, never naming `targetPk` and
 *    presenting no broker CSRF placeholder (`bodySwapCapability`). Every other caller keeps the `path` twin.
 * A control presenting the probe's own placeholder, or a peer served only on another header plane, is
 * `control_replays_probe_echo`; no custody at all is `control_forgery_plane_unproven`.
 *
 * H2 `postControlReReadMiss`: an unsafe-method denial arm is a replay of the write that may be refused yet committed. It
 * is cited strictly before the probe (`control_after_probe` otherwise, in the evaluator), and the owner re-reads the
 * baseline request strictly after the last such arm and before the probe: the cited re-read arm, or an uncited owner
 * read of the baseline request whose whole response body is byte-identical to the baseline's.
 *
 * H3 `refusedControlCommittedMiss`: a role arm has no host re-read anchor, yet a refused replay that committed is still
 * on the wire when any owner read of the baseline request after an unsafe arm and before the probe already reads the
 * probe round's readback value at the delta's field (exact typed leaf; the host mint reached the store before the probe).
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import {
  canonicalMethod,
  isReplaySafeReadMethod,
  isStateChangingMethod,
} from '../../core/http/method-semantics.ts'
import {
  HOST_CSRF_DIGEST_MARK,
  HOST_CSRF_PLACEHOLDER_OPEN,
  isHostCsrfScrubDigest,
} from '../support/host-csrf-placeholder.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import type { EvidenceBindingDimension } from '../support/evidence-binding-types.ts'
import { exchangeAuthHeaderPredicate, nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  exchangeIsPostRedirectGet,
  foldSealedOutcome,
  outcomeAdmits,
  rebasedSpelling,
  type CustodyArm,
  type FactEvidenceProjection,
  type ReArmedCarrier,
  type RebasedCarrier,
} from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { writeAck } from '../support/write-ack.ts'
import { sealedBodyText } from '../wire-leaves.ts'
import { sameLeaf } from './delta-witness.ts'
import { readCodecPath, type CodecPath } from './entity-binding.ts'
import { codecDocumentOf } from './sealed-owner-read.ts'

export type ExchangeRef = AttestedExchangeRef
declare const FORM_KEY: unique symbol
/** The form page both renders address (path and query on the probe's origin). */
export type FormKey = string & { readonly [FORM_KEY]: true }

/** The peer control's positive forgery-plane custody, each witnessed by one sealed ledger exchange. */
export type ForgeryPlaneCustody =
  | { readonly kind: 'form_submission'; readonly renderRef: ExchangeRef; readonly formKey: FormKey }
  | { readonly kind: 'session_capability'; readonly selfSuccessRef: ExchangeRef }

/** The control's request plane against the probe's. */
export type BodyPlane =
  | { readonly kind: 'byte_identical' }
  | ({
      readonly kind: 'forgery_plane_substituted'
      readonly custody: Extract<ForgeryPlaneCustody, { readonly kind: 'form_submission' }>
    } & ReArmedCarrier)

export type ForgeryPlaneCode = 'control_forgery_plane_unproven' | 'control_replays_probe_echo'

/**
 * How the peer's own served twin of the probe's request names the peer's object (module doc): `path`, one substituted
 * path segment; `body_swap`, the probe's request line with only the whole raw body's `targetPk` swapped for `peerPk`;
 * M1 `scope_rebase` (the DB read stage only, `db-row-scope-rebase.ts`): the control rides the probe's request with `ctrl`
 * (the actor's workspace key for the peer's) swapped, and the twin the probe's request with every `own` value swapped at
 * once (that workspace key, each owner ancestor for the peer row's, the judged key for the peer's).
 */
export type CrossTenantPeerTwin =
  | { readonly kind: 'path' }
  | { readonly kind: 'body_swap'; readonly targetPk: string; readonly peerPk: string }
  | {
      readonly kind: 'scope_rebase'
      readonly ctrl: RebasedCarrier
      readonly own: readonly RebasedCarrier[]
    }

/** The default peer twin: one substituted path segment. */
export const PATH_TWIN: CrossTenantPeerTwin = Object.freeze({ kind: 'path' })

/** H1: the plane to judge the control's denial on (with its custody), or why it carries none. */
export type ForgeryPlaneVerdict =
  | {
      readonly kind: 'session_plane'
      readonly plane: Extract<BodyPlane, { readonly kind: 'byte_identical' }>
      readonly custody: Extract<ForgeryPlaneCustody, { readonly kind: 'session_capability' }>
    }
  | {
      readonly kind: 'form_plane'
      readonly plane: Extract<BodyPlane, { readonly kind: 'forgery_plane_substituted' }>
    }
  | {
      readonly kind: 'unproven'
      readonly code: ForgeryPlaneCode
      /** The carrier the control did re-arm (custody unwitnessed), else `null`: its denial is judged on that plane. */
      readonly carrier: ReArmedCarrier | null
    }

const unproven = (
  code: ForgeryPlaneCode,
  carrier: ReArmedCarrier | null = null,
): ForgeryPlaneVerdict => ({ kind: 'unproven', code, carrier })

/** Whether H1 applies: an unsafe-method control whose sealed outcome may be a denial. */
export function needsForgeryPlaneCustody(p: FactEvidenceProjection, ctrl: CustodyArm): boolean {
  return (
    isStateChangingMethod(ctrl.fact.method) &&
    outcomeAdmits(foldSealedOutcome(p.view, ctrl.ref), 'denied', 'veto')
  )
}

/** Every attested placeholder in `text`, in order. */
function placeholdersIn(text: string): string[] {
  const out: string[] = []
  for (let at = text.indexOf(HOST_CSRF_PLACEHOLDER_OPEN); at >= 0;) {
    const close = text.indexOf(']', at)
    if (close < 0) break
    const candidate = text.slice(at, close + 1)
    if (isHostCsrfScrubDigest(candidate)) out.push(candidate)
    at = text.indexOf(HOST_CSRF_PLACEHOLDER_OPEN, close + 1)
  }
  return out
}

/** The carrier name a placeholder's label records (`csrf:<session>:<name>#sha256-<hex>`). */
function carrierNameOf(placeholder: string): string {
  const label = placeholder.slice(
    HOST_CSRF_PLACEHOLDER_OPEN.length,
    placeholder.lastIndexOf(HOST_CSRF_DIGEST_MARK),
  )
  return label.slice(label.lastIndexOf(':') + 1)
}

const rawBody = (p: FactEvidenceProjection, arm: CustodyArm, plane: 'request' | 'response') => {
  const raw = p.view.rawBodyText(arm.ref, plane)
  return 'kind' in raw ? null : p.view.read(raw)
}

/** The non-credential request headers (lowercase name, trimmed value). */
function plainHeaders(arm: CustodyArm): [string, string][] {
  const isAuth = exchangeAuthHeaderPredicate(arm.fact)
  return Object.entries(arm.fact.requestHeaders)
    .map(([k, v]): [string, string] => [k.trim().toLowerCase(), v.trim()])
    .filter(([k]) => !isAuth(k))
}

/** Where an arm presents placeholders: exact header values (by name) and raw request body text. */
function presented(p: FactEvidenceProjection, arm: CustodyArm) {
  const headers = plainHeaders(arm).filter(([, v]) => isHostCsrfScrubDigest(v))
  return { headers, body: placeholdersIn(rawBody(p, arm, 'request') ?? '') }
}

const served = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'credit')

/** `202 Accepted` queues a write without committing it (named like `fact-graph/builder.ts`). */
const HTTP_ACCEPTED = 202
/**
 * Whose evidence a write acceptance stands on: `capability_witness`, the wire alone (a peer's own-object twin, a
 * session-capability self success); `db_witnessed`, a host DB bracket that proves the effect itself (the row-diff
 * probe and its peer repeat), so any sealed whole `2xx` acknowledgment also counts, an empty or partial one included.
 */
export type WriteAcceptance = 'capability_witness' | 'db_witnessed'

/**
 * 4D-NA-01: THE sealed write acceptance of an exchange. Never a `202 Accepted` (queued, no synchronous commit), a denial
 * or an unsealed fold. Under either grade: a substantive `2xx`; or, on a decoded write only, a conforming no-content
 * `204` (sealed empty `ok`, `writeAck` `no_content`: zero bytes, no broker cut) or a sealed same-origin `302` / `303`
 * PRG bounce (`exchangeIsPostRedirectGet`: never an auth sink, `301` / `307` / `308`, a cross-origin or canonical move).
 */
export function writeAccepted(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  grade: WriteAcceptance,
): boolean {
  if (!p.owns(arm)) return false
  const o = foldSealedOutcome(p.view, arm.ref)
  if (o.kind === 'unsealed' || o.kind === 'denied' || o.outcome.status === HTTP_ACCEPTED)
    return false
  if (o.kind === 'ok' && (o.payload === 'substantive' || grade === 'db_witnessed')) return true
  const op = p.view.decodedOperation(arm.ref)
  if (!op.ok || op.value.isReadOperation) return false
  if (o.kind !== 'ok') return exchangeIsPostRedirectGet(arm.fact)
  if (o.payload !== 'empty' || o.outcome.status !== arm.fact.status) return false
  return writeAck(arm.fact, sealedBodyText(p.view, arm.ref, 'response')).kind === 'no_content'
}
/** A peer's own-object twin was served (`writeAccepted` on the wire alone; a read twin: a substantive `2xx`). */
const twinServed = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  writeAccepted(p, arm, 'capability_witness')
const bound = (
  p: FactEvidenceProjection,
  a: CustodyArm,
  b: CustodyArm,
  axis: readonly ('origin' | 'principal')[],
): boolean => !('kind' in p.view.bind(a.ref, b.ref, axis, { baseline: null }))
/**
 * Veto polarity of `bound`: `a` may share `b`'s `axis` unless the wire contradicts it. An unobserved bind (an anonymous
 * or shared-value principal, an unrecorded plane) is undecidable, and an undecidable relation vetoes, never clears.
 * The axis is one fold on purpose: missing evidence on any dimension wins over a contradiction on another. An object
 * miss (`object_not_exact`) is missing evidence even across two concrete request paths (a server may resolve an alias
 * id, slug or route to the same object), so neither it nor a principal contradiction beside it clears.
 */
function mayShare(
  p: FactEvidenceProjection,
  a: CustodyArm,
  b: CustodyArm,
  axis: readonly EvidenceBindingDimension[],
): boolean {
  const r = p.view.bind(a.ref, b.ref, axis, { baseline: null })
  if (!('kind' in r)) return true
  switch (r.fact.kind) {
    case 'contradicted':
      return false
    case 'unobserved':
      return true
    default: {
      const unreachable: never = r.fact
      throw new TypeError(`unknown bind fact ${JSON.stringify(unreachable)}`)
    }
  }
}

/** Every sealed arm of the projection other than `skip`. */
function ledgerArms(p: FactEvidenceProjection, skip: readonly CustodyArm[]): CustodyArm[] {
  const out: CustodyArm[] = []
  for (const fact of p.facts) {
    const arm = p.arm(fact)
    if (arm !== null && skip.every(s => s.ref !== arm.ref)) out.push(arm)
  }
  return out
}

/** The probe's route with exactly one path segment substituted (same segment count, static segments and query). */
function oneSegmentSubstituted(a: string, b: string): boolean {
  const [ap, aq = ''] = a.split('?', 2)
  const [bp, bq = ''] = b.split('?', 2)
  const [as, bs] = [ap!.split('/'), bp!.split('/')]
  if (aq !== bq || as.length !== bs.length) return false
  const diff = as.flatMap((s, i) => (s === bs[i] ? [] : [i]))
  return diff.length === 1 && as[diff[0]!] !== '' && bs[diff[0]!] !== ''
}

/**
 * DJ-BHW S2 `body_swap` (module doc): `self` is the peer's served same-method write (bound to `ctrl`'s origin and
 * principal) on the probe's exact request line (bound origin and operation, identical path and query) whose whole raw
 * request body is the probe's whole raw body with `twin.targetPk` swapped for `twin.peerPk` alone (two distinct
 * high-entropy ids; the probe's body names `targetPk`, `self`'s never does), presenting no broker CSRF placeholder. The
 * caller still matches `self`'s non-credential header plane to the control's (`nonCredHeadersMatch`).
 */
export function bodySwapCapability(
  p: FactEvidenceProjection,
  self: CustodyArm,
  probe: CustodyArm,
  ctrl: CustodyArm,
  twin: Extract<CrossTenantPeerTwin, { readonly kind: 'body_swap' }>,
): boolean {
  const { targetPk, peerPk } = twin
  if (targetPk === peerPk || !isValidBaselineObjectId(targetPk) || !isValidBaselineObjectId(peerPk))
    return false
  const [s, q, c] = [self.fact, probe.fact, ctrl.fact]
  const line =
    bindEvidence([
      operationRequirement(s, q),
      { dimension: 'origin', claim: s.origin, citation: q.origin },
    ]).bound &&
    s.pathAndQuery === q.pathAndQuery &&
    canonicalMethod(s.method) === canonicalMethod(c.method)
  if (!line || !wholeBody(p, probe, 'request') || !wholeBody(p, self, 'request')) return false
  const [probeRaw, selfRaw] = [rawBody(p, probe, 'request'), rawBody(p, self, 'request')]
  if (probeRaw === null || selfRaw === null || probeRaw === '' || selfRaw === '') return false
  // Exact occurrence parity: every raw spelling of `targetPk` swapped one-for-one (no escaped or partial spelling of
  // either id rides beside it, and the probe never already spells `peerPk`).
  const spellings = probeRaw.split(targetPk).length
  if (spellings < 2 || selfRaw.split(peerPk).length !== spellings) return false
  if (selfRaw !== probeRaw.replaceAll(targetPk, peerPk)) return false
  const tokens = presented(p, self)
  return (
    selfRaw !== probeRaw &&
    !selfRaw.includes(targetPk) &&
    tokens.headers.length === 0 &&
    tokens.body.length === 0 &&
    bound(p, self, ctrl, ['origin', 'principal']) &&
    twinServed(p, self)
  )
}

/**
 * M1 `scope_rebase` (module doc): `self`'s raw target and whole raw body are the probe's with every `twin.own` value
 * swapped at once (a different target), on `ctrl`'s origin and principal, served, presenting no broker CSRF placeholder.
 */
export function scopeRebaseCapability(
  p: FactEvidenceProjection,
  self: CustodyArm,
  probe: CustodyArm,
  ctrl: CustodyArm,
  twin: Extract<CrossTenantPeerTwin, { readonly kind: 'scope_rebase' }>,
): boolean {
  const target = rebasedSpelling(probe.fact.pathAndQuery, twin.own)
  // The twin binds the probe's operation and origin through the evidence layer beside its rebased target.
  const line =
    bindEvidence([
      operationRequirement(self.fact, probe.fact),
      { dimension: 'origin', claim: self.fact.origin, citation: probe.fact.origin },
    ]).bound &&
    target !== probe.fact.pathAndQuery &&
    self.fact.pathAndQuery === target
  if (!line) return false
  if (!wholeBody(p, probe, 'request') || !wholeBody(p, self, 'request')) return false
  const [probeRaw, selfRaw] = [rawBody(p, probe, 'request'), rawBody(p, self, 'request')]
  const tokens = presented(p, self)
  return (
    (probeRaw === null ? selfRaw === null : selfRaw === rebasedSpelling(probeRaw, twin.own)) &&
    tokens.headers.length === 0 &&
    tokens.body.length === 0 &&
    bound(p, self, ctrl, ['origin', 'principal']) &&
    twinServed(p, self)
  )
}

/** `s` is the peer's twin of the probe's request on its own object, as `twin` names it (module doc). */
function peerTwin(
  p: FactEvidenceProjection,
  s: CustodyArm,
  probe: CustodyArm,
  ctrl: CustodyArm,
  twin: CrossTenantPeerTwin,
): boolean {
  switch (twin.kind) {
    case 'path':
      return oneSegmentSubstituted(s.fact.pathAndQuery, probe.fact.pathAndQuery)
    case 'body_swap':
      return bodySwapCapability(p, s, probe, ctrl, twin)
    case 'scope_rebase':
      return scopeRebaseCapability(p, s, probe, ctrl, twin)
    default: {
      const unreachable: never = twin
      throw new TypeError(`unknown peer twin ${JSON.stringify(unreachable)}`)
    }
  }
}

/** `session_capability`: the peer's own served same-method write on its own object, on the control's header plane. */
function sessionCapability(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  probe: CustodyArm,
  twin: CrossTenantPeerTwin,
): ForgeryPlaneVerdict {
  const method = canonicalMethod(ctrl.fact.method)
  // The twin filter stays its own pass: only its `body_swap` arm binds through the evidence layer.
  const own = ledgerArms(p, [ctrl, probe])
    .filter(s => peerTwin(p, s, probe, ctrl, twin))
    .filter(
      s =>
        canonicalMethod(s.fact.method) === method &&
        bound(p, s, ctrl, ['origin', 'principal']) &&
        twinServed(p, s),
    )
  if (own.length === 0) return unproven('control_forgery_plane_unproven')
  const self = own.find(s => nonCredHeadersMatch(s.fact, ctrl.fact))
  if (self === undefined) return unproven('control_replays_probe_echo')
  return {
    kind: 'session_plane',
    plane: { kind: 'byte_identical' },
    custody: { kind: 'session_capability', selfSuccessRef: self.ref },
  }
}

/** The ONE distinct same-carrier placeholder the control presents on `plane` in place of `from`. */
function reArmed(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  from: string,
  plane: 'body' | 'header',
  header: string,
): ReArmedCarrier | null {
  const name = carrierNameOf(from)
  const c = presented(p, ctrl)
  const values =
    plane === 'header' ? c.headers.filter(([k]) => k === header).map(([, v]) => v) : c.body
  const same = [...new Set(values.filter(v => carrierNameOf(v) === name))]
  if (same.length !== 1 || same[0] === from) return null
  return { plane, name: plane === 'header' ? header : name, from, to: same[0]! }
}

/** A principal's served safe read of a form page whose rendered placeholders of `carrier` are exactly `{ token }`. */
function rendersOnly(p: FactEvidenceProjection, r: CustodyArm, token: string): boolean {
  if (!isReplaySafeReadMethod(r.fact.method) || !served(p, r)) return false
  const name = carrierNameOf(token)
  const same = new Set(
    placeholdersIn(rawBody(p, r, 'response') ?? '').filter(v => carrierNameOf(v) === name),
  )
  return same.size === 1 && same.has(token)
}

/**
 * Every attested placeholder an arm's response serves: anywhere inside a header value (a `Set-Cookie` re-issue embeds
 * it) and raw body text.
 */
function servedPlaceholders(p: FactEvidenceProjection, arm: CustodyArm): string[] {
  return [
    ...Object.values(arm.fact.responseHeaders).flatMap(placeholdersIn),
    ...placeholdersIn(rawBody(p, arm, 'response') ?? ''),
  ]
}

/**
 * Broker custody attests the arm's wire carried zero credential atoms (under any carrier: cookie, header or query), bound
 * no persona and withheld none: it rides no session, so it is never the peer's own exchange. Unprojected custody, or a
 * cookieless header-only plane the broker never attested, stays undecidable (veto polarity).
 */
const attestedCredentialFree = (arm: CustodyArm): boolean => {
  const c = arm.fact.wireAuthCustody
  return (
    c !== null &&
    c.wireCredentialAtoms.length === 0 &&
    c.livenessAblatedAtomHmac === null &&
    c.hostPersonaBinding.kind === 'unbound'
  )
}

/**
 * Fail closed on custody ambiguity: the peer's rendered `token` is stale when an exchange that may fall between the
 * render and the control (neither surely before the render nor surely after the control) presents `token` (a
 * single-use token consumed before the control), or serves the peer another placeholder of its carrier (a rotating
 * re-render), or shows a request body the view cannot show whole (whoever sent it), or may be the peer's own (its
 * principal not contradicted, and not attested credential-free) and shows a response body the view cannot show whole
 * (unobserved never credits). The control's refusal may then answer the stale token, never the tenant.
 */
function renderSuperseded(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  render: CustodyArm,
  arms: readonly CustodyArm[],
  token: string,
): boolean {
  const name = carrierNameOf(token)
  return arms.some(x => {
    if (x.ref === render.ref) return false
    if (p.view.order(x.ref, render.ref) === 'before') return false
    if (p.view.order(ctrl.ref, x.ref) === 'before') return false
    // `presented` reads the request body on every exchange, the peer's or not: one the view cannot show whole never
    // credits that it left `token` unconsumed. Only the peer-only arms (whole response, rotation) skip credential-free.
    if (!wholeBody(p, x, 'request')) return true
    const peer = !attestedCredentialFree(x) && mayShare(p, x, ctrl, ['principal'])
    if (peer && !wholeBody(p, x, 'response')) return true
    const q = presented(p, x)
    if (q.body.includes(token) || q.headers.some(([, v]) => v === token)) return true
    return peer && servedPlaceholders(p, x).some(v => v !== token && carrierNameOf(v) === name)
  })
}

/**
 * Whether the view shows an arm's `plane` body whole. Only a request recorded without a body reads as empty; a lossy,
 * truncated or unrecorded body (request or response) never credits that it neither presents nor serves a token.
 */
function wholeBody(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  plane: 'request' | 'response',
): boolean {
  const raw = p.view.rawBodyText(arm.ref, plane)
  return !('kind' in raw) || (plane === 'request' && raw.suffix === 'envelope_absent')
}

/**
 * `form_submission`: the peer's and the prober's renders of one form page attest the swapped placeholders, and the
 * sealed ledger shows nothing superseding or consuming the peer's rendered token before the control.
 */
function formSubmission(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  probe: CustodyArm,
  swap: ReArmedCarrier,
): ForgeryPlaneVerdict {
  const arms = ledgerArms(p, [ctrl, probe])
  const render = arms.findLast(
    r =>
      p.view.order(r.ref, ctrl.ref) === 'before' &&
      bound(p, r, ctrl, ['principal']) &&
      bound(p, r, probe, ['origin']) &&
      rendersOnly(p, r, swap.to) &&
      !renderSuperseded(p, ctrl, r, arms, swap.to) &&
      arms.some(
        o =>
          o.fact.pathAndQuery === r.fact.pathAndQuery &&
          bound(p, o, probe, ['origin', 'principal']) &&
          rendersOnly(p, o, swap.from),
      ),
  )
  if (render === undefined) return unproven('control_forgery_plane_unproven', swap)
  const formKey = render.fact.pathAndQuery as FormKey
  const custody = { kind: 'form_submission', renderRef: render.ref, formKey } as const
  return { kind: 'form_plane', plane: { kind: 'forgery_plane_substituted', custody, ...swap } }
}

/**
 * H1 (module doc): the plane a peer control of `probe` is judged on, with its positive forgery-plane custody (the peer's
 * served own-object write named by `twin`). A `session_plane` control must still be the probe's byte-identical request
 * (`assessBoundDenialControl`); a `form_plane` one the probe's request with exactly its re-armed carrier swapped.
 */
export function assessForgeryPlaneCustody(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  probe: CustodyArm,
  twin: CrossTenantPeerTwin = PATH_TWIN,
): ForgeryPlaneVerdict {
  const q = presented(p, probe)
  const tokens = [...new Set([...q.headers.map(([, v]) => v), ...q.body])]
  if (tokens.length === 0) return sessionCapability(p, ctrl, probe, twin)
  const c = presented(p, ctrl)
  if (tokens.some(t => c.body.includes(t) || c.headers.some(([, v]) => v === t)))
    return unproven('control_replays_probe_echo')
  const [from] = tokens
  const headers = q.headers.filter(([, v]) => v === from)
  // One carrier on one plane (one header, or body text only); a multi-carrier probe is never re-armed here.
  if (tokens.length !== 1 || headers.length > 1 || (headers.length === 1 && q.body.length > 0))
    return unproven('control_forgery_plane_unproven')
  const swap =
    headers.length === 1
      ? reArmed(p, ctrl, from!, 'header', headers[0]![0])
      : reArmed(p, ctrl, from!, 'body', '')
  return swap === null
    ? unproven('control_forgery_plane_unproven')
    : formSubmission(p, ctrl, probe, swap)
}

/** H2: an unsafe-method denial arm (a replay of the write, possibly refused yet committed). */
export const isUnsafeArm = (arm: CustodyArm): boolean => isStateChangingMethod(arm.fact.method)

/**
 * H2 (module doc): `null` when the owner re-read the baseline request strictly after every arm of `controls` and before
 * the probe (`reRead`: the effect's cited post-baseline owner read), else the miss.
 */
export function postControlReReadMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  baseline: CustodyArm,
  reRead: CustodyArm,
  controls: readonly CustodyArm[],
): 'post_control_re_read_missing' | null {
  if (controls.length === 0) return null
  const after = (r: CustodyArm) => controls.every(c => p.view.order(c.ref, r.ref) === 'before')
  const pre = (r: CustodyArm) => p.view.order(r.ref, probe.ref) === 'before'
  if (after(reRead) && pre(reRead)) return null
  const dims = ['origin', 'object', 'operation', 'principal', 'requestPlane'] as const
  const base = rawBody(p, baseline, 'response')
  const witness = ledgerArms(p, [probe, baseline, reRead, ...controls]).some(
    r =>
      after(r) &&
      pre(r) &&
      !('kind' in p.view.bind(baseline.ref, r.ref, dims, { baseline: null })) &&
      base !== null &&
      rawBody(p, r, 'response') === base &&
      served(p, r),
  )
  return witness ? null : 'post_control_re_read_missing'
}

/**
 * H3 (module doc): `role_control_committed_before_probe` when an owner read that may bind to `round.baseline` (no wire
 * contradiction), not surely before every unsafe arm of `controls` nor surely after the probe, reads the readback's
 * leaf at `field` (the minted value committed before the probe); `null` otherwise, or when the readback's leaf is unread
 * or the baseline's (the delta stage judges both). Concurrent, unordered and unobserved relations veto.
 */
export function refusedControlCommittedMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  round: { readonly baseline: CustodyArm; readonly readback: CustodyArm },
  field: CodecPath,
  controls: readonly CustodyArm[],
): 'role_control_committed_before_probe' | null {
  const unsafe = controls.filter(isUnsafeArm)
  if (unsafe.length === 0) return null
  const leafOf = (arm: CustodyArm) => readCodecPath(codecDocumentOf(p, arm), field)
  const [minted, prior] = [leafOf(round.readback), leafOf(round.baseline)]
  if (!minted.ok || (prior.ok && sameLeaf(prior.leaf, minted.leaf))) return null
  const dims = ['origin', 'object', 'operation', 'principal', 'requestPlane'] as const
  const committed = ledgerArms(p, [probe, round.baseline, round.readback, ...controls]).some(r => {
    // Veto polarity: only a strict host order or a wire contradiction clears `r`; concurrent, unordered and unobserved
    // relations may show a control's commit before the probe.
    if (unsafe.every(c => p.view.order(r.ref, c.ref) === 'before')) return false
    if (p.view.order(probe.ref, r.ref) === 'before') return false
    if (!mayShare(p, round.baseline, r, dims)) return false
    const read = leafOf(r)
    return read.ok && sameLeaf(read.leaf, minted.leaf)
  })
  return committed ? 'role_control_committed_before_probe' : null
}
