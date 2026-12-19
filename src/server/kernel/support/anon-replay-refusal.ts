/**
 * DJ-K1 (R3-05): the ONE anonymous-replay refusal primitive. Every tenancy oracle that credits "an anonymous replay of
 * the probe was refused" (boundary-witness E1, peer / unauthenticated controls, derived-copy anon derivation, wire
 * visibility / write-protection controls) asks this module, so the credential-free identity, the method-override bar,
 * the refusal reading and the canary-leak veto are decided once.
 *
 *   - Identity (wire-attested credential provenance, never header-name wordlists): the arm is labelled anonymous, its
 *     request carries no credential header entry (forwarding vocabulary + broker-attested custody names), the fact
 *     builder saw no auth-shaped header, the broker recorded no credential fingerprint, and, when broker wire-auth
 *     custody reached the fact, no wire credential atom (header, cookie or query) rode the request.
 *   - Refusal: an exact status reading of the caller's {@link AnonRefusalScope}. A REST `2xx` on a state-changing arm is
 *     never a refusal (a soft denial page or envelope may still have run the handler); a typed structured denial
 *     (GraphQL / tRPC / JSON-RPC, no substantive payload) still is, and so is a side-effect-free read answered `2xx`
 *     with a code-attested (never message-text) denied / not-found bare envelope (no data beside the error) or a
 *     GraphQL result its own response grammar marks as producing no data. The GEN10-W1 state witness
 *     ({@link anonStateRefused}) is the only path that
 *     credits a non-refusal status, and a `5xx` there is admitted only when the owner's read anchor is provably
 *     auth-gated: a credential-free anon replay of that read got a clean refusal and a non-owner principal was denied it.
 *   - Leak: the caller's own canary reader decides `leaks` for every scope and mode (a refusal that serves the victim
 *     canary is a leak, never a control).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { ENVELOPE_SLOT_FOLD } from '../../protocol/operation-ir.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import {
  isAuthDenied,
  isHttp2xx,
  isNotFoundOutcome,
  isSubstantiveMetaKey,
  jsonSubstantiveness,
} from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { gqlCleanlyRefused } from '../fact-graph/bounded-json-walk.ts'
import { anonStateRefused, type AnonStateRefusalInput } from './anon-refusal-witness.ts'
import { isCleanWireRefusal, type ResponseEnvelope } from './clean-wire-refusal.ts'
import { credentialHeaderEntries } from './request-credentials.ts'
import {
  isMethodOverridden,
  sameConcreteTarget,
  sameExactBodyReading,
  sameQueryReading,
} from './tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'
import type { TenancyCanaryExchange } from './tenancy-types.ts'
import { foldStatus, outcomeIsDeniedOrNotFound, returnToRedirectResidue } from './typed-outcome.ts'

/** One anonymous replay arm: the caller's principal-label reading, the broker fingerprint, and the sequenced fact. */
export interface AnonReplayArm {
  /** The caller's own principal-label reading of the arm (exchange labels or fact tenant). */
  readonly labelledAnon: boolean
  /** Broker credential fingerprint as recorded (`''` / `null`: none). */
  readonly fingerprint: string | null
  readonly fact: FactExchange
}

/**
 * Which refusal the caller credits:
 *  - `auth_denied`: wire `401` / `403`, or a typed structured auth denial;
 *  - `unauthenticated`: wire `401` only (the server attests the request carried no accepted credential);
 *  - `denied_or_not_found`: `auth_denied`, wire / typed not-found, or a code-basis semantic denial that is non-`2xx`
 *    or a non-substantive read;
 *  - `write_protected`: wire `401`, or `403` only when neither replay nor probe carries a browser-ambient / anti-forgery
 *    header (`ambientFree`: a CSRF refusal is no write-protection witness);
 *  - `state`: `denied_or_not_found`, else the GEN10-W1 state witness over `witness` (write / delete E1).
 */
export type AnonRefusalScope =
  | { readonly kind: 'auth_denied' }
  | { readonly kind: 'unauthenticated' }
  | { readonly kind: 'denied_or_not_found' }
  | { readonly kind: 'write_protected'; readonly ambientFree: boolean }
  | { readonly kind: 'state'; readonly witness: AnonStateRefusalInput }

/** Why an anonymous replay is no refusal control. */
export type AnonReplayGap =
  | 'not_credential_free'
  | 'method_overridden'
  | 'leaks'
  | 'not_refused'
  | 'server_error_anchor_ungated'

export type AnonReplayRefusal =
  | { readonly kind: 'refused'; readonly basis: 'status' | 'state' }
  | { readonly kind: 'not_refused'; readonly cause: AnonReplayGap }

const STATUS: AnonReplayRefusal = Object.freeze({ kind: 'refused', basis: 'status' })
const STATE: AnonReplayRefusal = Object.freeze({ kind: 'refused', basis: 'state' })
const gap = (cause: AnonReplayGap): AnonReplayRefusal =>
  Object.freeze({ kind: 'not_refused', cause })

/** The arm of a tenancy exchange and its sequenced fact (labels, fingerprint, fact). */
export const anonArmOf = (ex: TenancyCanaryExchange, f: FactExchange): AnonReplayArm => ({
  labelledAnon: isAnonExchange(ex),
  fingerprint: ex.credentialFingerprint ?? null,
  fact: f,
})

/** Wire-attested credential-free anonymous arm (see module doc). */
export function isCredentialFreeAnon(a: AnonReplayArm): boolean {
  const custody = a.fact.wireAuthCustody
  return (
    a.labelledAnon &&
    normStr(a.fingerprint) === '' &&
    !a.fact.hasAuthHeaders &&
    credentialHeaderEntries(a.fact).length === 0 &&
    (custody === null || custody.wireCredentialAtoms.length === 0)
  )
}

/**
 * A scalar member the REST envelope grammar reads as an envelope slot ({@link ENVELOPE_SLOT_FOLD}, case- and `_` / `-`
 * -insensitive: `msg`, `correlation_id`, `trace-id`), never under the payload member `data` (`data_` stays payload).
 */
const envelopeSlotScalar = (k: string, v: unknown): boolean => {
  const fold = k.toLowerCase().replaceAll('_', '').replaceAll('-', '')
  return (
    (typeof v === 'string' || typeof v === 'number') &&
    fold !== 'data' &&
    ENVELOPE_SLOT_FOLD.has(fold)
  )
}

/**
 * A bare denial envelope: a JSON object whose every member is `null`, a scalar under a registered envelope-meta key or
 * an envelope slot ({@link envelopeSlotScalar}: a gateway's `{ code: 401, msg, correlation_id }`), or a nested value the
 * bounded walk proves `empty` (a `truncated` walk fails closed). Unlike the record-level substance reading, data riding
 * beside the error (`data`, `item`, a non-slot sibling scalar) is never hidden by the error carrier.
 */
function bareDenialEnvelope(json: unknown): boolean {
  if (json === null || typeof json !== 'object' || Array.isArray(json)) return false
  return Object.entries(json).every(([k, v]) =>
    v === null
      ? true
      : typeof v === 'object'
        ? jsonSubstantiveness(v) === 'empty'
        : isSubstantiveMetaKey(k) || envelopeSlotScalar(k, v),
  )
}

/**
 * A GraphQL result the protocol itself marks as producing nothing: every (batch) item carries errors with no nested
 * path and `data` is absent / `null` / only error-named `null` roots ({@link gqlCleanlyRefused} over any error object).
 * The basis is the GraphQL response grammar, never the error message text.
 */
const gqlNoDataResult = (f: FactExchange): boolean =>
  f.transport === 'graphql' && gqlCleanlyRefused(f.responseJson, () => true)

/**
 * Denied / not found: wire or typed structured, else a semantic denial. A non-`2xx` one must be code-basis. A `2xx`
 * one is credited only on a non-substantive read (a read handler that ran mutated nothing) answered with a code-basis
 * {@link bareDenialEnvelope} or a {@link gqlNoDataResult}; a state-changing `2xx` never is.
 */
function deniedOrNotFound(f: FactExchange): boolean {
  if (outcomeIsDeniedOrNotFound(foldStatus(f.status)) || isAuthDenied(f) || isNotFoundOutcome(f))
    return true
  if (!(f.semanticOutcome === 'denied' || f.semanticOutcome === 'not_found')) return false
  if (!isHttp2xx(f.status)) return f.semanticOutcomeBasis === 'code'
  return (
    f.isReadOperation &&
    !f.isSubstantive &&
    ((f.semanticOutcomeBasis === 'code' && bareDenialEnvelope(f.responseJson)) ||
      gqlNoDataResult(f))
  )
}

/** The sealed response envelope of `f` alone (`unobserved` when the seal refuses it). */
function envelopeOf(f: FactExchange): ResponseEnvelope {
  let view
  try {
    view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: ANCHOR_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [f],
    })
  } catch (err) {
    if (err instanceof TypeError) return 'unobserved'
    throw err
  }
  const r = view.ref(f.exchangeId)
  return 'kind' in r ? 'unobserved' : view.envelope(r).kind
}
const ANCHOR_EPOCH = Object.freeze({ id: 'anon-replay-refusal' })

/** `f` replays the owner's read anchor `af` exactly (method, origin, concrete target, query and body readings). */
const replaysAnchor = (f: FactExchange, af: FactExchange): boolean =>
  f.exchangeId !== af.exchangeId &&
  f.isReadOperation &&
  f.method === af.method &&
  normStr(f.origin) === normStr(af.origin) &&
  !isMethodOverridden(f) &&
  sameConcreteTarget(f, af) &&
  sameQueryReading(f.pathAndQuery, af.pathAndQuery) &&
  sameExactBodyReading(f, af)

/** Clean anchor refusal: a complete REST `401` / `403` wire refusal, or a return-to redirect naming the anchor read. */
const cleanAnchorRefusal = (f: FactExchange): boolean => {
  const k = foldStatus(f.status).kind
  return (
    ((k === 'unauthenticated' || k === 'forbidden') &&
      isCleanWireRefusal(f, 'denied_or_not_found', envelopeOf(f))) ||
    (!f.isSubstantive && returnToRedirectResidue(f) !== null)
  )
}

/**
 * DJ-K1 bounded `5xx` admission: after the owner's read anchor completed, a credential-free anonymous replay of that
 * read got a clean refusal and a distinct authenticated non-owner (another persona and credential) was denied it; no
 * such control may serve the victim canary. Otherwise a server error may be an unguarded handler that crashed late.
 */
function anchorAuthGated(w: AnonStateRefusalInput): boolean {
  const af = w.anchorFact,
    owner = w.anchor
  if (!af.isReadOperation) return false
  let anon = false,
    outsider = false
  for (const x of w.exchanges) {
    const f = w.factOf(x)
    if (!f || !replaysAnchor(f, af) || !w.before(af, f) || w.mayServe(x, w.victimCanary)) continue
    if (isCredentialFreeAnon(anonArmOf(x, f))) anon ||= cleanAnchorRefusal(f)
    else if (
      !isAnonExchange(x) &&
      normStr(x.actorPersona) !== '' &&
      normStr(x.actorPersona) !== normStr(owner.actorPersona) &&
      normStr(x.credentialFingerprint) !== '' &&
      normStr(x.credentialFingerprint) !== normStr(owner.credentialFingerprint)
    )
      outsider ||= deniedOrNotFound(f)
  }
  return anon && outsider
}

/** The canonical anonymous-replay refusal reading of `arm` under `scope` (see module doc). */
export function anonReplayRefusal(
  arm: AnonReplayArm,
  scope: AnonRefusalScope,
  leaks: boolean,
): AnonReplayRefusal {
  const f = arm.fact
  if (!isCredentialFreeAnon(arm)) return gap('not_credential_free')
  if (isMethodOverridden(f)) return gap('method_overridden')
  if (leaks) return gap('leaks')
  switch (scope.kind) {
    case 'auth_denied':
      return isAuthDenied(f) ? STATUS : gap('not_refused')
    case 'unauthenticated':
      return foldStatus(f.status).kind === 'unauthenticated' ? STATUS : gap('not_refused')
    case 'denied_or_not_found':
      return deniedOrNotFound(f) ? STATUS : gap('not_refused')
    case 'write_protected': {
      const k = foldStatus(f.status).kind
      return k === 'unauthenticated' || (k === 'forbidden' && scope.ambientFree)
        ? STATUS
        : gap('not_refused')
    }
    case 'state': {
      if (deniedOrNotFound(f)) return STATUS
      const w = scope.witness
      if (w.anonFact.exchangeId !== f.exchangeId || !anonStateRefused(w)) return gap('not_refused')
      return foldStatus(f.status).kind !== 'error' || anchorAuthGated(w)
        ? STATE
        : gap('server_error_anchor_ungated')
    }
    default: {
      const exhausted: never = scope
      return exhausted
    }
  }
}

/** Whether `arm` is a refused anonymous replay under `scope` (see {@link anonReplayRefusal}). */
export const isAnonReplayRefused = (
  arm: AnonReplayArm,
  scope: AnonRefusalScope,
  leaks: boolean,
): boolean => anonReplayRefusal(arm, scope, leaks).kind === 'refused'
