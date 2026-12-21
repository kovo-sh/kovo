/**
 * Object-binding credential and header planes (pure k2 support, extracted verbatim from `object-binding-controls.ts`,
 * which re-exports `sameOwnerReadPlane`): the header-parity, browser-ambient, role-tier, live-session (`aliveAfter`) and
 * credential-only-difference readings every wire control of the graph shares, and the owner read plane of the delete /
 * creation brackets (`sameOwnerReadPlane`: one still-honoured owner credential).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { sameAttestedTenant } from './entity-handle.ts'
import type { AddressRequest } from './object-address-planes.ts'
import { exchangeOperationBinding, operationContradicted } from './object-binding-scope.ts'
import { isSuccess, statusOf, surelyBefore } from './object-binding-types.ts'
import type { BindingExchange, BindingView, RoleTierHandle } from './object-binding-types.ts'
import { exchangeAuthHeaderPredicate, isVolatileTransportHeader } from './request-credentials.ts'
import { foldStatus, outcomeIsAuthDenial } from './typed-outcome.ts'
import { isBrowserAmbientHeader } from './viewer-planes.ts'

const ambientKey = (req: AddressRequest): string | null =>
  req.headers.kind === 'folded'
    ? [...req.headers.entries]
        .filter(([n]) => isBrowserAmbientHeader(n))
        .map(([n, v]) => `${n}\n${v.trim()}`)
        .sort()
        .join('\n\n')
    : null

/**
 * A credential-free exchange was served 2xx on `g`'s exact request line (origin, method, target, body, and no decoded
 * operation contradiction): the route answers without any credential, so its 2xx never shows `g`'s credential was
 * honoured. Veto polarity: any anonymous 2xx counts, in any order and with any other header.
 */
const servedCredentialFree = (
  view: BindingView,
  ledger: readonly BindingExchange[],
  g: BindingExchange,
): boolean =>
  ledger.some(
    d =>
      d.principal === null &&
      d.origin === g.origin &&
      d.request.method === g.request.method &&
      !operationContradicted(d, g) &&
      d.request.target === g.request.target &&
      d.request.body === g.request.body &&
      isSuccess(statusOf(view, d)),
  )

/**
 * A later 2xx on the control's own principal, credential fingerprint, origin and exact browser-ambient plane, on a
 * route never served 2xx credential-free: a public route (`/health`) answers an expired credential 2xx too, so its 2xx
 * never shows the session outlived the denial (an expired-session 403 never stands in for an authorization denial).
 */
export function aliveAfter(
  view: BindingView,
  ledger: readonly BindingExchange[],
  c: BindingExchange,
): boolean {
  const ambient = ambientKey(c.request)
  if (ambient === null || c.credentialFingerprint === null) return false
  return ledger.some(
    g =>
      g !== c &&
      g.principal === c.principal &&
      g.credentialFingerprint === c.credentialFingerprint &&
      g.origin === c.origin &&
      ambientKey(g.request) === ambient &&
      surelyBefore(view, c, g) &&
      isSuccess(statusOf(view, g)) &&
      !servedCredentialFree(view, ledger, g),
  )
}

interface HeaderSplit {
  readonly credentialNames: string
  readonly ambientNames: string
  readonly residual: string
}

function headerSplit(req: AddressRequest): HeaderSplit | null {
  if (req.headers.kind !== 'folded') return null
  const isCred = exchangeAuthHeaderPredicate({ attestedAuthHeaders: req.attestedAuthHeaders })
  const cred: string[] = []
  const ambient: string[] = []
  const residual: string[] = []
  for (const [n, v] of req.headers.entries) {
    if (isCred(n)) cred.push(n)
    else if (isBrowserAmbientHeader(n)) ambient.push(n)
    else if (!isVolatileTransportHeader(n)) residual.push(`${n}\n${v.trim()}`)
  }
  return {
    credentialNames: cred.sort().join('\n'),
    ambientNames: ambient.sort().join('\n'),
    residual: residual.sort().join('\n\n'),
  }
}

/** Credential carrier names, browser-ambient names and every other non-volatile header agree. */
export function headerParity(a: AddressRequest, b: AddressRequest): boolean {
  const x = headerSplit(a)
  const y = headerSplit(b)
  return (
    x !== null &&
    y !== null &&
    x.credentialNames === y.credentialNames &&
    x.ambientNames === y.ambientNames &&
    x.residual === y.residual
  )
}

export const sameTier = (a: RoleTierHandle, b: RoleTierHandle): boolean =>
  a.kind === 'host_attested' && b.kind === 'host_attested' && a.tier === b.tier

/** Identical sealed requests (veto polarity: an unobserved decode never makes two identical requests differ). */
const sameRequest = (a: BindingExchange, b: BindingExchange): boolean =>
  a.request.method === b.request.method &&
  !operationContradicted(a, b) &&
  a.request.target === b.request.target &&
  a.request.body === b.request.body &&
  headerParity(a.request, b.request)

export const isAuthRefusal = (status: number): boolean => outcomeIsAuthDenial(foldStatus(status))

/**
 * A credential-free twin differs from `owned` only by the credential: every non-credential, non-volatile header and
 * every browser-ambient header (name and value) is equal, so its refusal is attributable to the missing credential and
 * never to a missing tenant-scope, anti-forgery or other request header.
 */
export function differsOnlyByCredential(anon: AddressRequest, owned: AddressRequest): boolean {
  const a = headerSplit(anon)
  const o = headerSplit(owned)
  const ambient = ambientKey(owned)
  return (
    a !== null &&
    o !== null &&
    ambient !== null &&
    a.residual === o.residual &&
    ambientKey(anon) === ambient
  )
}

/**
 * The owner credential `after` rode is still honoured: no exchange on that principal and credential value from
 * `before` on (unordered counts) was refused 401 / 403, and a later 2xx on the same principal, credential value, origin
 * and browser-ambient plane hit a request (method, target, body, and a bound decoded operation via the shared
 * evidence-binding layer; an unobserved decode never gates) a credential-free exchange was refused 401 / 403 on, that
 * twin differing from it only by the credential (`differsOnlyByCredential`). A public or anonymous-tolerant route
 * answers an expired credential 2xx too, so its 2xx never shows liveness.
 */
function ownerCredentialHonoured(
  view: BindingView,
  ledger: readonly BindingExchange[],
  before: BindingExchange,
  after: BindingExchange,
): boolean {
  const ambient = ambientKey(after.request)
  if (ambient === null || after.credentialFingerprint === null) return false
  const sameCredential = (x: BindingExchange): boolean =>
    x.principal === after.principal && x.credentialFingerprint === after.credentialFingerprint
  const refused = ledger.some(
    x => sameCredential(x) && isAuthRefusal(statusOf(view, x)) && !surelyBefore(view, x, before),
  )
  if (refused) return false
  const credentialGated = (g: BindingExchange): boolean =>
    ledger.some(
      d =>
        d.principal === null &&
        d.origin === g.origin &&
        d.request.method === g.request.method &&
        exchangeOperationBinding(d, g).bound &&
        d.request.target === g.request.target &&
        d.request.body === g.request.body &&
        differsOnlyByCredential(d.request, g.request) &&
        isAuthRefusal(statusOf(view, d)),
    )
  return ledger.some(
    g =>
      g !== after &&
      sameCredential(g) &&
      g.origin === after.origin &&
      ambientKey(g.request) === ambient &&
      surelyBefore(view, after, g) &&
      isSuccess(statusOf(view, g)) &&
      credentialGated(g),
  )
}

/**
 * An owner read pair on one plane (the delete bracket's `before` / `after`, the creation bracket's `L0` / `L1`): `after`
 * replays `before` on the same principal, tenant, origin, recorded credential value and request plane, and that
 * credential is still honoured at `after`: a 2xx `after` was served on it, any other `after` needs
 * `ownerCredentialHonoured` (an after-read 404 / 410 on a rotated, expired or differently-shaped owner request never
 * shows the node is gone).
 */
export function sameOwnerReadPlane(
  view: BindingView,
  ledger: readonly BindingExchange[],
  before: BindingExchange,
  after: BindingExchange,
): boolean {
  return (
    before.principal !== null &&
    before.principal === after.principal &&
    before.credentialFingerprint !== null &&
    before.credentialFingerprint === after.credentialFingerprint &&
    before.origin === after.origin &&
    sameAttestedTenant(before.tenant, after.tenant) === 'same' &&
    sameRequest(before, after) &&
    (isSuccess(statusOf(view, after)) || ownerCredentialHonoured(view, ledger, before, after))
  )
}
