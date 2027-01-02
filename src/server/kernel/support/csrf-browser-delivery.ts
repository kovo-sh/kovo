/**
 * Pure `csrf_bypass` browser-delivery gates (sync, zero-I/O, no clock, randomness or regexes). A cross-site page
 * reaches principal_b's state only when the browser attaches the ambient session cookie to a cross-site request it
 * sends without a blocking CORS preflight. The host-attested `SameSite` of the session cookie is one of `Strict` /
 * `Lax` / `None` (explicit attribute) or `omitted` (the `Set-Cookie` carried no `SameSite`); anything else is
 * unattested and fails closed:
 *   - explicit `Strict` / `Lax` never ride a cross-site POST / fetch;
 *   - explicit `None` rides (1) a CORS simple request (`POST`, safelisted headers, a safelisted `Content-Type`
 *     essence) or (2) a request a host-recorded credential-free `OPTIONS` preflight for the same URL, sent from the
 *     probe origin and host-ordered before the probe, allows with credentials (exact `Access-Control-Allow-Origin`,
 *     `Access-Control-Allow-Credentials: true`, the method and every non-safelisted header name; `*` never counts);
 *   - `omitted` rides ONLY a top-level cross-site form navigation (browsers without Lax-by-default, and Chromium's
 *     Lax+POST window): a CORS simple `POST` whose `Content-Type` essence is a form enctype. A cross-site fetch never
 *     carries it (Lax-by-default, third-party cookie partitioning), so the credentialed-preflight arm never admits it.
 * Every arm also requires the recorded cross-site request headers ({@link hasCrossSiteProvenance}, FP-26); a missing
 * `Sec-Fetch-*` line is accepted only on a plain-HTTP target that is not loopback, where browsers never send one.
 * Preflight order is the sealed `EvidenceView` host order (`view.order`), never a raw `seq` comparison.
 * Fetch-standard constants only. Sublayer k2 (`kernel/support`): the `protocol_state` oracle derives each arm's
 * canonical target and custody ({@link CsrfPreflightCandidate}) with its own readers and hands them in, so this module
 * never imports an oracle peer.
 */
import type {
  EvidenceView,
  ProtocolStateSealExchange,
  TimelineEpoch,
} from '../evidence-view/types.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { bindEvidence } from './evidence-binding.ts'
import { cleanStr, normalizeHttpOrigin } from './host-exchange-witness.ts'
import { compareSchemefulSite } from './schemeful-site.ts'
import { SIMPLE_MEDIA, corsUnsafeHeaderNames, essence, isHeaderMap } from './fetch-cors-safelist.ts'

/** `csrf_bypass` reject table (operation and window codes are merged in by the evaluator). */
export const CSRF_REJECTS = {
  weak_canary: ['host_minted_canary', 'Missing or low-entropy canary.'],
  probe_not_mutating: ['mutating_probe', 'CSRF probe must use a state-changing method.'],
  target_mismatch: ['same_target_controls', 'Controls hit a different target.'],
  readback_mismatch: ['same_resource_get_readbacks', 'Readbacks are not a same-origin GET twin.'],
  session_custody: ['victim_session_on_probe_and_readbacks', 'Victim session binding broken.'],
  unauth_control_has_session: [
    'anonymous_unauth_control',
    'Unauth control presented a credential.',
  ],
  probe_token_not_bypassed: ['missing_or_mismatched_token', 'Probe carried a valid token.'],
  control_token_not_valid: ['valid_token_control', 'Valid control lacks a valid token.'],
  probe_not_cross_origin: ['cross_origin_request_origin', 'Probe is not provably cross-site.'],
  control_not_same_origin: ['same_origin_valid_control', 'Valid control is not same-origin.'],
  ordering: ['before_probe_after_sequence', 'Readbacks do not bracket the probe.'],
  control_inside_window: ['controls_outside_readback_window', 'A control ran between readbacks.'],
  unauth_route: ['unauth_control_denied', 'Route accepts unauthenticated writes: not CSRF.'],
  unauth_control_not_denied: ['unauth_control_denied', 'Unauth control not auth-denied.'],
  valid_control_failed: ['valid_control_accepted', 'Valid-token control failed.'],
  probe_rejected: ['cross_origin_probe_accepted', 'Cross-origin probe rejected.'],
  probe_missing_canary: ['canary_in_probe_body', 'Probe did not write the canary.'],
  probe_canary_unobserved: ['canary_in_probe_body', 'Probe body unobserved; never refutes.'],
  control_carries_canary: ['canary_only_in_probe', 'A control wrote the canary.'],
  readback_failed: ['substantive_readbacks', 'Victim readbacks not substantive.'],
  canary_preexisting: ['canary_absent_before', 'Canary already present before the probe.'],
  state_not_persisted: ['canary_persisted_in_after_readback', 'Mutation not observed in state.'],
  credential_not_ambient: [
    'cookie_credential_on_probe',
    'Header credential is not CSRF-reachable.',
  ],
  csrf_cookie_samesite_blocks_cross_site: [
    'samesite_none_session_cookie',
    'Session cookie SameSite is explicit Strict / Lax, unattested, or omitted on a probe no cross-site form can send.',
  ],
  csrf_probe_requires_cors_preflight: [
    'cors_simple_probe_or_credentialed_preflight',
    'Probe is not a CORS simple request and no host-recorded credentialed preflight allows it.',
  ],
} as const

type BrowserCode =
  | 'probe_not_cross_origin'
  | 'csrf_cookie_samesite_blocks_cross_site'
  | 'csrf_probe_requires_cors_preflight'

/** Whether `headers` carries any entry matching `name` (case-insensitive). */
function hasHeader(headers: unknown, name: string): boolean {
  return isHeaderMap(headers) && Object.keys(headers).some(k => k.trim().toLowerCase() === name)
}

/** Whether `headers` carries a wire credential header browsers never attach to a CORS preflight. */
function hasWireCredentialHeader(headers: unknown): boolean {
  return (
    isHeaderMap(headers) &&
    Object.keys(headers).some(k => {
      const n = k.trim().toLowerCase()
      return (
        n === 'cookie' || n === 'cookie2' || n === 'authorization' || n === 'proxy-authorization'
      )
    })
  )
}

/** FP-26: `a` and `b` provably belong to different schemeful sites (a same-site sibling or an unproven pair never does). */
export const isCrossSite = (a: string, b: string): boolean =>
  compareSchemefulSite(a, b).kind === 'cross-site'

/** Browsers send Fetch Metadata only to a potentially trustworthy target (W3C Secure Contexts): https or loopback. */
function sendsFetchMetadata(targetOrigin: string): boolean {
  const { protocol, hostname } = new URL(targetOrigin)
  const labels = hostname.split('.')
  return (
    protocol === 'https:' ||
    hostname === '[::1]' ||
    labels.at(-1) === 'localhost' ||
    (labels.length === 4 && labels[0] === '127' && labels.every(l => Number.isInteger(Number(l))))
  )
}

/** Exactly one `name` line equal to `value`; no line at all only where a browser would not have sent it. */
const fetchMetadataIs = (
  headers: unknown,
  name: 'sec-fetch-site' | 'sec-fetch-mode',
  value: string,
  targetOrigin: string,
): boolean =>
  hasHeader(headers, name)
    ? headerValue(headers, name)?.toLowerCase() === value
    : !sendsFetchMetadata(targetOrigin)

/**
 * FP-26: the recorded headers are those of a browser's cross-site request from `probeOrigin`: exactly one matching
 * `Origin`, one `Sec-Fetch-Site: cross-site` ({@link fetchMetadataIs}), and a `Referer` that is absent, empty or cross-site too.
 */
function hasCrossSiteProvenance(
  headers: unknown,
  targetOrigin: string,
  probeOrigin: string,
): boolean {
  if (!isCrossSite(probeOrigin, targetOrigin)) return false
  if (normalizeHttpOrigin(headerValue(headers, 'origin')) !== probeOrigin) return false
  if (!fetchMetadataIs(headers, 'sec-fetch-site', 'cross-site', targetOrigin)) return false
  if (!hasHeader(headers, 'referer')) return true
  const ref = headerValue(headers, 'referer')
  return ref !== null && (ref === '' || isCrossSite(ref, targetOrigin))
}

/** The single trimmed value of header `name` (case-insensitive), else `null` (absent or ambiguous duplicates). */
function headerValue(headers: unknown, name: string): string | null {
  if (!isHeaderMap(headers)) return null
  const vs = Object.entries(headers).filter(([k]) => k.trim().toLowerCase() === name)
  if (vs.length !== 1 || typeof vs[0]![1] !== 'string') return null
  return vs[0]![1].trim()
}

const tokenList = (v: string | null): string[] =>
  v === null
    ? []
    : v
        .split(',')
        .map(x => x.trim())
        .filter(x => x.length > 0)

const PREFLIGHT_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-csrf-preflight' })

/** A host-recorded arm as the gate reads it: sealable custody fields + the recorded wire headers. */
type CsrfBrowserArm = ProtocolStateSealExchange

/**
 * One transcript arm with a canonical target, as the `protocol_state` oracle derived it: target method + origin,
 * whether any credential (principal or fingerprint) was presented, and whether the status is a 2xx.
 */
export interface CsrfPreflightCandidate {
  readonly arm: CsrfBrowserArm
  readonly method: string
  readonly origin: string
  readonly credentialed: boolean
  readonly ok: boolean
}

/**
 * `pre` host-precedes `probe` in one sealed legacy host-window view (the arms are forwarded whole; only the seal reads
 * their custody fields). Wholly unstamped arms keep host-window's order rule, stamped arms compare host stamps, a
 * half-stamped pair is unordered; an unsealable pair (duplicate id, unsequenced, status-less) precedes nothing.
 */
function hostPrecedes(pre: CsrfBrowserArm, probe: CsrfBrowserArm): boolean {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: PREFLIGHT_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [pre, probe],
    })
  } catch (err) {
    if (err instanceof TypeError) return false
    throw err
  }
  const [rp, rx] = [view.ref(pre.exchangeId), view.ref(probe.exchangeId)]
  return !('kind' in rp) && !('kind' in rx) && view.order(rp, rx) === 'before'
}

/** A host-recorded credential-free preflight for `probe` from `probeOrigin` that allows it with credentials. */
function allowsCredentialed(
  c: CsrfPreflightCandidate,
  probe: CsrfBrowserArm,
  t: CsrfProbeTarget,
  probeOrigin: string,
  unsafeNames: readonly string[],
): boolean {
  const pre = c.arm
  if (c.method !== 'OPTIONS' || !hostPrecedes(pre, probe)) return false
  // The preflight is for the probe's exact URL: origin bound through the evidence layer, path + query raw-equal.
  const origin = { dimension: 'origin', claim: t.origin, citation: c.origin } as const
  if (!(bindEvidence([origin]).bound && pre.pathAndQuery === probe.pathAndQuery)) return false
  // Browsers never attach credentials to a preflight: a credentialed OPTIONS is not the browser's preflight.
  if (c.credentialed || !c.ok) return false
  const [req, res] = [pre.requestHeaders, pre.responseHeaders]
  if (hasWireCredentialHeader(req)) return false
  if (normalizeHttpOrigin(headerValue(req, 'origin')) !== probeOrigin) return false
  if (hasHeader(req, 'sec-fetch-site')) {
    const site = headerValue(req, 'sec-fetch-site')
    if (site === null || site.toLowerCase() !== 'cross-site') return false
  }
  if (headerValue(req, 'access-control-request-method') !== t.method) return false
  const requested = new Set(
    tokenList(headerValue(req, 'access-control-request-headers')).map(x => x.toLowerCase()),
  )
  if (!unsafeNames.every(n => requested.has(n))) return false
  if (headerValue(res, 'access-control-allow-origin') !== probeOrigin) return false
  if (headerValue(res, 'access-control-allow-credentials') !== 'true') return false
  const methods = tokenList(headerValue(res, 'access-control-allow-methods'))
  if (t.method !== 'POST' && !methods.includes(t.method)) return false
  const allowed = new Set(
    tokenList(headerValue(res, 'access-control-allow-headers')).map(x => x.toLowerCase()),
  )
  return unsafeNames.every(n => allowed.has(n))
}

/** Host-attested session-cookie `SameSite`: the explicit attribute, or `omitted` when `Set-Cookie` carried none. */
type HostCookieSameSite = 'Strict' | 'Lax' | 'None' | 'omitted'

/** The attested `SameSite` (case-insensitive), else `null` (unattested or an unknown value: fail closed). */
function attestedSameSite(v: unknown): HostCookieSameSite | null {
  switch (cleanStr(v).toLowerCase()) {
    case 'strict':
      return 'Strict'
    case 'lax':
      return 'Lax'
    case 'none':
      return 'None'
    case 'omitted':
      return 'omitted'
    default:
      return null
  }
}

/**
 * Browser-delivery gate of a cross-origin CSRF probe: `null` when a cross-site page can make principal_b's browser send
 * it with the ambient session cookie, else the reject code. `sameSite` is the host-attested `SameSite` of the probe's
 * authenticating cookie ({@link HostCookieSameSite}; `omitted` is never conflated with `Lax`, unattested fails closed).
 */
/** The probe's canonical target (upper-cased method, lower-cased origin) as the oracle derived it. */
export interface CsrfProbeTarget {
  readonly method: string
  readonly origin: string
}

export function csrfBrowserGate(input: {
  readonly sameSite: unknown
  readonly probe: CsrfBrowserArm
  readonly probeTarget: CsrfProbeTarget
  readonly probeOrigin: string
  readonly preflights: readonly CsrfPreflightCandidate[]
}): BrowserCode | null {
  const sameSite = attestedSameSite(input.sameSite)
  if (sameSite === null || sameSite === 'Strict' || sameSite === 'Lax')
    return 'csrf_cookie_samesite_blocks_cross_site'
  const { probe, probeTarget: t, probeOrigin } = input
  const unsafeNames = corsUnsafeHeaderNames(probe.requestHeaders)
  if (unsafeNames === null) return 'csrf_probe_requires_cors_preflight'
  if (!hasCrossSiteProvenance(probe.requestHeaders, t.origin, probeOrigin))
    return 'probe_not_cross_origin'
  const simplePost = t.method === 'POST' && unsafeNames.length === 0
  if (sameSite === 'omitted') {
    // Only a top-level form navigation carries an omitted-SameSite cookie cross-site: a form always frames its body
    // with a form enctype and sends `Sec-Fetch-Mode: navigate` wherever browsers send Fetch Metadata.
    if (!fetchMetadataIs(probe.requestHeaders, 'sec-fetch-mode', 'navigate', t.origin))
      return 'csrf_cookie_samesite_blocks_cross_site'
    const contentType = headerValue(probe.requestHeaders, 'content-type')
    return simplePost && contentType !== null && SIMPLE_MEDIA.has(essence(contentType))
      ? null
      : 'csrf_cookie_samesite_blocks_cross_site'
  }
  if (simplePost) return null
  return input.preflights.some(c => allowsCredentialed(c, probe, t, probeOrigin, unsafeNames))
    ? null
    : 'csrf_probe_requires_cors_preflight'
}
