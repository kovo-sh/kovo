/**
 * Pure R3-05 confirmation-kernel `signed_url_mint` oracle entry point (W4-A3).
 *
 * `assessSignedUrlMintDifferential` moved out of the demoted I/O shell
 * `src/server/verify/script/verify-support.ts` (a verdict producer may not live outside the kernel);
 * its Variant A / Variant B branches were split into `assessKeyTraversalVariant`
 * (`signed-url-traversal.ts`) and `assessUnauthWriteMintVariant` below without semantic change.
 */
import {
  carrierEchoesSignedUrlNeedles,
  normalizeRequestCarrier,
} from './wire-carrier-primitives.ts'
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import {
  canonicalExchangeBody,
  canonicalRoutePath,
  containsRedactedRequestPlane,
  extractSignedCloudUrls,
  isUnauthenticatedExchange,
  normalizeOriginKey,
  rawHeaderParityGap,
  requestPlaneParityGap,
} from './signed-url-exchange.ts'
import type {
  SignedCloudUrlAmbiguityKind,
  SignedUrlMintAssessment,
  SignedUrlMintContext,
  SignedUrlMintExchange,
  SignedUrlMintVariant,
} from './signed-url-parse.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import { assessKeyTraversalVariant } from './signed-url-traversal.ts'
import { foldStatus, outcomeIsClientRejection } from './typed-outcome.ts'

export type {
  ParsedSignedCloudUrl,
  SignedCloudStorageProvider,
  SignedUrlMintAssessment,
  SignedUrlMintExchange,
  SignedUrlMintVariant,
} from './signed-url-parse.ts'

/** What makes an arm's signed cloud URL ambiguous, as the clause a rejection reason states. */
function ambiguityClause(kind: SignedCloudUrlAmbiguityKind): string {
  switch (kind) {
    case 'dot_segment_key':
      return 'whose object key has a raw dot segment'
    case 'repeated_query_key':
      return 'that repeats a query parameter, so which copy the storage service honours is unknown'
    case 'decoded_or_header_carrier':
      return 'visible only in decoded text (string escapes, HTML entities or an unencoded apostrophe) or in a response header other than Location, so its exact spelling is a guess'
    default:
      return assertNever(kind)
  }
}

/**
 * Authoritative, fail-closed host-verified oracle for `signed_url_mint` (R4-C-6 / P0 #2).
 *
 * Evaluates strictly over host-signed transcript exchanges:
 *   - Fail-closed per-component carrier normalization on BOTH control & probe (rejecting malformed
 *     percent and JSON unicode escapes) and echo-checking BOTH arms against decoded carriers.
 *   - Variant A (`key_traversal`): same-persona 2xx control vs 2xx probe on the same approved
 *     origin & route, with a single differing parameter carrying a traversal/separator construct,
 *     optional in-prefix ablation arm check, same host & bucket (host/bucket differences are
 *     non-evidence), and distinct non-echoed signatures where probe escapes the control parent dir.
 *   - Variant B (`unauth_write_mint`): anonymous 401/403 authentication-denied negative control
 *     (never 400/422 validation errors) on the same route & canonical body vs unauthenticated 2xx
 *     probe minting a valid high-entropy non-echoed write-capable signed cloud URL.
 */
export function assessSignedUrlMintDifferential(input: {
  control: SignedUrlMintExchange
  probe: SignedUrlMintExchange
  ablation?: SignedUrlMintExchange | null
  controlSessionId?: string | null
  probeSessionId?: string | null
  ablationSessionId?: string | null
  variant?: SignedUrlMintVariant | 'auto'
}): SignedUrlMintAssessment {
  const { control, probe, ablation } = input
  const requestedVariant = input.variant ?? 'auto'
  const fail = (
    rejectedBy: string,
    missingEvidence: string[],
    reason: string,
    extra: Record<string, unknown> = {},
  ): SignedUrlMintAssessment => ({
    confirmed: false,
    variant: null,
    provider: null,
    reason,
    rejectedBy,
    missingEvidence,
    evidence: {
      controlStatus: control.status,
      probeStatus: probe.status,
      ...extra,
    },
  })

  if (
    containsRedactedRequestPlane(control) ||
    containsRedactedRequestPlane(probe) ||
    (ablation && containsRedactedRequestPlane(ablation))
  ) {
    return fail(
      'redacted_request_plane',
      ['clean_request_plane'],
      'Signed-URL oracle rejected: kernel request plane contains a redacted placeholder.',
    )
  }
  // A signed URL with no single certain reading (`SignedCloudUrlAmbiguityKind`) is never evidence, and never dropped
  // from an arm either (a control that loses it loses its minted-URL / same-prefix veto). Fail closed.
  for (const ambiguousArm of ['control', 'probe', 'ablation'] as const) {
    const exchange = input[ambiguousArm]
    const kinds = exchange ? extractSignedCloudUrls(exchange).ambiguousKinds : []
    const [ambiguousKind] = kinds
    if (ambiguousKind === undefined) continue
    return fail(
      'signed_url_ambiguous_key',
      ['unambiguous_signed_url_key'],
      `Signed-URL oracle rejected: the ${ambiguousArm} arm carries a signed cloud URL ${kinds.map(ambiguityClause).join(', and one ')}; the object it names is ambiguous.`,
      { ambiguousArm, ambiguousKind },
    )
  }

  const ctlCarrier = normalizeRequestCarrier(control)
  const prbCarrier = normalizeRequestCarrier(probe)
  const ablCarrier = ablation ? normalizeRequestCarrier(ablation) : null
  if (ctlCarrier.malformedEscape || prbCarrier.malformedEscape || ablCarrier?.malformedEscape) {
    const reason = ctlCarrier.malformedEscape
      ? `Signed-URL control request contained a malformed escape (${ctlCarrier.malformedReason}); anti-reflection fails closed.`
      : prbCarrier.malformedEscape
        ? `Signed-URL probe request contained a malformed escape (${prbCarrier.malformedReason}); anti-reflection fails closed.`
        : `Signed-URL ablation request contained a malformed escape (${ablCarrier?.malformedReason}); anti-reflection fails closed.`
    return fail('signed_url_malformed_request_carrier', ['clean_request_carrier'], reason)
  }

  const ctlOrigin = normalizeOriginKey(control.origin)
  const prbOrigin = normalizeOriginKey(probe.origin)
  if (!ctlOrigin || ctlOrigin !== prbOrigin) {
    return fail(
      'signed_url_origin_mismatch',
      ['same_origin_control_and_probe'],
      `Control (${ctlOrigin || 'none'}) and probe (${prbOrigin || 'none'}) target different origins.`,
    )
  }
  const ctlMethod = control.method.toUpperCase()
  const prbMethod = probe.method.toUpperCase()
  if (ctlMethod !== prbMethod) {
    return fail(
      'signed_url_method_mismatch',
      ['same_method_control_and_probe'],
      `Control (${ctlMethod}) and probe (${prbMethod}) use different HTTP methods.`,
    )
  }
  const ctlRoute = canonicalRoutePath(control.pathAndQuery)
  const prbRoute = canonicalRoutePath(probe.pathAndQuery)
  if (ctlRoute !== prbRoute) {
    return fail(
      'signed_url_route_mismatch',
      ['same_route_control_and_probe'],
      `Control (${ctlRoute}) and probe (${prbRoute}) target different routes.`,
    )
  }

  const ctlStatus = control.status
  const prbStatus = probe.status
  const ctlOk2xx = isHttp2xx(ctlStatus)
  const ctlIs4xx = outcomeIsClientRejection(foldStatus(ctlStatus))
  const prbOk2xx = isHttp2xx(prbStatus)
  if (!prbOk2xx) {
    return fail(
      'signed_url_probe_not_2xx',
      ['probe_2xx_signed_url'],
      `Probe returned status ${prbStatus ?? 'null'}; a 2xx response minting a signed cloud-storage URL is required.`,
    )
  }

  const probeExtracted = extractSignedCloudUrls(probe)
  if (probeExtracted.urls.length === 0) {
    return fail(
      'signed_url_missing_or_invalid',
      ['valid_cloud_signed_url'],
      'Probe response does not contain a valid cloud-storage signed URL with high-entropy cryptographic signature query parameters.',
    )
  }

  const nonEchoedProbeUrls = probeExtracted.urls.filter(
    u => !carrierEchoesSignedUrlNeedles(prbCarrier, [u.signature, u.rawUrl]),
  )
  if (nonEchoedProbeUrls.length === 0) {
    return fail(
      'signed_url_echoed',
      ['server_generated_signature'],
      'Probe signed URL or cryptographic signature was echoed from the normalized request carrier rather than generated by the server.',
    )
  }

  const ctx: SignedUrlMintContext = {
    input,
    control,
    probe,
    ablation,
    fail,
    ctlCarrier,
    prbCarrier,
    ablCarrier,
    ctlStatus,
    prbStatus,
    prbMethod,
    prbRoute,
    probeExtracted,
    nonEchoedProbeUrls,
  }

  // Variant A: Key-traversal differential (same-persona 2xx control vs 2xx probe)
  if (ctlOk2xx && requestedVariant !== 'unauth_write_mint') return assessKeyTraversalVariant(ctx)

  // Variant B: Unauthenticated privileged write-URL minting (anonymous 401/403 control on same route & body vs unauth 2xx probe)
  if (ctlIs4xx && requestedVariant !== 'key_traversal') return assessUnauthWriteMintVariant(ctx)

  return fail(
    'signed_url_control_invalid',
    ['valid_control_exchange'],
    `Control returned status ${ctlStatus ?? 'null'}; expected 2xx signed-URL control for key_traversal or 401/403 negative control for unauth_write_mint.`,
  )
}

/**
 * c60-7b04425a97: once the arms are a request-plane twin, a denial whose response asks the client to retry the same
 * request (`Retry-After`, RFC 9110 §10.2.3; any case-variant field, even an empty one) is a transient refusal, never
 * the authentication decision a 2xx twin bypassed.
 */
const asksForRetry = (exchange: SignedUrlMintExchange): boolean =>
  Object.keys(exchange.responseHeaders ?? {}).some(k => k.trim().toLowerCase() === 'retry-after')

/** Variant B (`unauth_write_mint`) evaluator over an already gate-checked control/probe context. */
function assessUnauthWriteMintVariant(ctx: SignedUrlMintContext): SignedUrlMintAssessment {
  const {
    control,
    probe,
    fail,
    ctlStatus,
    prbStatus,
    prbMethod,
    prbRoute,
    probeExtracted,
    nonEchoedProbeUrls,
  } = ctx
  const ctlIsAuthDenied = isHttpAuthDenied(ctlStatus)
  if (!ctlIsAuthDenied) {
    return fail(
      'signed_url_control_not_auth_denied',
      ['auth_denied_401_or_403_control'],
      `Signed-URL unauth_write_mint rejected (R4-C-6): negative control must be an authentication/authorization denial (401/403), not ${ctlStatus ?? 'null'} (validation errors on public presign endpoints are not CWE-306).`,
    )
  }
  if (!isUnauthenticatedExchange(control)) {
    return fail(
      'signed_url_control_authenticated',
      ['anonymous_401_or_403_control'],
      'Signed-URL unauth_write_mint rejected (R4-C-6): negative 401/403 control must be anonymous.',
    )
  }
  const ctlBody = canonicalExchangeBody(control)
  if (ctlBody === null || ctlBody !== canonicalExchangeBody(probe)) {
    return fail(
      'signed_url_control_body_mismatch',
      ['same_body_negative_control'],
      'Signed-URL unauth_write_mint rejected (R4-C-6): negative 401/403 control must use the same route and request body as the probe (bodies nested past the canonicalization depth ceiling or repeating a JSON key fail closed).',
    )
  }
  const parityGap = requestPlaneParityGap(control, probe)
  if (parityGap) {
    return fail(
      'signed_url_control_request_plane_mismatch',
      ['same_query_and_headers_negative_control'],
      `Signed-URL unauth_write_mint rejected: the probe ${parityGap === 'query' ? 'query string' : 'carries a non-transport header that'} differs from the anonymous 401/403 control, so the 2xx may come from a probe-only credential (API key/token) rather than missing authentication.`,
    )
  }
  const headerGap = rawHeaderParityGap(control, probe)
  if (headerGap) {
    return fail(
      'signed_url_control_request_plane_mismatch',
      ['same_query_and_headers_negative_control'],
      `Signed-URL unauth_write_mint rejected: the probe's raw ${headerGap} header differs from the anonymous 401/403 control, so the control may have reached another virtual host, handler or gate than the 2xx probe.`,
    )
  }
  if (asksForRetry(control)) {
    return fail(
      'signed_url_control_transient_denial',
      ['non_transient_auth_denied_control'],
      `Signed-URL unauth_write_mint rejected: the anonymous ${ctlStatus} control carries Retry-After, so the same request was turned away for a retry (a throttle or edge gate), not by an authentication decision the 2xx twin bypassed.`,
    )
  }
  const ctlExtracted = extractSignedCloudUrls(control)
  if (ctlExtracted.urls.length > 0) {
    return fail(
      'signed_url_control_minted',
      ['negative_401_or_403_control'],
      'Control exchange returned a signed cloud URL despite 401/403 status; a clean negative control is required.',
    )
  }
  if (!isUnauthenticatedExchange(probe)) {
    return fail(
      'signed_url_probe_authenticated',
      ['unauthenticated_probe'],
      'Unauthenticated write-URL minting requires an unauthenticated probe (no persona, session cookie, capability, or Authorization header).',
    )
  }
  const isMutatingRoute =
    (prbMethod === 'POST' || prbMethod === 'PUT' || prbMethod === 'PATCH') &&
    probeExtracted.hasWriteEnvelopeHint
  // c60-a486f5353b: a URL that signs no write itself needs a write hint of its own, never one from elsewhere in the body.
  const writeUrl = nonEchoedProbeUrls.find(
    u => u.writeCapable || (isMutatingRoute && u.writeReason !== null),
  )
  if (!writeUrl) {
    return fail(
      'signed_url_not_write_capable',
      ['write_capable_signed_url'],
      'Minted signed URL lacks verifiable write-capability (no Azure SAS write/create sp, no GCS/S3 write-signed headers/params, and no mutating upload-URL envelope).',
    )
  }
  return {
    confirmed: true,
    variant: 'unauth_write_mint',
    provider: writeUrl.provider,
    reason: `Unauthenticated ${prbMethod} ${prbRoute} minted a write-capable ${writeUrl.provider} signed URL (${writeUrl.canonicalPathname}, ${writeUrl.signatureParam}) against an anonymous ${ctlStatus} negative control.`,
    rejectedBy: null,
    missingEvidence: [],
    evidence: {
      variant: 'unauth_write_mint',
      provider: writeUrl.provider,
      controlStatus: ctlStatus,
      probeStatus: prbStatus,
      probeHost: writeUrl.host,
      probeBucket: writeUrl.bucket,
      probePathname: writeUrl.canonicalPathname,
      signatureParam: writeUrl.signatureParam,
      algorithm: writeUrl.algorithm,
      writeReason: writeUrl.writeReason,
      unauthenticated: true,
    },
  }
}
