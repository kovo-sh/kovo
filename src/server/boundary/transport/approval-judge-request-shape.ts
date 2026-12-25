import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { detectMethodOverride, isVerifiedReadOnlyGraphqlQuery } from '../../core/scope/policy.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { requestRepresentationFacts } from '../../core/http/representation-facts.ts'

// v6: keyword escalation ("billing", "delete", "admin", "password", …) is retired. The
// environment contract plus durable operator leases own the safety decision; English words in a
// path or body are not a security boundary and caused approval storms on benign staging routes.
// C50: the keyword fast paths (search/filter POST, benign sign-in/inference paths) are retired
// too; a deterministic auto-approval is method-structural only, so every mutating request reaches
// the Safety Judge or a human.

// kovo-cap: physical:APPROVAL_BODY_CLASSIFICATION_DOS_GUARD
/**
 * Body inspection cap. Kept exported for callers/tests that pin the classification limit: a body
 * larger than this cannot be classified deterministically and is escalated structurally.
 */
export const MAX_KEYWORD_SCAN_CHARS = 64 * 1024

/**
 * Multipart classification derived from the actual request metadata, not only from a caller flag:
 * a declared `multipart/*` Content-Type is enough, a missing boundary is reported as malformed, and
 * a boundary-looking body is also treated as multipart. Callers must never fall back to the benign
 * fast paths for any of these.
 */
export type MultipartRequestKind = 'none' | 'multipart' | 'malformed_multipart'

export function detectMultipartRequest(input: {
  headers?: HeaderBag
  hasMultipart?: boolean | undefined
  bodyPreview?: string | null | undefined
}): MultipartRequestKind {
  const representation = requestRepresentationFacts(input.headers)
  const declared = representation.mediaType.startsWith('multipart/')
  const boundaryLookingBody =
    /(?:^|\r?\n)--[-A-Za-z0-9'()+_,./:=?]{1,70}\r?\n/i.test(
      (input.bodyPreview ?? '').slice(0, MAX_KEYWORD_SCAN_CHARS),
    ) ||
    /content-disposition:\s*form-data/i.test(
      (input.bodyPreview ?? '').slice(0, MAX_KEYWORD_SCAN_CHARS),
    )

  if (!input.hasMultipart && !declared && !boundaryLookingBody) return 'none'
  // Absent, `boundary=`, and quoted-empty `boundary=""` are all malformed multipart.
  if (declared && representation.boundary.kind !== 'present') return 'malformed_multipart'
  return 'multipart'
}

export function hasCompressedContentEncoding(headers: HeaderBag): boolean {
  return requestRepresentationFacts(headers).isCompressed
}

/**
 * Compatibility wrapper: the full-request verdict (path + URL carriers + headers + body, through the protocol codec)
 * lives in `core/scope/policy.ts`, so the environment contract, broker and browser all agree on a verified read.
 */
export function isGraphqlReadOnlyQuery(
  pathAndQuery: string,
  body: string | null | undefined,
  headers?: HeaderBag,
  options?: { confirmedEndpoints?: readonly string[]; origin?: CanonicalOrigin; method?: string },
): boolean {
  return isVerifiedReadOnlyGraphqlQuery(pathAndQuery, body, headers ?? undefined, options)
}

/**
 * Non-overridable structural safety invariants that ALWAYS require explicit human approval, even
 * when an operator has approved a route pattern ("Approve similar"): RCE proofs, concurrent race
 * bursts, compressed request bodies, over-cap bodies (>64 KiB), malformed multipart uploads, and
 * HTTP method-override carriers (`R2-H-1`).
 */
export function detectNonOverridableEscalationReason(input: {
  method?: string | undefined
  pathAndQuery?: string | undefined
  bodyPreview?: string | null | undefined
  headers?: HeaderBag
  hasMultipart?: boolean | undefined
  isRceProof?: boolean | undefined
  isRaceBurst?: boolean | undefined
  hasCompressedBody?: boolean | undefined
  hasMethodOverride?: boolean | undefined
}): string | null {
  if (input.isRceProof) {
    return 'RCE proof-of-execution probe always requires explicit human approval.'
  }
  if (input.isRaceBurst) {
    return 'Concurrent race-condition burst always requires explicit human approval.'
  }
  const override = detectMethodOverride({
    method: input.method ?? 'POST',
    ...(input.pathAndQuery !== undefined ? { pathAndQuery: input.pathAndQuery } : {}),
    ...(input.headers != null ? { headers: input.headers } : {}),
    body: input.bodyPreview ?? null,
  })
  if (input.hasMethodOverride || override.hasOverride) {
    const detail =
      override.carriers.length > 0
        ? ` (${override.carriers.join(', ')} -> ${override.effectiveMethod})`
        : ''
    return `HTTP method-override carriers${detail} always require explicit human approval.`
  }
  if (input.hasCompressedBody || hasCompressedContentEncoding(input.headers)) {
    return 'Compressed (Content-Encoding) request bodies cannot be classified and always require explicit human approval.'
  }
  if ((input.bodyPreview?.length ?? 0) > MAX_KEYWORD_SCAN_CHARS) {
    return `Request body exceeds the ${Math.round(MAX_KEYWORD_SCAN_CHARS / 1024)} KiB classification cap and always requires explicit human approval.`
  }
  const multipartKind = detectMultipartRequest(input)
  if (multipartKind === 'malformed_multipart') {
    return 'Malformed multipart upload (missing or invalid boundary) always requires explicit human approval.'
  }
  return null
}

/**
 * Route-level structural escalations (well-formed multipart upload and HTTP DELETE). These
 * escalate in Stage 1A when unapproved, but are honored once the operator explicitly approves the
 * exact normalized route via "Approve similar" (Stage 1B).
 */
export function detectRouteStructuralEscalationReason(input: {
  method: string
  pathAndQuery?: string | undefined
  bodyPreview?: string | null | undefined
  headers?: HeaderBag
  hasMultipart?: boolean | undefined
}): string | null {
  const multipartKind = detectMultipartRequest(input)
  if (multipartKind === 'multipart') {
    return 'Multipart file upload probe always requires explicit human approval.'
  }
  const effectiveMethod = detectMethodOverride({
    method: input.method,
    ...(input.pathAndQuery !== undefined ? { pathAndQuery: input.pathAndQuery } : {}),
    ...(input.headers != null ? { headers: input.headers } : {}),
    body: input.bodyPreview ?? null,
  }).effectiveMethod
  if (input.method === 'DELETE' || effectiveMethod === 'DELETE') {
    return 'HTTP DELETE requests always require explicit human approval.'
  }
  return null
}
