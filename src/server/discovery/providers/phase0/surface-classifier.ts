/**
 * Structural Phase-0 surface classifier shared by declared-spec ingestion and the discovery SPI tail: endpoint
 * ordering priority and the `endpoint_params` wire-shape flags. Ordering only; it never gates coverage.
 */
import type { ParamLocation } from '../../../../domain.ts'
import type { Phase0SurfaceClassifier } from '../index.ts'

/** Framework anti-forgery token field names as the frameworks themselves declare them (wire contract, not semantics). */
const CSRF_PARAM_RE =
  /^(?:_csrf|csrf[_-]?token|xsrf[_-]?token|csrfmiddlewaretoken|__requestverificationtoken|authenticity_token|_token)$/i

/** Identifier-shaped parameter names (`id`, `uuid`, `<entity>_id`). */
const OBJECT_ID_PARAM_RE = /^(?:id|uuid|[a-z0-9_]*_?id)$/i

const PARAM_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.[-]{0,63}$/
const PROTO_POLLUTION_SEGMENTS: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
])

/** Reject prototype-accessor segments in dotted/bracketed parameter paths (`R2-C-2`). */
function hasPrototypePollutionSegment(name: string): boolean {
  return name.split(/[.[\]]+/).some(seg => PROTO_POLLUTION_SEGMENTS.has(seg.trim()))
}

/** Wire-safe parameter name: identifier charset and no prototype accessor; dotted paths never travel in a query. */
function isUsefulParamForLocation(name: string, location: ParamLocation): boolean {
  if (!PARAM_NAME_RE.test(name) || hasPrototypePollutionSegment(name)) return false
  return !(location === 'query' && name.includes('.'))
}

/**
 * Structural endpoint priority (no path wordlists): state-mutating methods rank above reads, then path parameters,
 * code-attested sinks and declared unauthenticated access. Ordering only; never gates coverage.
 */
export function scoreEndpointRisk(
  method: string,
  pathTemplate: string,
  sinkKinds: readonly string[] = [],
  authReq?: string | null,
): number {
  const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase())
  let score = mutating ? 60 : 45 // state-mutating methods +15 over the plain read baseline
  if (/:[a-zA-Z0-9_]+|\{[a-zA-Z0-9_]+\}/.test(pathTemplate)) score += 8
  if (sinkKinds.length > 0) score += Math.min(20, sinkKinds.length * 7)
  if (authReq === 'none') score += 5
  return Math.max(10, Math.min(100, score))
}

export const PHASE0_SURFACE_CLASSIFIER: Phase0SurfaceClassifier = Object.freeze({
  riskOf: (method: string, pathTemplate: string) => scoreEndpointRisk(method, pathTemplate),
  isCsrf: (name: string) => CSRF_PARAM_RE.test(name),
  isObjectId: (name: string) => OBJECT_ID_PARAM_RE.test(name),
  isUseful: (name: string, location: ParamLocation) => isUsefulParamForLocation(name, location),
})
