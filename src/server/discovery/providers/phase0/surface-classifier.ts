/**
 * Structural Phase-0 surface classifier shared by declared-spec ingestion and the discovery SPI tail. It stores no
 * name-derived semantics: endpoint rank is the neutral schema default (ordering is the reasoning layer's job), a bare
 * parameter name never implies an anti-forgery token or an object identifier, and only the wire-safety predicate
 * (`isUseful`) filters. Structural facts (method, path-param slots, declared security) ride on the rows themselves.
 */
import type { ParamLocation } from '../../../../domain.ts'
import type { Phase0SurfaceClassifier } from '../index.ts'

/** Neutral rank for every Phase-0 row: the `endpoints.risk_score` column default (no magic structural weights). */
export const NEUTRAL_ENDPOINT_RISK = 50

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

/** A declared path-template slot is the structural object-identifier fact; a bare name (`valid`, `paid`) never is. */
export function isDeclaredPathSlot(location: ParamLocation): boolean {
  return location === 'path'
}

export const PHASE0_SURFACE_CLASSIFIER: Phase0SurfaceClassifier = Object.freeze({
  riskOf: () => NEUTRAL_ENDPOINT_RISK,
  isCsrf: () => false,
  isObjectId: () => false,
  isUseful: (name: string, location: ParamLocation) => isUsefulParamForLocation(name, location),
})
