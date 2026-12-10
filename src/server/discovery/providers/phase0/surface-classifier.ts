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

/**
 * Wire ceiling for one declared parameter name (deep nested bracket paths such as `a[b][0][c]` stay well inside it).
 * kovo-cap: physical:PARAM_NAME_WIRE_BYTES
 */
const MAX_PARAM_NAME_BYTES = 128
/**
 * Structural reject set for a parameter name: C0/C1 control chars, any whitespace, and the URL / header / cookie
 * delimiters that would split or re-shape the wire token. Bracket (`user[role]`, `ids[]`) and `$` (`$filter`) names
 * are ordinary tokens and pass.
 */
const PARAM_NAME_REJECT_RE = /[\u0000-\u001f\u007f-\u009f\s"#%&'(),/:;<=>?@\\^`{|}]/u
const PROTO_POLLUTION_SEGMENTS: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
])

/** Reject prototype-accessor segments in dotted/bracketed parameter paths (`R2-C-2`). */
function hasPrototypePollutionSegment(name: string): boolean {
  return name.split(/[.[\]]+/).some(seg => PROTO_POLLUTION_SEGMENTS.has(seg.trim()))
}

/** Non-empty, bounded token free of control chars, whitespace, and wire delimiters. */
function isWireSafeParamName(name: string): boolean {
  if (!name || Buffer.byteLength(name, 'utf8') > MAX_PARAM_NAME_BYTES) return false
  return !PARAM_NAME_REJECT_RE.test(name)
}

/** Wire-safe parameter name with no prototype accessor; dotted paths never travel in a query. */
function isUsefulParamForLocation(name: string, location: ParamLocation): boolean {
  if (!isWireSafeParamName(name) || hasPrototypePollutionSegment(name)) return false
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
