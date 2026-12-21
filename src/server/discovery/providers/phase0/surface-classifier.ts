/**
 * The ONE Phase-0 `endpoint_params` write, shared by declared-spec ingestion, the declared RouteGuardIR tail, and the
 * operation-ledger fold. It stores no name-derived semantics: endpoint rank is the neutral schema default (ordering is
 * the reasoning layer's job), a bare parameter name never implies an anti-forgery token or an object identifier, and
 * only the wire-safety check filters. The object-identifier fact is structural: a declared path-template slot.
 */
import type { ParamLocation } from '../../../../domain.ts'
import type { Store } from '../../../store.ts'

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
/** Prototype-accessor segment (a `switch`, not an object table: a `__proto__` literal key would set the prototype). */
function isPrototypeAccessorSegment(seg: string): boolean {
  switch (seg) {
    case '__proto__':
    case 'constructor':
    case 'prototype':
      return true
    default:
      return false
  }
}

/** Reject prototype-accessor segments in dotted/bracketed parameter paths (`R2-C-2`). */
function hasPrototypePollutionSegment(name: string): boolean {
  return name.split(/[.[\]]+/).some(seg => isPrototypeAccessorSegment(seg.trim()))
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

export interface SurfaceParamRow {
  readonly runId: string
  readonly endpointId: string
  readonly name: string
  readonly location: ParamLocation
  readonly source: string
}

/**
 * Upsert one wire-safe surface parameter (returns `false` when the name is rejected). A declared path-template slot
 * is the object-identifier fact; a bare name (`valid`, `paid`, `userId`) never is, and no name implies a CSRF token.
 */
export function upsertSurfaceParam(
  storage: Pick<Store, 'upsertEndpointParam'>,
  row: SurfaceParamRow,
): boolean {
  if (!isUsefulParamForLocation(row.name, row.location)) return false
  storage.upsertEndpointParam({ ...row, isCsrf: false, isObjectId: row.location === 'path' })
  return true
}
