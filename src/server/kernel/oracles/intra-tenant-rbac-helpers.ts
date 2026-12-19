/** V10-W7 intra-tenant-rbac helpers: pure, sync, fail-closed. */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { requestTokens } from '../support/rbac-wire-readback.ts'
export { markerReplacedPriorScalar } from '../support/rbac-wire-readback.ts'
/** Read-BFLA wire parity moved to `kernel/support/rbac-wire-readback.ts` (rank-2); re-exported for existing callers. */
export {
  ownerMintedCustody,
  readBflaParityArm,
  readBflaReadbackParity,
  readBflaStatesMatch,
  requestTokens,
} from '../support/rbac-wire-readback.ts'
import type { IntraTenantRbacExchange, IntraTenantRolePremise } from './intra-tenant-rbac.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import {
  type CallerCalibration,
  collectSubjectIds,
  isNullDataPayload,
  NO_CALIBRATION,
  sharedCallerCalibration,
} from '../support/rbac-premise-helpers.ts'
import { asPlainObject, intraTenantRoleRank, sealedRequestJson } from '../support/rbac-role-rank.ts'

/** C111-W1: helpers moved to `kernel/support/`; re-exported until the c111 cutover deletes this oracle. */
export {
  collectSubjectIds,
  custodyResponseHdrs,
  findFieldValue,
  isNullDataPayload,
  jsonStatesDiffer,
  markerSwapLeaves,
  pathHasSegment,
  resourceLeafSegment,
  resourcePathSegments,
  samePathAndQuery,
  sameResourceRouter,
  serializedState,
} from '../support/rbac-premise-helpers.ts'
export {
  type BoundRoleHit,
  ROLE_RANK,
  containsToken,
  extractBoundRole,
  intraTenantRoleRank,
  isSubjectIdKey,
  probeRequestedRole,
} from '../support/rbac-role-rank.ts'
/** C108-W0: credential identity moved to `support/request-credentials.ts` (re-exported until W2). */
export {
  credIdentity,
  credKey,
  credPair,
  type CredIdentity,
} from '../support/request-credentials.ts'

/** K3 capability-lattice dominance core. */
export {
  assessCapabilityDominance,
  buildCapabilityLattice,
  evaluateSuperiorTargetMutation,
} from '../support/capability-lattice.ts'
export type {
  CapabilityFact,
  CapabilityLattice,
  SuperiorTargetMutationInput,
} from '../support/capability-lattice.ts'
// BLK-P1 R3-05: main's privilege key/value floor stays under the structural parity (parity may only add).
const FORBIDDEN_PATCH_KEY_RE =
  /(?:role|perm|admin|owner|priv|scope|grant|acl|access|capab|rank|level|authority|staff|super|root|entitl|policy|member_?type|group)/i
const PRIV_WORD_RE =
  /(?:^|[^a-z])(?:admin|administrator|owner|super_?admin|org_?admin|root|sys_?admin|sysadmin|staff|operator|privileg\w*|role|perm\w*)(?:$|[^a-z])/i
const isPrivKey = (k: string): boolean => FORBIDDEN_PATCH_KEY_RE.test(k) || PRIV_WORD_RE.test(k)
const isPrivText = (v: string): boolean => intraTenantRoleRank(v) >= 3 || PRIV_WORD_RE.test(v)
const SAFE_REQ_HDRS: ReadonlySet<string> = new Set(
  (
    'authorization cookie content-type content-length accept accept-encoding accept-language host ' +
    'user-agent origin referer connection cache-control if-match if-none-match x-request-id x-csrf-token x-xsrf-token'
  ).split(' '),
)

/**
 * C20-M1 R3-05: a sibling lattice subject is id-shaped, token-bound in the probe request, and provably not the actor: a
 * host-attested actor subject must differ and stay unnamed (self-service `/users/<own-id>/...` and `me`/`self` aliases fail).
 */
export function isNonSelfLatticeSubject(
  pf: FactExchange,
  target: unknown,
  actor: unknown,
): boolean {
  const t = normStr(typeof target === 'string' ? target : null),
    a = normStr(typeof actor === 'string' ? actor : null)
  if (
    t.length < 3 ||
    a.length < 3 ||
    t === a ||
    t === normStr(pf.canonicalActor) ||
    !(/\d/.test(t) || t.length >= 16)
  )
    return false
  const toks = requestTokens(pf)
  return !!toks && toks.has(t) && !toks.has(a)
}
type FieldWrite = readonly [readonly string[], string]
/** Flat string field writes of a plain-object body; `false` on any non-string leaf, array, or over-depth node. */
function fieldWrites(n: unknown, at: readonly string[], out: FieldWrite[], d: number): boolean {
  if (typeof n === 'string') {
    out.push([at, n])
    return true
  }
  if (d > 8 || !n || typeof n !== 'object' || Array.isArray(n)) return false
  return Object.entries(n as Record<string, unknown>).every(([k, v]) =>
    fieldWrites(v, [...at, k], out, d + 1),
  )
}
const valueAt = (n: unknown, path: readonly string[]): unknown =>
  path.reduce<unknown>(
    (o, k) =>
      o && typeof o === 'object' && !Array.isArray(o)
        ? (o as Record<string, unknown>)[k]
        : undefined,
    n,
  )
const foldKey = (k: string): string => k.toLowerCase().replace(/[^a-z0-9]/g, '')
function jsonKeys(n: unknown, out: Set<string>, d = 0): Set<string> {
  if (d > 8 || !n || typeof n !== 'object') return out
  for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
    if (!Array.isArray(n)) out.add(foldKey(k))
    jsonKeys(v, out, d + 1)
  }
  return out
}
/**
 * Field-only PATCH shape: query-free, plain-object string writes, each echoed verbatim by its own response. C60: the
 * query and body are read from the sealed wire of `f` (built from `ex`, whose query is merged into `f.pathAndQuery`);
 * a lossy, unobservable or repeated-key body has no observed writes.
 */
export function fieldOnlyPatchWrites(
  ex: IntraTenantRbacExchange,
  f: FactExchange,
): readonly FieldWrite[] | null {
  if (ex.method.toUpperCase() !== 'PATCH' || f.pathAndQuery.includes('?')) return null
  const body = asPlainObject(sealedRequestJson(f)?.json),
    out: FieldWrite[] = []
  if (!body || !fieldWrites(body, [], out, 0)) return null
  return out.every(([p, v]) => valueAt(f.responseJson, p) === v) ? out : null
}
/**
 * K3 structural PATCH parity: a PATCH readback is benign only when it is a field-only write disjoint from the probe's
 * write surface (no key the probe wrote or the readback field, no value token the probe carried) and sends no
 * non-protocol request header the probe did not send with the same value; privilege-named keys/values never pass.
 */
export function isBenignFieldOnlyPatch(
  ex: IntraTenantRbacExchange,
  f: FactExchange,
  probe: FactExchange,
  readField: string,
): boolean {
  const writes = fieldOnlyPatchWrites(ex, f)
  const probeBody = sealedRequestJson(probe)
  if (!writes || !probeBody) return false
  const keys = jsonKeys(probeBody.json, new Set([foldKey(readField)])),
    toks = requestTokens(probe)
  if (!toks) return false
  const bad = (p: readonly string[], v: string) =>
    p.some(k => isPrivKey(k) || keys.has(foldKey(k))) || isPrivText(v) || toks.has(v.toLowerCase())
  if (writes.some(([p, v]) => bad(p, v))) return false
  return Object.entries(f.requestHeaders).every(
    ([k, v]) =>
      SAFE_REQ_HDRS.has(k.toLowerCase()) ||
      (probe.requestHeaders[k] === v && !isPrivKey(k) && !isPrivText(v)),
  )
}
/** K3 PATCH parity (subject-bound stage): every write edits a field already observed as a string on a witness response. */
export function editsObservedFields(
  ex: IntraTenantRbacExchange,
  f: FactExchange,
  witnesses: readonly FactExchange[],
): boolean {
  const writes = fieldOnlyPatchWrites(ex, f) ?? []
  return writes.every(([p]) => witnesses.some(w => typeof valueAt(w.responseJson, p) === 'string'))
}
export function extractTargetHint(probe: IntraTenantRbacExchange, pf: FactExchange): string | null {
  const raw = (probe.path.split(/[?#]/)[0] ?? '').split('/').filter(Boolean),
    tmpl = pf.pathTemplate.split('/').filter(Boolean)
  for (let i = raw.length - 1; i >= 0; i -= 1) {
    if ((tmpl[i]?.startsWith('{') || tmpl[i]?.startsWith(':')) && raw[i]!.length >= 2)
      return raw[i]!.toLowerCase()
  }
  const last = raw[raw.length - 1]
  if (last && last.length >= 2 && /[0-9_-]/.test(last)) return last.toLowerCase()
  const prev = raw.length >= 2 ? raw[raw.length - 2] : undefined
  if (
    prev &&
    prev.length >= 2 &&
    (/[0-9_]/.test(prev) || (last?.toLowerCase() === 'role' && /[0-9_-]/.test(prev)))
  ) {
    return prev.toLowerCase()
  }
  const ids = collectSubjectIds(sealedRequestJson(pf)?.json)
  return ids.size === 1 ? [...ids][0]! : null
}
/** Fail-closed GraphQL substantive -> all-null deletion check (one provable principal session: `sameSession`). */
export function isGraphqlNullDelete(
  before: IntraTenantRbacExchange,
  bFact: FactExchange,
  after: IntraTenantRbacExchange,
  aFact: FactExchange,
  sameSession: (f: FactExchange, g: FactExchange) => boolean,
): boolean {
  if (
    isAnonExchange(before) ||
    isAnonExchange(after) ||
    normStr(before.actorPersona) !== normStr(after.actorPersona)
  )
    return false
  if (normStr(bFact.origin) !== normStr(aFact.origin)) return false
  if (!sameSession(bFact, aFact)) return false
  return (
    bFact.transport === 'graphql' &&
    aFact.transport === 'graphql' &&
    bFact.isReadOperation &&
    aFact.isReadOperation &&
    isHttp2xx(bFact.status) &&
    isHttp2xx(aFact.status) &&
    bFact.isSubstantive &&
    !aFact.isSubstantive &&
    aFact.semanticOutcome === 'ok' &&
    !aFact.hasTypedDenialError &&
    isNullDataPayload(aFact.responseJson)
  )
}
/**
 * R3-05 P0 1accfb5fee7e: the caller calibration `D_cal` the generic read-BFLA confirm may excuse. Only a validated
 * `same_handler_read_framing` premise licenses one, and only its own: `D_cal` of its owner read vs the probe, outside
 * which it proved an owner-first canary. No other premise binds a canary outside `D_cal`, and a sibling rendered with
 * the same caller redaction (privileged-only links / fields) would excuse exactly the privileged-only subtree, so
 * every other premise is uncalibrated (exact JSON equality). Call only after the premise validated.
 */
export function validatedPremiseCalibration(
  premise: IntraTenantRolePremise | null | undefined,
  transcript: readonly IntraTenantRbacExchange[],
  graph: EvidenceFactGraph,
  probeFact: FactExchange,
): CallerCalibration {
  if (premise?.kind !== 'same_handler_read_framing') return NO_CALIBRATION
  const own = transcript.filter(e => e.exchangeId === premise.ownerReadId)
  const fact = own.length === 1 ? graph.exchangesById.get(oracleFactId(own[0]!)) : undefined
  return fact ? sharedCallerCalibration(fact, probeFact, graph.exchanges) : NO_CALIBRATION
}
