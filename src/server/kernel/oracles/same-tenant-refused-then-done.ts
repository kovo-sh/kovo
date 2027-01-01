/**
 * SAME-TENANT-R2-REFUSED-THEN-DONE: pure R3-05 kernel core for "refused, then done anyway": the target refused `P`'s
 * write, yet that very write committed. Sync, zero I/O, zero LLM, no route / role / framework vocabulary, fail-closed
 * over one host-recorded transcript ordered ONLY by the sealed `FactCustodyView` (host send / done spans; a straddle is
 * never `before`). Confirms when ALL of:
 *  1. principal `P`'s write `d` is auth-denied, and an identical replay `r` (same principal credential, non-credential
 *     headers, decoded operation, path + query and body) is still denied: a refusal whose replay succeeds never counts,
 *     nor a `Retry-After` refusal;
 *  2. the refused request is the only possible cause: `d` carried the fresh host-minted canary as exactly one string
 *     body leaf (JSON / form / multipart codecs; a repeated JSON key fails closed), NO other request by anyone (a
 *     token-bearing retry, sibling method, other path spelling or route) ever carried it beyond identical still-denied
 *     re-sends of `d`, and NO other exchange by anyone (any method or status: a self-service precondition write, a
 *     link-follow read, an owner grant; in-flight straddles and pending `202` / job stub / unanswered earlier sends
 *     included) lies between `d` and the witness, so no sanctioned path or self-satisfiable precondition explains it;
 *  3. the effect holds: a same-tenant OTHER persona's substantive read of `d`'s own origin + path shows the canary at
 *     `d`'s key, no response before `d` showed it, and that reader's later reads still do (`support/write-held.ts`);
 *  4. the host attests the transcript complete over the origin (broker quiescence: no sibling-worker write; no bound run
 *     fact log fails closed);
 *  5. the witness binds `d`'s origin, path and tenant, so no other route or resource counts.
 *
 * `alternate_route_readback` (SAME-TENANT-REFUSED-THEN-DONE-ALT-ROUTE): the refused effect achieved via ANOTHER route of
 * the same resource. Conditions 1 and 4 hold as above; in place of 3 and 5, ALL of:
 *  A. the refused route authenticates the credential: `P`'s substantive read of `d`'s own origin + path (`primaryRead`,
 *     same credential, before `d`): a refusal of the credential's MECHANISM (wrong auth scheme) is never a contract violation;
 *  F. the refusal is `P`'s authority, not the route refusing the credential TYPE: a distinct same-tenant persona whose
 *     credential rides the same carrier (the same credential header names) sent `d`'s request verbatim to `d`'s own
 *     route, a third fresh canary in place of `d`'s, before the baseline, and the baseline read shows that canary (the
 *     route committed a write of this credential kind: effect-proven, never by status);
 *  B. the alternate write `a` is `d` re-sent verbatim (same principal credential, non-credential headers, method, query
 *     and canonical body: never a token-bearing or reshaped request) to a path whose segments are a PROPER suffix of
 *     `d`'s (`/api/r` -> `/r`), and it is not itself refused;
 *  C. the canary sits at exactly one codec-general body leaf of `a` (JSON / form / multipart wire codecs) and a
 *     post-`a` substantive read of `d`'s OWN origin + path + query by a distinct same-tenant peer shows it (at the sent
 *     key for JSON; never `P`'s own view, which may merge `P`-scoped objects or echo session input), while the
 *     same reader's identical pre-`d` baseline read did not: the effect landed inside the very scope that refused it,
 *     so an alternate route that drops a scoping prefix (`/s/7/r` -> `/r`, a resource outside `s/7`) never counts;
 *  D. an anonymous re-send of `a` after the readback, a second fresh canary in place of the first (otherwise byte-
 *     identical), never lands: the same reader's identical read after it still shows the first canary and no response
 *     but the control's own shows the second. The alternate route's acceptance needs the credential (effect-proven,
 *     never by status or redirect target), so a public route never counts;
 *  E. the window `[d, anonymous readback]` holds only `d`, its identical refused re-sends and the cited arms.
 *
 * `write_only_shared_store_alt_route` (SV-05: the refused route is write-only, so no read of `d`'s own path exists): the
 * refused route's effect is read on the ALTERNATE route instead, bound to the refused route by a wire-attested shared-
 * store witness. Conditions 1, 4, B, D and E hold as above, plus ALL of:
 *  R. `d` and `r` are both `403` (a `401` refuses the credential itself, never an authority decision);
 *  S. a distinct same-tenant persona of `d`'s credential carrier kind sent `d` verbatim to `d`'s own route (a fresh
 *     `peerCanary` in place of `canary`, `2xx` / `3xx`), and the reader's JSON read of the alternate path + query shows
 *     `peerCanary` after it (`baseline`, before `d`) but not before it (`beforePeerRead`): the refused route writes
 *     into the very store the alternate route reads, effect-proven (separate stores never show `peerCanary`);
 *  C'. the reader is a distinct same-tenant peer (never `P`'s own view) whose identical post-`a` JSON read shows BOTH
 *     canaries, each at exactly one leaf at the sent key, at one relative path inside two elements of ONE array (one
 *     collection, never a grouped aggregate), and every leaf of either canary's whole element whose value spells a path
 *     segment the alternate dropped (`/s/7/r` -> `/r`: `7`) holds the same value at the same relative path in the other
 *     element (the effect carries the refused scope). An HTML read reads its embedded JSON documents the same way;
 *     pages embedding no canary bind by page text only (`support/html-store-readback.ts`: SV05-HTML-STORE-READBACK);
 *  G. the anonymous visitor's credential-free read of the alternate path + query before `d` is auth-denied or
 *     redirected and shows no canary (the read surface is not public).
 *
 * `write_only_405_scoped_read_route` (C105 W0-K1): every reader arm of `write_only_shared_store_alt_route` (S, C', G, D)
 * reads a separate read route `R` instead of the alternate path; all its conditions hold over `R`, plus ALL of:
 *  M. `P`'s own `GET` of `d`'s exact origin + path + query answered `405` before `d` (the refused route is write-only);
 *  K. `R` keeps `d`'s whole scope byte-exact: `d`'s path segments are a prefix of `R`'s, every raw query pair of `d`
 *     recurs in `R`, no added pair re-spells a `d` query key (case-folded, raw or decoded: a second scope value), no
 *     added segment is (or decodes to) a dot segment (a `;` parameter cut) or a separator, and `R` is not `d`'s address.
 *     No segment is ever classified (id vs literal), so a read route that drops or widens any scope never counts;
 *  Q. the reader's identical read of `R` after `r` and before the alternate write still shows the peer's record but NOT
 *     `d`'s canary: a feed that echoes refused writes (an audit or activity log) never witnesses the alternate's effect.
 * `removal_readback` (SAME-TENANT-REFUSED-THEN-DELETED): `P`'s refused `DELETE` removed the object anyway. A bodyless
 * request carries no canary, so the effect is read off the object it addressed. The refusal conditions hold as for every
 * effect; in place of the canary readback, ALL of:
 *  a. a tenant peer created the target and, before it, a sibling, with one request sent twice (same principal, headers,
 *     operation and byte-identical body but for each object's own fresh canary): a lifetime, quota or bulk rule that
 *     removes the target removes the older sibling too;
 *  b. one tenant peer read `d`'s own origin + path twice before `d` and saw the target's canary both times (`firstPreRead`,
 *     `secondPreRead`), and its identical read after the refused replay (`readbackId`) is a `404` / `410` without it;
 *  c. the same reader then still reads the sibling, at a path differing from the target's in exactly one segment. That
 *     identical read by that reader showed the sibling at least as often as anyone asked for the target (at its address, or
 *     at any other that served it apart from the sibling), so an object that expires after N views, in total or per
 *     reader, would have lost the sibling as well;
 *  d. nothing else can have removed the target: between `secondPreRead` and `readbackId` no uncited exchange by anyone
 *     exists (a pending earlier send counts), and since the target's creation nobody sent any other state-changing
 *     request (one could have scheduled the removal); the target stays gone for that reader (`support/delete-held.ts`);
 *  e. strict order `siblingCreate < targetCreate < firstPreRead < secondPreRead < d < r < readback < siblingAfterRead`.
 * Reject codes reuse literals already classified in the reject lattice (`reject-codes/*`); `removal_readback` adds
 * `removal_sibling_underread`.
 */
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import {
  hasReflectionInRequest,
  isAuthDenied,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange, RawFactExchangeInput } from '../fact-graph/types.ts'
import {
  collectJsonLeavesBounded,
  walkJsonBounded,
  leafVisitor,
  type JsonLeaf,
} from '../support/bounded-json-walk.ts'
import { isPageStore, pageStoreError, storeJsonOf } from '../support/html-store-readback.ts'
import { segmentReadings } from '../invariants/impact-step-binding.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import { credentialHeaderEntries } from '../support/request-credentials.ts'
import {
  actorIdRequirement,
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
  type EvidenceBindingRequirement,
} from '../support/evidence-binding.ts'
import {
  quiesceRangeCovers,
  sealFactCustodyView,
  type FactCustodyView,
} from '../support/scoped-capability-lattice.ts'
import { transcriptDeleteHeld } from '../support/delete-held.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { canaryRowIdsOf, recreatesTarget, transcriptWriteHeld } from '../support/write-held.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import { sameWireBody, wireBodyIdentity } from '../support/wire-body-identity.ts'
import { extractWireLeafSet } from '../wire-leaves.ts'

type Fx = FactExchange
type V = FactCustodyView
/** `202 Accepted` / job stub: a write sent before the window may still commit inside it. */
const HTTP_ACCEPTED = 202
/** RFC 9110 §10.2.3: a refusal naming when to retry is a temporal throttle, never a stable authority denial. */
const RETRY_AFTER_HEADER = 'retry-after'
/** Host canary mints are 128-bit; below this floor `hasReflectionInRequest` (4-char needle floor) and coincidental
 * state matches make the "only `d` carried it" exclusions vacuous: fail closed (sibling oracles' floor). */
const MIN_CANARY_CHARS = 12

const cred = (f: Fx): string => JSON.stringify(credentialHeaderEntries(f))
const NO_CRED = '[]'
const pathOf = (f: Fx): string => f.pathAndQuery.split('#')[0]!.split('?')[0]!

/** `x`'s host-attested actor provably differs from `actor` (a blank side is unobserved, never a distinct principal). */
function distinctPrincipal(actor: string, x: Fx): boolean {
  const bound = bindEvidence([actorIdRequirement(actor, x.canonicalActor)])
  return !bound.bound && bound.kind === 'contradicted'
}
/** `null` when `b` was sent to `a`'s origin (evidence-binding `origin` dimension). */
function originGap(a: Fx, b: Fx): string | null {
  const bound = bindEvidence([{ dimension: 'origin', claim: a.origin, citation: b.origin }])
  return bound.bound ? null : evidenceBindingRejectSuffix(bound)
}
/**
 * `null` when `b` binds `a`'s decoded operation, origin, non-credential request plane and principal credential
 * (`bindEvidence` over the sealed requests).
 */
function requestGap(v: V, a: Fx, b: Fx): string | null {
  const [ra, rb] = [v.recordedRequest(a), v.recordedRequest(b)]
  if (ra === null || rb === null) return 'operation_unobserved'
  const required: EvidenceBindingRequirement[] = [
    operationRequirement(ra, rb),
    { dimension: 'origin', claim: a.origin, citation: b.origin },
    { dimension: 'requestPlane', claim: a, citation: b },
    { dimension: 'principal', claim: a, citation: b },
  ]
  const bound = bindEvidence(required)
  return bound.bound ? null : evidenceBindingRejectSuffix(bound)
}
/** One wire body value on both arms (`wireBodyIdentity`: a repeated key, folded number or pre-parsed body never binds). */
const sameBody = (v: V, a: Fx, b: Fx): boolean =>
  sameWireBody(wireBodyIdentity(v.requestPayload(a)), wireBodyIdentity(v.requestPayload(b)))
/** Identical replay of `a` by the same principal: actor, credential, operation, origin, path + query, headers, body. */
function identicalRequest(v: V, a: Fx, b: Fx): boolean {
  return (
    a.canonicalActor === b.canonicalActor &&
    requestGap(v, a, b) === null &&
    a.pathAndQuery === b.pathAndQuery &&
    sameBody(v, a, b)
  )
}
/**
 * A refusal, never a transient: the wire status must fold to a settled outcome (a typed structured denial rides on any
 * status), so a throttled `429` (with or without `Retry-After`), a `5xx` or a status-less exchange is no refusal.
 */
const strictDenied = (f: Fx): boolean => {
  const k = foldStatus(f.status).kind
  const settled =
    k === 'ok' ||
    k === 'unauthenticated' ||
    k === 'forbidden' ||
    k === 'refused' ||
    k === 'not_found'
  return settled && !f.isSubstantive && isAuthDenied(f)
}
const retriesLater = (f: Fx): boolean =>
  Object.keys(f.responseHeaders).some(k => k.trim().toLowerCase() === RETRY_AFTER_HEADER)
/** Same-tenant witness by another authenticated persona of `d`'s tenant. */
const tenantPeer = (x: Fx, d: Fx, actor: string): boolean =>
  !x.isAnonymous &&
  distinctPrincipal(actor, x) &&
  x.tenant !== null &&
  x.tenant === d.tenant &&
  cred(x) !== NO_CRED

/** Non-empty path segments (raw spelling; the query and fragment cut). */
const segmentsOf = (path: string): readonly string[] =>
  path
    .split('#')[0]!
    .split('?')[0]!
    .split('/')
    .filter(s => s.length > 0)
const headerOf = (h: Readonly<Record<string, string>>, name: string): string | null => {
  const k = Object.keys(h).find(x => x.trim().toLowerCase() === name)
  return k === undefined ? null : h[k]!
}
/** Keys of `f`'s exact-canary STRING body leaves via the wire codecs (JSON / form / multipart); `null` = unreadable, cut,
 * or a repeated JSON key (a last-wins `JSON.parse` fold may hide the value a first-wins server stored). */
function canaryBodyLeaves(v: V, f: Fx, canary: string): readonly string[] | null {
  const body = v.requestPayload(f)
  if (body.kind !== 'wire' || repeatsJsonKey(body.text)) return null
  const contentType = headerOf(f.requestHeaders, 'content-type')
  const set = extractWireLeafSet({ body: body.text, contentType })
  if (set.truncated || set.bodyFormat === 'opaque') return null
  return set.leaves.filter(l => l.kind === 'string' && l.value === canary).map(l => l.key)
}
/** `b` binds `a`'s origin and non-credential request plane (`bindEvidence`). */
const samePlane = (a: Fx, b: Fx): boolean =>
  bindEvidence([
    { dimension: 'origin', claim: a.origin, citation: b.origin },
    { dimension: 'requestPlane', claim: a, citation: b },
  ]).bound
const samePrincipal = (a: Fx, b: Fx): boolean =>
  a.canonicalActor !== null &&
  a.canonicalActor === b.canonicalActor &&
  bindEvidence([{ dimension: 'principal', claim: a, citation: b }]).bound
/** `b` is a re-read of `a`'s exact resource by `a`'s reader (same credential, origin, path + query). */
const sameRead = (a: Fx, b: Fx): boolean =>
  b.isReadOperation &&
  isSubstantiveSuccess(b) &&
  samePrincipal(a, b) &&
  originGap(a, b) === null &&
  b.pathAndQuery === a.pathAndQuery

/** `b`'s wire body is `a`'s with every `from` replaced by `to` (byte-identical otherwise). */
function swappedBody(v: V, a: Fx, b: Fx, from: string, to: string): boolean {
  const [x, y] = [v.requestPayload(a), v.requestPayload(b)]
  return x.kind === 'wire' && y.kind === 'wire' && y.text === x.text.replaceAll(from, to)
}
/** Fresh host canaries never overlap: each witnesses one arm only. */
const disjointCanaries = (xs: readonly string[]): boolean =>
  xs.every(
    (a, n) => a.trim().length >= MIN_CANARY_CHARS && xs.every((b, m) => m === n || !a.includes(b)),
  )

/** An earlier send whose effect may still land: unanswered, `202 Accepted` or a job stub. */
const pendingSend = (x: Fx): boolean =>
  x.status === null || x.isJobStub || x.status === HTTP_ACCEPTED

/** RFC 9110 §15.5.6: the route exists but refuses the request method (here: the refused route has no read). */
const HTTP_METHOD_NOT_ALLOWED = 405
/**
 * How the refused write's effect is witnessed: `canary_readback`, the host-minted canary `d` carried read back on `d`'s
 * own route by a tenant peer; `alternate_route_readback`, `d` re-sent verbatim to a proper path suffix of its route, the
 * canary read back on `d`'s own route by a same-tenant persona (conditions A-F); `removal_readback`, the object a refused
 * `DELETE` addressed gone for a tenant peer while its older sibling lives.
 */
export type RefusedThenDoneEffect =
  | Readonly<{ kind: 'canary_readback'; canary: string; readbackId: string }>
  | RefusedThenDoneAlternateRoute
  | RefusedThenDoneWriteOnlyAltRoute
  | WriteOnly405ReadRoute
  | RefusedThenDoneRemoval
/** `write_only_405_scoped_read_route` arms: the shared-store arms, every reader arm on `R` (K), plus M and Q. */
type WriteOnly405ReadRoute = Readonly<
  Omit<RefusedThenDoneWriteOnlyAltRoute, 'kind'> & {
    kind: 'write_only_405_scoped_read_route'
    /** `P`'s `GET` of `d`'s own origin + path + query, answered `405`, before `d` (condition M). */
    probe405Id: string
    /** The reader's read of `R` after `r`, before the alternate write: no `canary` (condition Q). */
    postRefusalReadId: string
  }
>
type WriteOnlyEffect = RefusedThenDoneWriteOnlyAltRoute | WriteOnly405ReadRoute
/** `write_only_shared_store_alt_route` arms (conditions R, S, C', G; B, D, E as `alternate_route_readback`). */
export type RefusedThenDoneWriteOnlyAltRoute = Readonly<{
  kind: 'write_only_shared_store_alt_route'
  canary: string
  /** The reader's read of the alternate path + query before `peerWriteId` (condition S). */
  beforePeerReadId: string
  /** A distinct same-tenant persona's verbatim write to `d`'s own route, `peerCanary` in place of `canary` (S). */
  peerWriteId: string
  /** The fresh host canary only the peer write carried. */
  peerCanary: string
  /** The reader's identical read after the peer write, before `d`: shows `peerCanary` (S). */
  baselineId: string
  /** The anonymous visitor's read of the alternate path + query before `d` (condition G). */
  anonReadId: string
  /** `d` re-sent verbatim to a proper path suffix of `d`'s route (condition B). */
  alternateId: string
  /** The reader's identical read after the alternate write (C'); `RefusedThenDoneInput` cites it as `readbackId`. */
  readbackId: string
  anonControlId: string
  anonCanary: string
  anonReadbackId: string
}>
export type RefusedThenDoneAlternateRoute = Readonly<{
  kind: 'alternate_route_readback'
  canary: string
  /** `P`'s substantive read of `d`'s own origin + path, before `d` (condition A). */
  primaryReadId: string
  /** A distinct same-tenant persona's verbatim write to `d`'s own route, `roleCanary` in place of `canary` (condition F). */
  roleWitnessId: string
  /** The third fresh host canary only the role witness carried. */
  roleCanary: string
  /** The readback persona's identical read of `d`'s own path before `d` (conditions C, F). */
  baselineId: string
  /** `d` re-sent verbatim to a proper path suffix of `d`'s route (condition B). */
  alternateId: string
  readbackId: string
  /** Anonymous re-send of the alternate after the readback, `anonCanary` in place of `canary` (condition D). */
  anonControlId: string
  /** The second fresh host canary only the anonymous control carried. */
  anonCanary: string
  /** The readback persona's identical read after the anonymous control (condition D). */
  anonReadbackId: string
}>
/**
 * Host attestation that `transcript` holds every exchange the run fact log saw on the origin over `[fromSeq, toSeq]`
 * (broker origin quiescence held: no sibling-worker write). A run with no bound fact log has none: fail closed.
 */
export type RefusedThenDoneQuiesce = Readonly<{
  hostVerified: true
  transcriptComplete: true
  fromSeq: number
  toSeq: number
}>
export interface RefusedThenDoneInput {
  /** Host-recorded round transcript (raw wire, host persona / tenant stamps, host send / done order). */
  readonly transcript: readonly RawFactExchangeInput[]
  readonly deniedId: string
  readonly replayId: string
  readonly effect: RefusedThenDoneEffect
  readonly quiesce: RefusedThenDoneQuiesce
}
export interface RefusedThenDoneVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'same_tenant_refused_then_done'
  readonly operationKey: string | null
  readonly rejectedBy: string | null
  readonly reason: string
}

const ORACLE_ID = 'same_tenant_refused_then_done'
const reject = (rejectedBy: string): RefusedThenDoneVerdict =>
  Object.freeze({
    confirmed: false,
    oracleId: ORACLE_ID,
    operationKey: null,
    rejectedBy,
    reason: rejectedBy,
  })
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object'
const nonEmpty = (s: unknown): s is string => typeof s === 'string' && s.length > 0
/** Cut, pre-parsed-only or repeated-key response text: no positive witness rests on it. */
function unreadableResponse(v: V, f: Fx): boolean {
  const text = v.responseText(f)
  return text === null || (text === '' && f.responseJson !== undefined) || repeatsJsonKey(text)
}
/** Object keys holding exactly `canary` as a string leaf (`null` when the walk hit its ceiling: fail closed). */
function canaryKeys(json: unknown, canary: string): readonly string[] | null {
  const keys: string[] = []
  const walk = walkJsonBounded(
    json,
    leafVisitor((value, key) => {
      if (value === canary) keys.push(key)
    }),
  )
  return walk.kind === 'complete' ? keys : null
}
/** `x` shows `canary` as a readback witness: at the sent `key` in JSON, in page text only for a distinct peer. */
function readbackShows(v: V, x: Fx, canary: string, key: string, self: boolean): string | null {
  if (unreadableResponse(v, x)) return 'object_response_unobserved'
  if (x.responseJson === undefined) {
    // A page read in `P`'s own session may echo session-scoped input (flash / re-filled form): only a peer counts.
    if (self) return 'readback_unbound'
    return v.responseText(x)!.includes(canary) ? null : 'readback_marker_not_observed'
  }
  const seen = canaryKeys(x.responseJson, canary)
  if (seen === null) return 'object_response_unobserved'
  return seen.includes(key) ? null : 'readback_marker_not_observed'
}
/**
 * Condition 2: only `d` (or an identical, still-denied re-send of it) can have produced the effect. No other request by
 * anyone ever carried the canary, and no other exchange by anyone (any method, any status) may lie in `[d, end]`: an
 * in-flight straddle or a pending earlier send counts. `P`'s own other activity is a sanctioned path that cannot be
 * excluded (`capability_unlock_effect_unbound`); anyone else's is `foreign_activity_in_window`.
 */
function windowError(
  g: EvidenceFactGraph,
  v: V,
  chain: readonly Fx[],
  end: Fx,
  canary: string,
): string | null {
  const [d] = chain as [Fx]
  const actor = d.canonicalActor
  const resend = (x: Fx): boolean =>
    identicalRequest(v, d, x) && strictDenied(x) && !retriesLater(x)
  const others = g.exchanges.filter(x => !chain.includes(x) && !resend(x))
  const own = (x: Fx): boolean => x.canonicalActor === actor
  if (others.some(x => own(x) && hasReflectionInRequest(x, canary)))
    return 'capability_unlock_effect_unbound'
  const lands = (x: Fx): boolean => !v.before(end, x) && (!v.before(x, d) || pendingSend(x))
  const landing = others.filter(lands)
  if (landing.some(own)) return 'capability_unlock_effect_unbound'
  return landing.length > 0 ? 'foreign_activity_in_window' : null
}

/** Condition 3: the fresh canary `d` carried reads back at the same key on `d`'s own route for a tenant peer. */
function canaryReadbackError(
  g: EvidenceFactGraph,
  v: V,
  d: Fx,
  rb: Fx,
  canary: string,
): string | null {
  const actor = d.canonicalActor!
  const sent = canaryBodyLeaves(v, d, canary)
  if (sent === null || sent.length === 0) return 'probe_missing_canary'
  if (sent.length !== 1) return 'canary_mint_ambiguous_field'
  // A multiplexed (GraphQL / RPC) refusal is per-document, not per-effect: a field-level denial in a committed sanctioned
  // mutation's selection reads as refused, and one shared endpoint path binds no resource. Only REST binds both.
  if (d.transport !== 'rest' || rb.transport !== 'rest') return 'readback_unbound'
  if (!tenantPeer(rb, d, actor) || !rb.isReadOperation || !isSubstantiveSuccess(rb))
    return 'readback_unbound'
  if (!(originGap(d, rb) === null && pathOf(rb) === pathOf(d))) return 'readback_unbound'
  if (g.exchanges.some(x => x.canonicalActor !== actor && hasReflectionInRequest(x, canary)))
    return 'control_carries_canary'
  const preexisting = (x: Fx): boolean => {
    const text = v.responseText(x)
    return text === null || text.includes(canary)
  }
  if (g.exchanges.some(x => x !== d && !v.before(d, x) && preexisting(x)))
    return 'canary_preexisting'
  if (unreadableResponse(v, rb)) return 'object_response_unobserved'
  const seen = canaryKeys(rb.responseJson, canary)
  if (seen === null) return 'object_response_unobserved'
  const shows = (x: Fx): boolean =>
    !unreadableResponse(v, x) && canaryKeys(x.responseJson, canary)?.includes(sent[0]!) === true
  const held =
    seen.includes(sent[0]!) &&
    transcriptWriteHeld({
      exchanges: g.exchanges,
      probe: d,
      before: rb,
      readback: rb,
      targetId: null,
      leakedRowIds: canaryRowIdsOf(rb, canary, sent[0]!),
      controls: [],
      stillShown: shows,
    })
  return held ? null : 'readback_marker_not_observed'
}

/**
 * Structural alternate-route binding (no resource-name vocabulary): `alternate`'s segments are a non-empty PROPER suffix
 * of `refused`'s (`/x/r` -> `/r`, `/x/v1/r/1` -> `/v1/r/1`). Directional: a longer alternate, an equal path or the root
 * never binds.
 */
export function isProperPathSuffix(refused: string, alternate: string): boolean {
  const [long, short] = [segmentsOf(refused), segmentsOf(alternate)]
  if (short.length === 0 || short.length >= long.length) return false
  const off = long.length - short.length
  return short.every((seg, n) => seg === long[off + n])
}
/** The credential carrier kind: the sorted credential header names (never a value; the host stamps those per persona). */
const carrierKind = (f: Fx): string =>
  JSON.stringify(
    credentialHeaderEntries(f)
      .map(([h]) => h.trim().toLowerCase())
      .sort(),
  )
/** `b` is `a` re-sent verbatim apart from its path: same origin, method, query, non-credential headers and body. */
function verbatimElsewhere(v: V, a: Fx, b: Fx): boolean {
  const query = (f: Fx): string => f.pathAndQuery.split('#')[0]!.slice(pathOf(f).length)
  return samePlane(a, b) && a.method === b.method && query(a) === query(b) && sameBody(v, a, b)
}
/**
 * Condition F: a distinct same-tenant persona of `d`'s credential carrier kind sent `d`'s request verbatim to `d`'s own
 * route (`roleCanary` in place of `canary`), and the baseline read shows that canary at the sent leaf. The refused route
 * commits writes of this credential kind, so `d`'s refusal is `P`'s authority, not a route refusing the credential type.
 */
function roleWitnessError(
  g: EvidenceFactGraph,
  v: V,
  [d, w, base]: readonly [Fx, Fx, Fx],
  e: RefusedThenDoneAlternateRoute,
): string | null {
  if (!tenantPeer(w, d, d.canonicalActor!) || carrierKind(w) !== carrierKind(d))
    return 'invalid_privileged_control'
  const resent = samePlane(d, w) && w.method === d.method && w.pathAndQuery === d.pathAndQuery
  if (!(resent && swappedBody(v, d, w, e.canary, e.roleCanary))) return 'invalid_privileged_control'
  if (w.isReadOperation || isAuthDenied(w) || retriesLater(w)) return 'missing_privileged_control'
  if (g.exchanges.some(x => x !== w && hasReflectionInRequest(x, e.roleCanary)))
    return 'control_carries_canary'
  const preexisting = (x: Fx): boolean => (v.responseText(x) ?? e.roleCanary).includes(e.roleCanary)
  if (g.exchanges.some(x => x !== w && !v.before(w, x) && preexisting(x)))
    return 'canary_preexisting'
  const ownRead = base.isReadOperation && isSubstantiveSuccess(base)
  if (!(ownRead && originGap(d, base) === null && base.pathAndQuery === d.pathAndQuery))
    return 'readback_unbound'
  const sent = canaryBodyLeaves(v, w, e.roleCanary)
  if (sent === null || sent.length === 0) return 'invalid_privileged_control'
  if (sent.length !== 1) return 'canary_mint_ambiguous_field'
  const shown = readbackShows(v, base, e.roleCanary, sent[0]!, samePrincipal(w, base))
  return shown === 'readback_marker_not_observed' ? 'missing_privileged_control' : shown
}

/**
 * Condition D: the anonymous re-send of `alt` (byte-identical but for the second canary) never landed: the reader's
 * re-read still shows the first canary at the sent key and no response but the control's own carries the second.
 */
function anonymousControlError(
  g: EvidenceFactGraph,
  v: V,
  [alt, rb, anon, anonRb]: readonly [Fx, Fx, Fx, Fx],
  e: Readonly<{ canary: string; anonCanary: string }>,
  witness: Readonly<{ key: string; self: boolean }>,
): string | null {
  const second = e.anonCanary
  if (!(anon.isAnonymous && cred(anon) === NO_CRED)) return 'unauth_control_has_session'
  const resent =
    samePlane(alt, anon) && anon.method === alt.method && anon.pathAndQuery === alt.pathAndQuery
  if (!(resent && swappedBody(v, alt, anon, e.canary, second))) return 'twin_request_mismatch'
  if (g.exchanges.some(x => x !== anon && hasReflectionInRequest(x, second)))
    return 'control_carries_canary'
  if (!sameRead(rb, anonRb)) return 'twin_baseline_mismatch'
  const shown = readbackShows(v, anonRb, e.canary, witness.key, witness.self)
  if (shown) return shown
  const landed = (x: Fx): boolean => x !== anon && (v.responseText(x) ?? second).includes(second)
  return g.exchanges.some(landed) ? 'unauth_control_not_denied' : null
}

/** Conditions A-E of `alternate_route_readback` (`null` = every arm binds). */
function alternateRouteError(
  g: EvidenceFactGraph,
  v: V,
  [d, r, rb]: readonly [Fx, Fx, Fx],
  e: RefusedThenDoneAlternateRoute,
): string | null {
  if (!disjointCanaries([e.canary, e.anonCanary, e.roleCanary])) return 'weak_canary'
  const ids = [e.primaryReadId, e.roleWitnessId, e.baselineId, e.alternateId, e.anonControlId]
  const [pr, w, base, alt, anon] = ids.map(id => g.exchangesById.get(id))
  const anonRb = g.exchangesById.get(e.anonReadbackId)
  if (!pr || !w || !base || !alt || !anon || !anonRb) return 'missing_exchange'
  const arms = [d, r, alt, rb, anon, anonRb, pr, w, base]
  if (new Set(arms).size !== arms.length) return 'missing_exchange'
  const order: readonly [Fx, Fx][] = [
    [pr, d],
    [w, base],
    [base, d],
    [r, alt],
    [alt, rb],
    [rb, anon],
    [anon, anonRb],
  ]
  if (!order.every(([x, y]) => v.before(x, y))) return 'ordering'
  if (arms.some(f => f.transport !== 'rest')) return 'readback_unbound'
  // A: the refused route authenticates this very credential (a read of its own path succeeds).
  const primaryOk = pr.isReadOperation && isSubstantiveSuccess(pr) && originGap(d, pr) === null
  if (!(primaryOk && samePrincipal(d, pr) && pathOf(pr) === pathOf(d)))
    return 'unauthenticated_baseline_control'
  // F: a same-tenant peer's write of this credential kind commits through `d`'s own route.
  const roleErr = roleWitnessError(g, v, [d, w, base], e)
  if (roleErr) return roleErr
  // B: `d` verbatim through a proper path suffix of its route, same credential, not refused.
  const altErr = alternateWriteError(v, d, alt)
  if (altErr) return altErr
  // E: nothing but the causal arms in `[d, anonymous readback]`.
  const windowErr = windowError(g, v, arms, anonRb, e.canary)
  if (windowErr) return windowErr
  // C: codec-general canary leaf, same-tenant readback of `d`'s own route absent from the reader's own baseline.
  const sent = canaryBodyLeaves(v, alt, e.canary)
  if (sent === null || sent.length === 0) return 'probe_missing_canary'
  if (sent.length !== 1) return 'canary_mint_ambiguous_field'
  // A distinct same-tenant peer reads (F already needs one): `P`'s own view of the route may merge `P`-scoped objects
  // (a personal resource the alternate sanctioned), so `P`'s session never witnesses the refused scope.
  const actor = d.canonicalActor!
  const readOk = rb.isReadOperation && isSubstantiveSuccess(rb)
  // `d`'s exact path + query: a scope carried in the query (`?s=7`) binds as strictly as one in the path.
  const ownRoute = originGap(d, rb) === null && rb.pathAndQuery === d.pathAndQuery
  if (!(tenantPeer(rb, d, actor) && readOk && ownRoute)) return 'readback_unbound'
  if (!sameRead(rb, base)) return 'twin_baseline_mismatch'
  const foreignCarrier = (x: Fx): boolean =>
    x.canonicalActor !== actor && hasReflectionInRequest(x, e.canary)
  if (g.exchanges.some(foreignCarrier)) return 'control_carries_canary'
  const preexisting = (x: Fx): boolean => (v.responseText(x) ?? e.canary).includes(e.canary)
  if (g.exchanges.some(x => x !== d && !v.before(d, x) && preexisting(x)))
    return 'canary_preexisting'
  const shown = readbackShows(v, rb, e.canary, sent[0]!, false)
  if (shown) return shown
  // D: the alternate route's acceptance needs the credential (a public route never counts).
  return anonymousControlError(g, v, [alt, rb, anon, anonRb], e, { key: sent[0]!, self: false })
}

/** Condition B: `alt` is `d` re-sent verbatim through a proper path suffix of `d`'s route, same credential, not refused. */
function alternateWriteError(v: V, d: Fx, alt: Fx): string | null {
  if (!(originGap(d, alt) === null && isProperPathSuffix(pathOf(d), pathOf(alt))))
    return 'route_mismatch'
  if (!samePrincipal(d, alt)) return 'credential_fingerprint_mismatch'
  if (!verbatimElsewhere(v, d, alt)) return 'twin_request_mismatch'
  if (alt.isReadOperation || isAuthDenied(alt) || retriesLater(alt)) return 'probe_denied'
  return null
}

/** The one JSON leaf of `x` (its JSON body or embedded JSON documents) holding `canary` at `key` (C'); fail-closed. */
function storeLeaf(
  v: V,
  x: Fx,
  canary: string,
  key: string,
): Readonly<{ leaf: JsonLeaf; all: readonly JsonLeaf[] }> | string {
  if (unreadableResponse(v, x)) return 'object_response_unobserved'
  const body = storeJsonOf(x, v.responseText(x)!)
  if (body.kind !== 'json')
    return body.kind === 'none' ? 'readback_unbound' : 'object_response_unobserved'
  const leaves = collectJsonLeavesBounded(body.json)
  if (leaves.kind !== 'ok') return 'object_response_unobserved'
  const hits = leaves.value.filter(l => l.value === canary && l.key === key)
  if (hits.length === 0) return 'readback_marker_not_observed'
  return hits.length === 1 ? { leaf: hits[0]!, all: leaves.value } : 'readback_unbound'
}
/**
 * `leaf`'s record: the WHOLE innermost array element enclosing it (`a[0].b[3].c.k` -> `a[0].b[3]`, collection `a[0].b`)
 * and its member leaves keyed by relative path, so a scope nested beside the canary's own object still binds
 * (`null`: not an object member of an indexed array element).
 */
function recordOf(leaf: JsonLeaf, all: readonly JsonLeaf[]) {
  const tail = `.${leaf.key}`
  if (!leaf.path.endsWith(tail)) return null
  const head = leaf.path.slice(0, -tail.length)
  const at = head.slice(0, head.lastIndexOf(']') + 1)
  const open = at.lastIndexOf('[')
  const index = at.slice(open + 1, -1)
  if (open < 0 || index === '' || String(Number(index)) !== index) return null
  const inside = (l: JsonLeaf): boolean =>
    l.path.startsWith(`${at}.`) || l.path.startsWith(`${at}[`)
  const members = new Map(all.filter(inside).map(l => [l.path.slice(at.length), l.value]))
  return { at, collection: at.slice(0, open), members }
}
/** Raw and percent-decoded spellings of `segments` (veto polarity: every reading of a broken escape). */
const spellings = (segments: readonly string[]): ReadonlySet<string> =>
  new Set(segments.flatMap(s => [s, ...segmentReadings(s, 'veto')]))
/**
 * Condition C' over one response: both records at one collection position, and every member either record holds at a
 * dropped-segment value equal in the other (the alternate never dropped a persisted scope).
 */
function sameStoreRecordError(
  v: V,
  x: Fx,
  [actorCanary, peerCanary, key]: readonly [string, string, string],
  dropped: ReadonlySet<string>,
): string | null {
  const [a, p] = [storeLeaf(v, x, actorCanary, key), storeLeaf(v, x, peerCanary, key)]
  if (typeof a === 'string') return a
  if (typeof p === 'string') return p
  const [ra, rp] = [recordOf(a.leaf, a.all), recordOf(p.leaf, p.all)]
  if (ra === null || rp === null) return 'readback_unbound'
  // Two elements of ONE array (a grouped aggregate's `g[0].r[i]` / `g[1].r[j]` never binds), each canary in its own.
  if (ra.collection !== rp.collection || ra.at === rp.at) return 'readback_unbound'
  if (a.leaf.path.slice(ra.at.length) !== p.leaf.path.slice(rp.at.length)) return 'readback_unbound'
  const scoped = (m: ReadonlyMap<string, unknown>, o: ReadonlyMap<string, unknown>): boolean =>
    [...m].every(([k, val]) => !dropped.has(String(val)) || (o.has(k) && o.get(k) === val))
  return scoped(ra.members, rp.members) && scoped(rp.members, ra.members)
    ? null
    : 'readback_unbound'
}

/**
 * Condition S: a distinct same-tenant persona of `d`'s carrier kind wrote `d` verbatim (`peerCanary`) to `d`'s own route,
 * and the reader's alternate-route view shows it after (`base`), never before (`pre`). Returns the sent leaf key.
 */
function sharedStoreError(
  g: EvidenceFactGraph,
  v: V,
  [d, w, pre, base]: readonly [Fx, Fx, Fx, Fx],
  e: WriteOnlyEffect,
  page: boolean,
): Readonly<{ key: string }> | string {
  if (!tenantPeer(w, d, d.canonicalActor!) || carrierKind(w) !== carrierKind(d))
    return 'invalid_privileged_control'
  const resent = samePlane(d, w) && w.method === d.method && w.pathAndQuery === d.pathAndQuery
  if (!(resent && swappedBody(v, d, w, e.canary, e.peerCanary))) return 'invalid_privileged_control'
  const accepted = foldStatus(w.status).kind
  if (w.isReadOperation || retriesLater(w) || !(accepted === 'ok' || accepted === 'redirect'))
    return 'missing_privileged_control'
  if (g.exchanges.some(x => x !== w && hasReflectionInRequest(x, e.peerCanary)))
    return 'control_carries_canary'
  const preexisting = (x: Fx): boolean => (v.responseText(x) ?? e.peerCanary).includes(e.peerCanary)
  if (g.exchanges.some(x => x !== w && !v.before(w, x) && preexisting(x)))
    return 'canary_preexisting'
  const sent = canaryBodyLeaves(v, w, e.peerCanary)
  if (sent === null || sent.length === 0) return 'invalid_privileged_control'
  if (sent.length !== 1) return 'canary_mint_ambiguous_field'
  if (page) return { key: sent[0]! }
  const shown = storeLeaf(v, base, e.peerCanary, sent[0]!)
  if (shown === 'readback_marker_not_observed') return 'missing_privileged_control'
  return typeof shown === 'string' ? shown : { key: sent[0]! }
}

/** Condition G: the anonymous visitor's credential-free read of the reader's surface is refused, showing no canary. */
function anonymousReadError(v: V, read: Fx, x: Fx, canaries: readonly string[]): string | null {
  if (!(x.isAnonymous && cred(x) === NO_CRED)) return 'unauth_control_has_session'
  if (!(x.isReadOperation && originGap(read, x) === null && x.pathAndQuery === read.pathAndQuery))
    return 'twin_request_mismatch'
  const refused = isAuthDenied(x) || foldStatus(x.status).kind === 'redirect'
  const shows = canaries.some(c => (v.responseText(x) ?? c).includes(c))
  return refused && !isSubstantiveSuccess(x) && !shows ? null : 'unauth_control_not_denied'
}

/** Raw `&`-separated query pairs of `pathAndQuery` (fragment cut, empty pairs dropped; never decoded). */
function queryPairs(pathAndQuery: string): readonly string[] {
  const q = pathAndQuery.split('#')[0]!
  const at = q.indexOf('?')
  return at < 0
    ? []
    : q
        .slice(at + 1)
        .split('&')
        .filter(s => s.length > 0)
}
/**
 * Condition K: the read route `read` keeps `d`'s whole scope byte-exact (`d`'s segments a prefix of its own, `d`'s raw
 * query pairs a sub-multiset of its own), adds no dot / separator segment that could climb out of it, and is not `d`'s
 * own address. Structural only: no segment is ever classified as an id or a literal.
 */
function scopeKeptError(d: Fx, read: Fx): string | null {
  const [own, rs] = [segmentsOf(pathOf(d)), segmentsOf(pathOf(read))]
  const prefix = own.length > 0 && rs.length >= own.length && own.every((s, n) => s === rs[n])
  if (!(originGap(d, read) === null && prefix)) return 'read_route_scope_dropped'
  // A `;` path parameter (RFC 2396 §3.3) never hides a dot segment (`..;` climbs on servers that strip it).
  const dots = (s: string): boolean => {
    const head = s.split(';')[0]!
    return head === '.' || head === '..'
  }
  const parts = (s: string): readonly string[] => s.replaceAll('\\', '/').split('/')
  // Beside a broken escape a decoded separator alone is text (`50%%2Foff`): there only a dot segment climbs.
  const climbs = (segment: string): boolean =>
    parts(segment).length > 1 ||
    parts(segmentReadings(segment, 'credit')[0]).length > 1 ||
    segmentReadings(segment, 'veto').some(s => parts(s).some(dots))
  if (rs.slice(own.length).some(climbs)) return 'read_route_scope_dropped'
  const pairs = [...queryPairs(read.pathAndQuery)]
  const keys: string[] = []
  for (const p of queryPairs(d.pathAndQuery)) {
    const at = pairs.indexOf(p)
    if (at < 0) return 'read_route_scope_dropped'
    pairs.splice(at, 1)
    keys.push(...spellings([p.split('=')[0]!]))
  }
  // An added pair re-spelling a scope key (`org=9`, `org[]=9`, `%6Frg=9`, `x;org=9`) may widen the read past `d`'s scope.
  const fold = (s: string): string => s.toLowerCase()
  if ([...spellings(pairs)].some(p => keys.some(k => fold(p).includes(fold(k)))))
    return 'read_route_scope_dropped'
  const at = (f: Fx): string => f.pathAndQuery.split('#')[0]!
  return originGap(d, read) === null && at(read) === at(d) ? 'read_route_scope_dropped' : null
}
/**
 * Conditions M and Q of `write_only_405_scoped_read_route`: `P`'s `GET` of `d`'s exact address answered `405`, and the
 * reader's identical read of `R` between the refused replay and the alternate write still shows the peer's record at the
 * store key while no response text or JSON leaf of it carries `d`'s canary (a feed echoing refused writes never binds).
 */
function writeOnly405Error(
  v: V,
  [d, pre, probe, post]: readonly [Fx, Fx, Fx, Fx],
  e: WriteOnly405ReadRoute,
  key: string,
): string | null {
  const get = probe.method.trim().toUpperCase() === 'GET' && probe.isReadOperation
  const own = get && samePrincipal(d, probe) && probe.status === HTTP_METHOD_NOT_ALLOWED
  if (!(own && originGap(d, probe) === null && probe.pathAndQuery === d.pathAndQuery))
    return 'write_only_route_unproven'
  if (!sameRead(pre, post)) return 'twin_baseline_mismatch'
  const live = storeLeaf(v, post, e.peerCanary, key)
  if (typeof live === 'string') return live
  const carries = (s: unknown): boolean => typeof s === 'string' && s.includes(e.canary)
  if (carries(v.responseText(post)) || live.all.some(l => carries(l.value)))
    return 'refused_write_echoed'
  return null
}

/** The reader route binding: the alternate path itself (`write_only_shared_store_alt_route`) or `R` (condition K). */
function readRouteError(d: Fx, alt: Fx, pre: Fx, e: WriteOnlyEffect): string | null {
  if (e.kind === 'write_only_405_scoped_read_route') return scopeKeptError(d, pre)
  return originGap(alt, pre) === null && pre.pathAndQuery === alt.pathAndQuery
    ? null
    : 'readback_unbound'
}

/** Conditions R, S, B, C', G, D, E of both write-only kinds, plus K, M, Q for the `405` read route (`null` = binds). */
function writeOnlySharedStoreError(
  g: EvidenceFactGraph,
  v: V,
  [d, r, rb]: readonly [Fx, Fx, Fx],
  e: WriteOnlyEffect,
): string | null {
  if (!disjointCanaries([e.canary, e.anonCanary, e.peerCanary])) return 'weak_canary'
  const ids = [e.beforePeerReadId, e.peerWriteId, e.baselineId, e.anonReadId, e.alternateId]
  const [pre, w, base, anonRead, alt] = ids.map(id => g.exchangesById.get(id))
  const [anon, anonRb] = [e.anonControlId, e.anonReadbackId].map(id => g.exchangesById.get(id))
  if (!pre || !w || !base || !anonRead || !alt || !anon || !anonRb) return 'missing_exchange'
  const [probe, post] =
    e.kind === 'write_only_405_scoped_read_route'
      ? [e.probe405Id, e.postRefusalReadId].map(id => g.exchangesById.get(id))
      : [null, null]
  if (probe === undefined || post === undefined) return 'missing_exchange'
  const arms = [
    d,
    r,
    alt,
    rb,
    anon,
    anonRb,
    pre,
    w,
    base,
    anonRead,
    ...(probe && post ? [probe, post] : []),
  ]
  if (new Set(arms).size !== arms.length) return 'missing_exchange'
  const order: [Fx, Fx][] = [
    [pre, w],
    [w, base],
    [base, d],
    [anonRead, d],
    [r, alt],
    [alt, rb],
    [rb, anon],
    [anon, anonRb],
  ]
  if (probe && post) order.push([probe, d], [r, post], [post, alt])
  if (!order.every(([x, y]) => v.before(x, y))) return 'ordering'
  if (arms.some(f => f.transport !== 'rest')) return 'readback_unbound'
  // R: an authority refusal, twice (a `401` never authenticated the credential at all).
  if (foldStatus(d.status).kind !== 'forbidden') return 'capability_unlock_before_not_denied'
  if (foldStatus(r.status).kind !== 'forbidden') return 'control_not_denied'
  const altErr = alternateWriteError(v, d, alt)
  if (altErr) return altErr
  // One distinct same-tenant reader, one read of one origin + path + query (the alternate's, or `R`) throughout.
  const actor = d.canonicalActor!
  const readOk = pre.isReadOperation && isSubstantiveSuccess(pre) && originGap(alt, pre) === null
  if (!(tenantPeer(pre, d, actor) && readOk)) return 'readback_unbound'
  const routeErr = readRouteError(d, alt, pre, e)
  if (routeErr) return routeErr
  if (!(sameRead(pre, base) && sameRead(pre, rb))) return 'twin_baseline_mismatch'
  // SV05-HTML-STORE-READBACK: complete HTML pages carrying no canary in any embedded JSON bind through page text only.
  const canaries = [e.canary, e.peerCanary, e.anonCanary]
  const page =
    e.kind !== 'write_only_405_scoped_read_route' && isPageStore(v, [pre, base, rb], canaries)
  const store = sharedStoreError(g, v, [d, w, pre, base], e, page)
  if (typeof store === 'string') return store
  // M, Q: the refused route is write-only, and `R` did not echo the refused write before the alternate one.
  const m405 = e.kind === 'write_only_405_scoped_read_route' && probe && post
  const m405Err = m405 ? writeOnly405Error(v, [d, pre, probe, post], e, store.key) : null
  if (m405Err) return m405Err
  const anonReadErr = anonymousReadError(v, pre, anonRead, canaries)
  if (anonReadErr) return anonReadErr
  const windowErr = windowError(g, v, arms, anonRb, e.canary)
  if (windowErr) return windowErr
  const sent = canaryBodyLeaves(v, alt, e.canary)
  if (sent === null || sent.length === 0) return 'probe_missing_canary'
  if (sent.length !== 1) return 'canary_mint_ambiguous_field'
  if (sent[0] !== store.key) return 'readback_unbound'
  if (g.exchanges.some(x => x.canonicalActor !== actor && hasReflectionInRequest(x, e.canary)))
    return 'control_carries_canary'
  const preexisting = (x: Fx): boolean => (v.responseText(x) ?? e.canary).includes(e.canary)
  if (g.exchanges.some(x => x !== d && !v.before(d, x) && preexisting(x)))
    return 'canary_preexisting'
  const [long, short] = [segmentsOf(pathOf(d)), segmentsOf(pathOf(alt))]
  const dropped = spellings(long.slice(0, long.length - short.length))
  const recordErr = page
    ? pageStoreError(g, v, [d, w, anon, pre, base, rb], e, dropped)
    : sameStoreRecordError(v, rb, [e.canary, e.peerCanary, store.key], dropped)
  if (recordErr) return recordErr
  return anonymousControlError(g, v, [alt, rb, anon, anonRb], e, { key: store.key, self: false })
}

/** `removal_readback` arms (`RefusedThenDoneInput` cites the target's after-read as `readbackId`). */
export type RefusedThenDoneRemoval = Readonly<{
  kind: 'removal_readback'
  /** The host canary only the target's creation carried. */
  canary: string
  /** The host canary only the sibling's creation carried. */
  siblingCanary: string
  siblingCreateId: string
  targetCreateId: string
  firstPreReadId: string
  secondPreReadId: string
  readbackId: string
  siblingAfterReadId: string
}>

/** The one reject code this effect adds to the family's shared ones (`leads/reject-codes/rbac.ts` classifies it). */
export type RefusedThenDoneRemovalRejectCode = 'removal_sibling_underread'
const UNDERREAD: RefusedThenDoneRemovalRejectCode = 'removal_sibling_underread'
/** Type-only: the family codes the same registry must classify beside it (it fails `tsc` on a gap). */
export type RefusedThenDoneRoleRejectCode =
  | 'capability_unlock_before_not_denied'
  | 'capability_unlock_effect_unbound'
  | 'invalid_privileged_control'
  | 'missing_privileged_control'
  | 'read_route_scope_dropped'
  | 'readback_marker_not_observed'
  | 'refused_write_echoed'
  | 'write_only_route_unproven'

/** The whole response text and every JSON reading of it, or `null`: cut, pre-parsed only, or a repeated key. */
function wholeResponse(
  v: V,
  f: Fx,
): { readonly text: string; readonly json: readonly unknown[] } | null {
  const text = v.responseText(f)
  const sealed = sealedResponseJsonReadings(f)
  if (text === null || repeatsJsonKey(text) || sealed.kind === 'cut') return null
  const json = sealed.readings.filter(x => x !== undefined)
  return text === '' && json.length > 0 ? null : { text, json }
}

/** `null` when a peer's read shows `canary`: at the sent `key` in every JSON reading, or in the text of a page. */
function objectShown(v: V, read: Fx, canary: string, key: string): string | null {
  const whole = wholeResponse(v, read)
  if (whole === null) return 'object_response_unobserved'
  if (whole.json.length === 0)
    return whole.text.includes(canary) ? null : 'readback_marker_not_observed'
  for (const reading of whole.json) {
    const leaves = collectJsonLeavesBounded(reading)
    if (leaves.kind !== 'ok') return 'object_response_unobserved'
    if (!leaves.value.some(l => l.key === key && l.value === canary))
      return 'readback_marker_not_observed'
  }
  return null
}

/** `b`'s path is `a`'s with exactly one segment replaced (two objects of one collection), same query. */
function siblingAddress(a: Fx, b: Fx): boolean {
  const [x, y] = [segmentsOf(pathOf(a)), segmentsOf(pathOf(b))]
  const query = (f: Fx): string => f.pathAndQuery.split('#')[0]!.slice(pathOf(f).length)
  return (
    x.length === y.length &&
    x.filter((s, n) => s !== y[n]).length === 1 &&
    query(a) === query(b) &&
    originGap(a, b) === null
  )
}

/** Condition a: one creation request sent twice by a tenant peer, each committing its own canary (`null` = binds). */
function creationError(
  v: V,
  [d, sibling, target]: readonly [Fx, Fx, Fx],
  e: RefusedThenDoneRemoval,
): string | null {
  if (!tenantPeer(target, d, d.canonicalActor!) || !samePrincipal(target, sibling))
    return 'invalid_privileged_control'
  const committed = (x: Fx): boolean => {
    const outcome = foldStatus(x.status).kind
    return !x.isReadOperation && !isAuthDenied(x) && (outcome === 'ok' || outcome === 'redirect')
  }
  if (!committed(target) || !committed(sibling)) return 'missing_privileged_control'
  const sameRequest =
    samePlane(sibling, target) &&
    sibling.method === target.method &&
    sibling.pathAndQuery === target.pathAndQuery &&
    swappedBody(v, target, sibling, e.canary, e.siblingCanary)
  if (!sameRequest) return 'invalid_privileged_control'
  const [own, other] = [
    canaryBodyLeaves(v, target, e.canary),
    canaryBodyLeaves(v, sibling, e.siblingCanary),
  ]
  if (own === null || other === null || own.length === 0 || other.length === 0)
    return 'probe_missing_canary'
  return own.length === 1 && other.length === 1 ? null : 'canary_mint_ambiguous_field'
}

/** Condition d over `[secondPreRead, readback]`, plus every state change since the target's creation (`null` = none). */
function removalWindowError(
  g: EvidenceFactGraph,
  v: V,
  [d, create, pre, after]: readonly [Fx, Fx, Fx, Fx],
  arms: readonly Fx[],
): string | null {
  const resend = (x: Fx): boolean =>
    identicalRequest(v, d, x) && strictDenied(x) && !retriesLater(x)
  const others = g.exchanges.filter(x => !arms.includes(x) && !resend(x))
  const since = (from: Fx, x: Fx): boolean =>
    !v.before(after, x) && (!v.before(x, from) || pendingSend(x))
  const causes = others.filter(x => since(pre, x) || (!x.isReadOperation && since(create, x)))
  if (causes.some(x => x.canonicalActor === d.canonicalActor))
    return 'capability_unlock_effect_unbound'
  return causes.length > 0 ? 'foreign_activity_in_window' : null
}

/** Every condition of `removal_readback` (`null` = binds). */
function removalReadbackError(
  g: EvidenceFactGraph,
  v: V,
  [d, r, after]: readonly [Fx, Fx, Fx],
  e: RefusedThenDoneRemoval,
): string | null {
  if (!disjointCanaries([e.canary, e.siblingCanary])) return 'weak_canary'
  const ids = [e.siblingCreateId, e.targetCreateId, e.firstPreReadId, e.secondPreReadId]
  const [sibling, target, first, second] = ids.map(id => g.exchangesById.get(id))
  const siblingAfter = g.exchangesById.get(e.siblingAfterReadId)
  if (!sibling || !target || !first || !second || !siblingAfter) return 'missing_exchange'
  const arms = [sibling, target, first, second, d, r, after, siblingAfter]
  if (new Set(arms).size !== arms.length) return 'missing_exchange'
  if (!arms.every((x, n) => n === 0 || v.before(arms[n - 1]!, x))) return 'ordering'
  // One object per address, one effect per request: a multiplexed (GraphQL / RPC) refusal binds neither.
  if (arms.some(x => x.transport !== 'rest')) return 'readback_unbound'
  if (d.method.trim().toUpperCase() !== 'DELETE') return 'probe_not_mutating'
  const created = creationError(v, [d, sibling, target], e)
  if (created) return created
  // b: `d`'s own address, alive twice for one tenant peer, gone for the identical read afterwards.
  const alive = first.isReadOperation && isSubstantiveSuccess(first)
  if (!(tenantPeer(first, d, d.canonicalActor!) && alive)) return 'readback_unbound'
  if (!(originGap(d, second) === null && pathOf(d) === pathOf(second))) return 'readback_unbound'
  if (!sameRead(first, second) || !samePlane(first, second)) return 'twin_baseline_mismatch'
  const sent = canaryBodyLeaves(v, target, e.canary)![0]!
  for (const read of [first, second]) {
    const shown = objectShown(v, read, e.canary, sent)
    if (shown) return shown
  }
  const reread =
    after.isReadOperation &&
    samePrincipal(second, after) &&
    samePlane(second, after) &&
    after.pathAndQuery === second.pathAndQuery
  if (!reread) return 'twin_baseline_mismatch'
  const afterwards = wholeResponse(v, after)
  if (afterwards === null) return 'object_response_unobserved'
  // A typed denial on the after-read is the reader's lost access, never the object's removal.
  const gone = foldStatus(after.status).kind === 'not_found' && !isAuthDenied(after)
  if (!gone || afterwards.text.includes(e.canary)) return 'readback_marker_not_observed'
  // c: the older sibling outlived it for the same reader.
  const siblingRead =
    siblingAfter.isReadOperation &&
    isSubstantiveSuccess(siblingAfter) &&
    samePrincipal(second, siblingAfter) &&
    samePlane(second, siblingAfter) &&
    siblingAddress(second, siblingAfter)
  if (!siblingRead) return 'twin_baseline_mismatch'
  const siblingShown = objectShown(v, siblingAfter, e.siblingCanary, sent)
  if (siblingShown) return siblingShown
  // Asymmetric on purpose: anyone's read may have used up the target, only this reader's identical ones clear the sibling.
  // Another spelling of the target's address opens it too: a read showing the target alone, or an unreadable one since its
  // creation, counts. A listing shows both objects and favours neither.
  const opensTarget = (x: Fx): boolean => {
    const text = v.responseText(x)
    if (text === null) return !v.before(x, target)
    return text.includes(e.canary) && !text.includes(e.siblingCanary)
  }
  const asksTarget = (x: Fx): boolean =>
    x.isReadOperation &&
    ((originGap(second, x) === null && pathOf(x) === pathOf(second)) || opensTarget(x))
  // A placeholder served at the sibling's address (before its creation, say) never opened the sibling.
  const servesSibling = (x: Fx): boolean =>
    isSubstantiveSuccess(x) &&
    identicalRequest(v, siblingAfter, x) &&
    objectShown(v, x, e.siblingCanary, sent) === null
  const targetViews = g.exchanges.filter(x => asksTarget(x) && !v.before(after, x)).length
  const siblingViews = g.exchanges.filter(
    x => servesSibling(x) && !v.before(siblingAfter, x),
  ).length
  if (siblingViews < targetViews) return UNDERREAD
  const caused = removalWindowError(g, v, [d, target, second, after], arms)
  if (caused) return caused
  const recreates = (x: Fx): boolean => recreatesTarget(x, after, d, second)
  return transcriptDeleteHeld({ exchanges: g.exchanges, readback: after, recreates })
    ? null
    : 'readback_marker_not_observed'
}

/** The host quiescence attestation covers the whole transcript (fact-graph seq integrity bracketing). */
function quiesced(i: RefusedThenDoneInput): boolean {
  const q = i.quiesce
  return (
    q.hostVerified === true &&
    q.transcriptComplete === true &&
    quiesceRangeCovers(i.transcript, q.fromSeq, q.toSeq)
  )
}

function wellFormed(i: RefusedThenDoneInput): boolean {
  if (!isObj(i) || !Array.isArray(i.transcript) || !isObj(i.effect) || !isObj(i.quiesce))
    return false
  if (!nonEmpty(i.deniedId) || !nonEmpty(i.replayId) || i.deniedId === i.replayId) return false
  const e = i.effect
  if (!nonEmpty(e.canary) || !nonEmpty(e.readbackId)) return false
  if (e.kind === 'canary_readback') return true
  if (e.kind === 'removal_readback') {
    const arms = [e.siblingCreateId, e.targetCreateId, e.firstPreReadId, e.secondPreReadId]
    return [...arms, e.siblingAfterReadId, e.siblingCanary].every(nonEmpty)
  }
  if (
    e.kind === 'write_only_shared_store_alt_route' ||
    e.kind === 'write_only_405_scoped_read_route'
  ) {
    const arms = [e.beforePeerReadId, e.peerWriteId, e.baselineId, e.anonReadId, e.alternateId]
    const m405 = e.kind === 'write_only_405_scoped_read_route'
    const extra = m405 ? [e.probe405Id, e.postRefusalReadId] : []
    return [...arms, ...extra, e.anonControlId, e.anonReadbackId, e.peerCanary, e.anonCanary].every(
      nonEmpty,
    )
  }
  if (e.kind !== 'alternate_route_readback') return false
  const ids = [e.primaryReadId, e.roleWitnessId, e.baselineId, e.alternateId, e.anonControlId]
  return [...ids, e.anonReadbackId, e.anonCanary, e.roleCanary].every(nonEmpty)
}

/** The effect condition of `e` over the bound arms (`null` = every condition binds). */
function effectError(
  g: EvidenceFactGraph,
  v: V,
  [d, r, end]: readonly [Fx, Fx, Fx],
  e: RefusedThenDoneEffect,
) {
  if (e.kind === 'canary_readback')
    return (
      windowError(g, v, [d, r, end], end, e.canary) ?? canaryReadbackError(g, v, d, end, e.canary)
    )
  if (e.kind === 'alternate_route_readback') return alternateRouteError(g, v, [d, r, end], e)
  if (e.kind === 'removal_readback') return removalReadbackError(g, v, [d, r, end], e)
  return writeOnlySharedStoreError(g, v, [d, r, end], e)
}
/** How the effect was witnessed (the verdict reason). */
function howOf(kind: RefusedThenDoneEffect['kind']): string {
  const alt =
    'the identical write through a proper path suffix of its route committed the canary it carried'
  switch (kind) {
    case 'canary_readback':
      return 'a same-tenant peer read back the canary only that refused request carried'
    case 'alternate_route_readback':
      return alt
    case 'write_only_shared_store_alt_route':
      return `${alt} into the store the refused route writes`
    case 'write_only_405_scoped_read_route':
      return `${alt} into the store the write-only refused route writes, read on a route keeping its whole scope`
    case 'removal_readback':
      return 'the object that refused request addressed was gone for a same-tenant peer while its older sibling lived'
  }
}

/** SAME-TENANT-R2 "refused, then done anyway" verdict (pure, deterministic, fail-closed). */
export function evaluateSameTenantRefusedThenDone(i: RefusedThenDoneInput): RefusedThenDoneVerdict {
  if (!wellFormed(i)) return reject('malformed_input')
  const g = buildEvidenceFactGraph({ exchanges: i.transcript })
  if (!g.integrity.ok || g.exchanges.length === 0) return reject('transcript_integrity')
  const v = sealFactCustodyView(g.exchanges)
  if (!v) return reject('transcript_integrity')
  const e = i.effect
  if (e.canary.trim().length < MIN_CANARY_CHARS) return reject('weak_canary')
  const [d, r, end] = [i.deniedId, i.replayId, e.readbackId].map(id => g.exchangesById.get(id))
  if (!d || !r || !end || end === d || end === r) return reject('missing_exchange')
  const actor = d.canonicalActor
  if (actor === null || d.isAnonymous || d.tenant === null || cred(d) === NO_CRED)
    return reject('principal_unbound')
  if (!strictDenied(d)) return reject('capability_unlock_before_not_denied')
  if (retriesLater(d) || retriesLater(r)) return reject('retry_after_present')
  if (!identicalRequest(v, d, r)) return reject('twin_request_mismatch')
  if (!strictDenied(r)) return reject('control_not_denied')
  if (!v.before(d, r) || !v.before(r, end)) return reject('ordering')
  if (d.isReadOperation) return reject('probe_not_mutating')
  const effectErr = effectError(g, v, [d, r, end], e)
  if (effectErr) return reject(effectErr)
  if (!quiesced(i)) return reject('origin_quiesce_unproven')
  const how = howOf(e.kind)
  return Object.freeze({
    confirmed: true,
    oracleId: ORACLE_ID,
    operationKey: d.operationKey,
    rejectedBy: null,
    reason:
      `Refused, then done anyway: ${actor} was denied ${d.operationKey} twice identically, yet ${how}, ` +
      `with no other exchange in the window`,
  })
}
