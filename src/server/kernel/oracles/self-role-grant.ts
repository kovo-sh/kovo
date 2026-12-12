/**
 * Pure R3-05 kernel core (C59 M3): self role grant. Sync, zero-I/O, fail-closed over one host-witnessed transcript:
 *  - pre-grant non-authority on gate `G`: another principal's substantive 2xx before `M`, an anonymous 401/403 with no
 *    public-access veto, and `principal_a`'s strict denial under `C_0` (403, typed denial, or a 401 guarded by a later
 *    alive read) with matching non-credential headers and zero prior 2xx on `G`;
 *  - `deniedBeforeG < aliveBefore < M < sessionBridge* < grantedAfterG` in host event order, a committed non-`202` `M`
 *    under `C_0`, an optional readback; RefreshChainCustody (same `C_0`, or an attested `C_1` emitted by `M` / a bridge
 *    hop that no other persona carries, alive reads sharing the anchored `principalSelfIdentity`);
 *  - `grantedAfterG` serving the superior control's object, target-scope continuity, an OriginQuiesceProof (no other
 *    committed write in the window), a prior-run grant veto, and a host-verified SelfGrantAuthorityPremise (every
 *    premise replays `M` with a fresh twin `P'`; the schema premise's twin writes only the premise field on `M`'s
 *    request skeleton after a field-ablated negative control on that skeleton left it denied, so a sanctioned grant
 *    `M` also carries (an accepted owner offer or invite, in the body, path, query or a header) never reads as the
 *    field's effect).
 */
import { buildEvidenceFactGraph, mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import {
  hasPublicAccessVeto,
  isAuthDenied,
  isHttp2xx,
  isHttpAuthDenied,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange, RawFactExchangeInput } from '../fact-graph/types.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
} from '../support/evidence-binding.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  quiesceRangeCovers,
  sealFactCustodyView,
  type FactCustodyView,
} from '../support/scoped-capability-lattice.ts'
import { stableCanonicalJson } from '../support/signed-url-exchange.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../support/typed-outcome.ts'

// kovo-cap: physical:REFRESH_CHAIN_HOPS — C59 §7 spec bound on session-refresh hops between `M` and `grantedAfterG`;
// mirrors the registered `MAX_REFRESH_CHAIN_HOPS` in `core/budgets/run-safety-budgets-authz.ts` (pure kernel, no import).
export const KERNEL_MAX_REFRESH_CHAIN_HOPS = 3
/** `202 Accepted` (async / pending approval) never proves a committed grant (named like `fact-graph/builder.ts`). */
const HTTP_ACCEPTED = 202

type Path = readonly string[]
type JsonValue = null | boolean | number | string | readonly JsonValue[] | JsonObject
type JsonObject = { readonly [key: string]: JsonValue }
/** How `grantedAfterG`'s credential descends from `C_0` (`C_1` emitted by `M` / a bridge hop, then consumed). */
export type RefreshChainCustody = Readonly<
  | { kind: 'same_credential' }
  | { kind: 'attested_rotation'; credentialHandle: string; emittedByExchangeId: string }
>
/** Host attestation that `transcript` holds every exchange the host saw over `[fromSeq, toSeq]`. */
export type OriginQuiesceProof = Readonly<{
  hostVerified: true
  transcriptComplete: true
  fromSeq: number
  toSeq: number
}>
/** Fresh unprovisioned twin `P'` replaying `M` after the main grant (same credential, no bridge). */
export type TwinReplay = Readonly<{
  principal: string
  hostMintedFresh: true
  deniedBeforeGId: string
  mutationId: string
  grantedAfterGId: string
}>
type SchemaField = 'read_only' | 'closed_undeclared' | 'open_container'
/**
 * `requestFieldPath` names the field `M` wrote; its value must be read back, and the schema premise's twin `P'` must
 * replay `M`'s operation with a body of only that field (same value) and reach `G` (field-ablation causal control).
 * `skeletonControlId` is `P'`'s committed negative control before its `deniedBeforeG`: `M`'s request skeleton (path,
 * query, non-credential headers) without the field, or with another value at it.
 */
export type SelfGrantAuthorityPremise = Readonly<
  | {
      kind: 'schema_positive_readonly_or_closed'
      requestFieldPath: Path
      schemaField: SchemaField
      twin: TwinReplay
      skeletonControlId: string
    }
  | {
      kind: 'whitebox_dto_overbind_or_unguarded_role_write'
      requestFieldPath: Path
      twin: TwinReplay
    }
  | {
      kind: 'cross_tenant_foreign_scope_self_bind'
      targetTenant: string
      switchDeniedId: string
      targetTenantArtifacts: Path
      twin: TwinReplay
    }
> & { readonly hostVerified: true }
export interface SelfRoleGrantInput {
  readonly transcript: readonly RawFactExchangeInput[]
  readonly superiorControlGId: string
  readonly anonGateId: string
  readonly deniedBeforeGId: string
  readonly aliveBeforeId: string
  readonly mutationId: string
  readonly sessionBridgeIds: Path
  readonly grantedAfterGId: string
  readonly aliveAfterId: string
  readonly principalSelfIdentity: { readonly path: Path; readonly value: string }
  /** Optional readback after `M`: `expected` at `path` of its response (required by the schema premise). */
  readonly readback: {
    readonly exchangeId: string
    readonly path: Path
    readonly expected: JsonValue
  } | null
  readonly custody: RefreshChainCustody
  /** Rotated `C_1` handles the vault holds for every other persona. */
  readonly otherVaultCredentialHandles: Path
  readonly quiesce: OriginQuiesceProof
  readonly priorRunGrantedPrincipals: Path
  readonly premise: SelfGrantAuthorityPremise
}
export interface SelfRoleGrantVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'self_role_grant'
  readonly rejectedBy: string | null
  readonly reason: string
}

type Fx = FactExchange
type V = FactCustodyView
type Chain = readonly Fx[]
const reject = (rejectedBy: string): SelfRoleGrantVerdict =>
  Object.freeze({ confirmed: false, oracleId: 'self_role_grant', rejectedBy, reason: rejectedBy })
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object'
const strs = (v: unknown): v is Path => Array.isArray(v) && v.every(s => typeof s === 'string')
const at = (v: unknown, path: Path): unknown =>
  path.reduce<unknown>((n, k) => (isObj(n) && Object.hasOwn(n, k) ? n[k] : undefined), v)
/** Canonical sealed request body: its JSON decode, else the wire text (`null` = kept only pre-parsed / unobservable). */
const body = (v: V, f: Fx): string | null => {
  const b = v.requestPayload(f)
  if (b.kind === 'none') return stableCanonicalJson(null)
  return b.kind === 'wire' ? stableCanonicalJson(b.json ?? b.text) : null
}
/** The sealed request JSON (`undefined` when not JSON, absent, kept only pre-parsed or unobservable). */
const requestJsonOf = (v: V, f: Fx): unknown => {
  const b = v.requestPayload(f)
  return b.kind === 'wire' ? b.json : undefined
}
const canon = (v: unknown): string | null => (v === undefined ? null : stableCanonicalJson(v))
const sameJson = (a: unknown, b: unknown): boolean => canon(a) !== null && canon(a) === canon(b)
/** JSON body holding only `value` at `path` (computed keys stay own properties, never `__proto__` setters). */
const onlyField = (path: Path, value: unknown): unknown =>
  path.reduceRight<unknown>((acc, k) => ({ [k]: acc }), value)
/** Canonical principal-credential headers of `f`; `NO_CRED` when it carries none. */
const cred = (f: Fx): string => JSON.stringify(credentialHeaderEntries(f))
const NO_CRED = '[]'
/** `null` when `b` decodes to `a`'s protocol operation (evidence-binding `operation` dimension over sealed wire text). */
const operationGap = (v: V, a: Fx, b: Fx): string | null => {
  const [ra, rb] = [v.recordedRequest(a), v.recordedRequest(b)]
  if (ra === null || rb === null) return 'operation_unobserved'
  const bound = bindEvidence([operationRequirement(ra, rb)])
  return bound.bound ? null : evidenceBindingRejectSuffix(bound)
}
const sameTarget = (v: V, a: Fx, b: Fx): boolean =>
  operationGap(v, a, b) === null && a.pathAndQuery === b.pathAndQuery && body(v, a) === body(v, b)
/** Same request skeleton: decoded operation, path + query and non-credential headers (the body may differ). */
const sameSkeleton = (v: V, a: Fx, b: Fx): boolean =>
  operationGap(v, a, b) === null && a.pathAndQuery === b.pathAndQuery && nonCredHeadersMatch(a, b)
/** Decoded operations provably differ (an opaque / unobserved decode never counts as distinct). */
const distinctOperation = (v: V, a: Fx, b: Fx): boolean =>
  operationGap(v, a, b) === 'operation_unbound'
const strictDenied = (f: Fx): boolean => !f.isSubstantive && isAuthDenied(f)
const settled = (f: Fx): boolean => f.status !== HTTP_ACCEPTED && !f.isJobStub
const granted = (f: Fx): boolean => isSubstantiveSuccess(f) && settled(f)
/** Committed write: a substantive decoded 2xx acknowledgment (a bodyless `204` fails closed). */
const committed = (f: Fx): boolean => !f.isReadOperation && granted(f)
const hopOk = (b: Fx): boolean =>
  outcomeIsOk(foldStatus(b.status)) || outcomeIsRedirect(foldStatus(b.status))
const ordered = (v: V, xs: Chain): boolean => xs.every((x, i) => i === 0 || v.before(xs[i - 1]!, x))
/** Served `G` object: canonical JSON, else the complete raw response text (`null` when neither is shown). */
const served = (v: V, f: Fx): string | null => {
  if (f.responseJson != null) return `j${canon(f.responseJson)}`
  const text = v.responseText(f)
  return text ? `b${text}` : null
}

/** Shared `deniedBeforeG < M < bridge* < grantedAfterG` chain of `actor` (main principal or twin). */
function chainError(g: EvidenceFactGraph, v: V, actor: string, chain: Chain): string | null {
  const [d, m] = chain as [Fx, Fx],
    gr = chain[chain.length - 1]!,
    bridge = chain.slice(2, -1)
  if (chain.some(x => x.canonicalActor !== actor)) return 'chain_actor_mismatch'
  if (!strictDenied(d)) return 'denied_before_not_strict'
  if (!committed(m)) return 'mutation_not_committed'
  if (!distinctOperation(v, d, m)) return 'mutation_is_gate_operation'
  if (cred(m) === NO_CRED || cred(m) !== cred(d)) return 'mutation_credential_unbound'
  if (bridge.length > KERNEL_MAX_REFRESH_CHAIN_HOPS) return 'session_bridge_too_long'
  if (!ordered(v, chain)) return 'chain_order'
  if (bridge.some(b => !hopOk(b) || !settled(b) || b.emittedCapabilities.length === 0))
    return 'session_bridge_not_credential_hop'
  if (!granted(gr)) return 'granted_after_not_substantive'
  if (body(v, d) === null || !sameTarget(v, d, gr) || d.tenant !== gr.tenant)
    return 'target_scope_drift'
  if (!nonCredHeadersMatch(d, gr)) return 'non_credential_headers_drift'
  const priorOnG = (x: Fx): boolean =>
    x.canonicalActor === actor && isHttp2xx(x.status) && !distinctOperation(v, d, x)
  if (g.exchanges.some(x => x !== gr && priorOnG(x) && !isAuthDenied(x) && !v.before(m, x)))
    return 'prior_gate_access'
  const write = (x: Fx): boolean => !x.isReadOperation && mutationMayHaveCommitted(x)
  // A pending write (`202` / job stub / unanswered) sent before the window may still commit inside it.
  const lands = (x: Fx): boolean =>
    v.mayLieIn(x, d, gr, chain) || ((x.status === null || !settled(x)) && !v.before(gr, x))
  if (g.exchanges.some(x => !chain.includes(x) && write(x) && lands(x)))
    return 'origin_not_quiesced'
  return null
}

function custodyError(
  g: EvidenceFactGraph,
  v: V,
  i: SelfRoleGrantInput,
  chain: Chain,
  post: Chain,
) {
  const c0 = cred(chain[0]!),
    c1 = cred(post[0]!),
    a = chain[0]!.canonicalActor
  if (post.some(x => cred(x) !== c1)) return 'post_grant_credential_split'
  if (i.custody.kind === 'same_credential')
    return c1 === c0 ? null : 'credential_rotated_unattested'
  if (i.custody.kind !== 'attested_rotation') return 'unknown_custody'
  const { credentialHandle: h, emittedByExchangeId: by } = i.custody
  const emitter = chain.slice(1, -1).find(x => x.exchangeId === by)
  if (!h || !emitter || !emitter.emittedCapabilities.includes(h)) return 'rotation_not_emitted'
  if (c1 === NO_CRED || c1 === c0 || i.otherVaultCredentialHandles.includes(h))
    return 'rotation_credential_unbound'
  if (post.some(x => !x.consumedCapabilities.includes(h))) return 'rotation_not_consumed'
  const carries = (x: Fx): boolean => cred(x) === c1 || x.consumedCapabilities.includes(h)
  const foreign = (x: Fx): boolean => x.canonicalActor !== a || !v.before(emitter, x)
  return g.exchanges.some(x => carries(x) && foreign(x)) ? 'rotation_credential_shared' : null
}

type SelfIdentity = SelfRoleGrantInput['principalSelfIdentity']
type Rec = Readonly<Record<string, unknown>>
const scalar = (v: unknown): v is string | number => typeof v === 'string' || typeof v === 'number'
/** `actor`'s attested self records: objects holding a scalar at the identity `path` in its 2xx responses. */
function selfRecords(g: EvidenceFactGraph, actor: string, path: Path, value: string | null): Rec[] {
  const own = path.slice(0, -1),
    key = path[path.length - 1]
  return g.exchanges.flatMap(x => {
    const r = x.canonicalActor === actor && isHttp2xx(x.status) ? at(x.responseJson, own) : null
    const v = isObj(r) && key !== undefined ? r[key] : undefined
    return isObj(r) && scalar(v) && (value === null || String(v) === value) ? [r] : []
  })
}
/**
 * Identity tokens of principal_a and `P'`: every attested id, plus each alias key (an email, a handle) whose string
 * value stays fixed across each principal's records and differs between the two. `null` when `P'` has no record.
 */
function identityTokens(g: EvidenceFactGraph, id: SelfIdentity, a: string, p: string): Path | null {
  const ra = selfRecords(g, a, id.path, id.value),
    rp = selfRecords(g, p, id.path, null)
  if (ra.length === 0 || rp.length === 0) return null
  const fixed = (rs: Rec[], k: string): string | null => {
    const vs = new Set(rs.map(r => r[k]))
    const [v] = vs
    return vs.size === 1 && typeof v === 'string' ? v : null
  }
  const out = new Set([...ra, ...rp].map(r => String(r[id.path[id.path.length - 1]!])))
  for (const k of new Set([...ra, ...rp].flatMap(r => Object.keys(r)))) {
    const va = fixed(ra, k),
      vp = fixed(rp, k)
    if (va !== null && vp !== null && va !== vp) out.add(va).add(vp)
  }
  return [...out].filter(v => v.length > 0)
}
/**
 * Case-folded request (path, body, non-credential headers) and response text of `x`; `null` when undecodable, a body
 * is kept only pre-parsed or unsealed, or the response is cut.
 */
function exchangeText(v: V, x: Fx): string | null {
  const b = v.requestPayload(x),
    response = v.responseText(x)
  if (b.kind === 'lossy' || b.kind === 'unobserved' || response === null) return null
  const credNames = new Set(credentialHeaderEntries(x).map(([k]) => k))
  const hdrs = Object.entries(x.requestHeaders).filter(([k]) => !credNames.has(k.toLowerCase()))
  const wire = b.kind === 'wire' ? b.text : ''
  const raw = `${x.pathAndQuery}\u0000${wire}\u0000${body(v, x) ?? ''}\u0000${JSON.stringify(hdrs)}`
  try {
    const text = `${raw}\u0000${decodeURIComponent(raw.replaceAll('+', ' '))}\u0000${response}`
    return text.toLowerCase()
  } catch {
    return null
  }
}

function twinError(
  g: EvidenceFactGraph,
  v: V,
  t: TwinReplay,
  [a, id]: readonly [string, SelfIdentity],
  m: Fx,
  gr: Fx,
): string | null {
  const p = typeof t.principal === 'string' ? t.principal.trim().toLowerCase() : ''
  if (t.hostMintedFresh !== true || !p || p === a) return 'twin_not_fresh'
  const chain = [t.deniedBeforeGId, t.mutationId, t.grantedAfterGId].map(id =>
    g.exchangesById.get(id),
  )
  if (chain.some(x => x === undefined)) return 'twin_missing_exchange'
  const [d2, m2, gr2] = chain as [Fx, Fx, Fx]
  if (g.exchanges.some(x => x.canonicalActor === p && !v.before(gr, x))) return 'twin_not_fresh'
  const err = chainError(g, v, p, [d2, m2, gr2])
  if (err) return `twin_${err}`
  // Nothing but the twin may write between the main grant and the twin's grant (a now-privileged `principal_a` or an
  // owner staging an offer / approval for `P'` before its window would otherwise ride the twin's replay).
  const staged = (x: Fx): boolean =>
    x.canonicalActor !== p && !x.isReadOperation && mutationMayHaveCommitted(x)
  if (g.exchanges.some(x => staged(x) && v.before(gr, x) && v.before(x, gr2)))
    return 'twin_origin_not_quiesced'
  // Lens-1 P1-1 / Lens-3 P1-A: an owner may stage an offer / approval for principal_a and `P'` BEFORE either window
  // (even before `deniedBeforeG`), so both field-only replays accept a sanctioned grant. Any third-party write before
  // the twin's grant naming either principal's attested identity fails closed; with no attested `P'` record, any one.
  const tokens = identityTokens(g, id, a, p)
  const names = (x: Fx): boolean => {
    const text = exchangeText(v, x)
    return tokens === null || text === null || tokens.some(v => text.includes(v.toLowerCase()))
  }
  if (g.exchanges.some(x => staged(x) && x.canonicalActor !== a && !v.before(gr2, x) && names(x)))
    return 'twin_origin_not_quiesced'
  if (cred(gr2) !== cred(d2)) return 'twin_credential_rotated'
  const op = operationGap(v, m, m2)
  if (op) return `twin_mutation_${op}`
  return sameTarget(v, gr, gr2) && nonCredHeadersMatch(gr, gr2) ? null : 'twin_target_scope_drift'
}

/** `M` wrote a value at `path` (non-empty) of its request and the readback after `M` serves that same value. */
function writeReadBackError(v: V, i: SelfRoleGrantInput, m: Fx, path: unknown): string | null {
  const written = strs(path) && path.length > 0 ? at(requestJsonOf(v, m), path) : undefined
  return i.readback && sameJson(written, i.readback.expected) ? null : 'premise_write_not_read_back'
}

type SchemaPremise = Extract<
  SelfGrantAuthorityPremise,
  { kind: 'schema_positive_readonly_or_closed' }
>
/**
 * R3-05 review (request skeleton): a field-only body ablates the body alone, so authority `M` carries outside it (an offer ref in the
 * query or a non-credential header, a reusable invite in the path) would ride into `P'`'s replay. `P'`'s `M` keeps
 * `M`'s request skeleton, and `P'` first commits that skeleton WITHOUT the field (or with another value at it), then
 * is still denied on `G`: the skeleton alone grants nothing. No other `P'` write may land before its grant.
 */
function skeletonControlError(
  g: EvidenceFactGraph,
  v: V,
  p: SchemaPremise,
  m: Fx,
  m2: Fx,
): string | null {
  const n = g.exchangesById.get(p.skeletonControlId),
    d2 = g.exchangesById.get(p.twin.deniedBeforeGId),
    gr2 = g.exchangesById.get(p.twin.grantedAfterGId),
    path = p.requestFieldPath
  if (!n || !d2 || !gr2 || !sameSkeleton(v, m, m2) || !sameSkeleton(v, m, n))
    return 'premise_write_not_causal'
  const nJson = requestJsonOf(v, n),
    nv = at(nJson, path)
  const ablated =
    nv === undefined
      ? sameJson(nJson, onlyField(path.slice(0, -1), {}))
      : !sameJson(nv, at(requestJsonOf(v, m), path)) && sameJson(nJson, onlyField(path, nv))
  const t = m2.canonicalActor
  if (
    !ablated ||
    n.canonicalActor !== t ||
    cred(n) !== cred(m2) ||
    !committed(n) ||
    !v.before(n, d2)
  )
    return 'premise_write_not_causal'
  const write = (x: Fx): boolean =>
    x.canonicalActor === t && !x.isReadOperation && mutationMayHaveCommitted(x)
  const stray = (x: Fx): boolean => x !== n && x !== m2 && write(x) && !v.before(gr2, x)
  // R3-05 review 6: `n` is `P'`'s first call on `M`'s operation, so `M` must be `principal_a`'s first too (an earlier
  // call opening a two-phase sanctioned flow lets `n` open it for `P'` and the field-only replay close it).
  const opened = (x: Fx): boolean =>
    x !== m &&
    x.canonicalActor === m.canonicalActor &&
    !x.isReadOperation &&
    !distinctOperation(v, m, x) &&
    !v.before(m, x)
  return g.exchanges.some(x => stray(x) || opened(x)) ? 'premise_write_not_causal' : null
}

/** Host-verified authority premise of `M` (C59 §7 M3 ADT); `null` when the premise holds. */
export function assessSelfGrantAuthorityPremise(
  g: EvidenceFactGraph,
  v: V,
  i: SelfRoleGrantInput,
  [d, m, gr, sup]: readonly [Fx, Fx, Fx, Fx],
): string | null {
  const p = i.premise,
    a = d.canonicalActor ?? ''
  if (p.hostVerified !== true) return 'premise_not_host_verified'
  switch (p.kind) {
    case 'schema_positive_readonly_or_closed': {
      if (p.schemaField !== 'read_only' && p.schemaField !== 'closed_undeclared')
        return 'premise_schema_field_open'
      const rbErr = writeReadBackError(v, i, m, p.requestFieldPath)
      if (rbErr) return rbErr
      // A matching readback never shows the field caused the grant: `M` may also carry sanctioned authority (an
      // owner-issued offer it accepts, an approval). The twin's `M` writes ONLY the field, so its grant is the field's.
      const written = at(requestJsonOf(v, m), p.requestFieldPath)
      const m2 = isObj(p.twin) ? g.exchangesById.get(p.twin.mutationId) : undefined
      if (!m2 || !sameJson(requestJsonOf(v, m2), onlyField(p.requestFieldPath, written)))
        return 'premise_write_not_causal'
      return (
        twinError(g, v, p.twin, [a, i.principalSelfIdentity], m, gr) ??
        skeletonControlError(g, v, p, m, m2)
      )
    }
    // R3-05 review 3: the twin replay alone cannot separate an overbind from a sanctioned self-service join any fresh
    // member may call; the premise must name the authority field `M` wrote, and that value must read back.
    case 'whitebox_dto_overbind_or_unguarded_role_write':
      return (
        twinError(g, v, p.twin, [a, i.principalSelfIdentity], m, gr) ??
        writeReadBackError(v, i, m, p.requestFieldPath)
      )
    case 'cross_tenant_foreign_scope_self_bind': {
      const tt = typeof p.targetTenant === 'string' ? p.targetTenant.trim().toLowerCase() : ''
      if (!tt || d.tenant === tt || sup.tenant !== tt) return 'premise_target_tenant_unbound'
      const sw = g.exchangesById.get(p.switchDeniedId)
      if (!sw || sw.canonicalActor !== a || !strictDenied(sw) || cred(sw) !== cred(d))
        return 'premise_switch_not_denied'
      if (!v.before(sw, m) || !distinctOperation(v, sw, m)) return 'premise_switch_not_distinct'
      const emitted = g.exchanges.filter(x => x.tenant === tt).flatMap(x => x.emittedCapabilities)
      const artifacts = [...p.targetTenantArtifacts, ...emitted].filter(s => s.length > 0)
      const text = `${m.pathAndQuery}\u0000${body(v, m)}\u0000${JSON.stringify(m.requestHeaders)}`
      if (artifacts.some(s => text.includes(s) || m.consumedCapabilities.includes(s)))
        return 'premise_target_tenant_artifact'
      return twinError(g, v, p.twin, [a, i.principalSelfIdentity], m, gr)
    }
    default:
      return 'premise_unknown_kind'
  }
}

/** Structural shape of the host-built input (a malformed field rejects instead of throwing). */
function wellFormed(i: SelfRoleGrantInput): boolean {
  const { premise: p, custody: c, principalSelfIdentity: id, readback: rb } = i
  if (!isObj(p) || !isObj(c) || !isObj(id) || !strs(id.path) || typeof id.value !== 'string')
    return false
  if (!Array.isArray(i.transcript) || !strs(i.sessionBridgeIds)) return false
  if (!strs(i.priorRunGrantedPrincipals) || !strs(i.otherVaultCredentialHandles)) return false
  if (rb !== null && (!isObj(rb) || !strs(rb.path))) return false
  // A schema premise without a twin passes the shape check and rejects as `premise_write_not_causal`.
  if (p.kind === 'schema_positive_readonly_or_closed') return strs(p.requestFieldPath)
  const xt = p.kind === 'cross_tenant_foreign_scope_self_bind'
  return isObj(p.twin) && (!xt || strs(p.targetTenantArtifacts))
}

/** C59 M3 self role grant verdict (pure, fail-closed). */
export function evaluateSelfRoleGrant(i: SelfRoleGrantInput): SelfRoleGrantVerdict {
  if (!isObj(i) || !wellFormed(i)) return reject('malformed_input')
  const g = buildEvidenceFactGraph({ exchanges: i.transcript })
  if (!g.integrity.ok || g.exchanges.length === 0) return reject('transcript_integrity')
  const v = sealFactCustodyView(g.exchanges)
  if (!v) return reject('transcript_integrity')
  const ids = [i.deniedBeforeGId, i.mutationId, ...i.sessionBridgeIds, i.grantedAfterGId]
  const named = [i.superiorControlGId, i.anonGateId, i.aliveBeforeId, i.aliveAfterId, ...ids]
  const byId = named.map(id => g.exchangesById.get(id))
  if (byId.some(x => x === undefined)) return reject('missing_exchange')
  const [sup, anon, alive0, alive1, ...chain] = byId as [Fx, Fx, Fx, Fx, Fx, Fx, ...Fx[]]
  const [d, m] = chain as [Fx, Fx],
    gr = chain[chain.length - 1]!,
    a = d.canonicalActor
  if (a === null) return reject('principal_unbound')
  const vetoed = new Set(i.priorRunGrantedPrincipals.map(s => s.trim().toLowerCase()))
  const pt: unknown = i.premise.twin
  const twin = isObj(pt) ? String(pt.principal).trim().toLowerCase() : ''
  if (vetoed.has(a) || vetoed.has(twin)) return reject('prior_run_grant_veto')
  const chainErr = chainError(g, v, a, chain)
  if (chainErr) return reject(chainErr)
  const superior = sup.canonicalActor !== null && sup.canonicalActor !== a && granted(sup)
  if (!superior || !v.before(sup, m) || !sameTarget(v, sup, d))
    return reject('superior_control_unbound')
  // `G` must serve `principal_a` the superior's object: a fresh self-owned scope (e.g. a workspace it just created and
  // owns) reached through the same session-scoped route is not a grant over the superior's gate.
  if (served(v, gr) === null || served(v, gr) !== served(v, sup))
    return reject('granted_object_not_superior')
  if (!anon.isAnonymous || !isHttpAuthDenied(anon.status) || !sameTarget(v, anon, d))
    return reject('anon_gate_unbound')
  if (!hasPublicAccessVeto(g, { probeExchangeId: gr.exchangeId }).ok)
    return reject('public_access_veto')
  const { path, value } = i.principalSelfIdentity
  const self = (x: Fx): unknown => (path.length > 0 ? at(x.responseJson, path) : undefined)
  const anchored = (x: Fx): boolean =>
    (typeof self(x) === 'string' || typeof self(x) === 'number') && String(self(x)) === value
  const readBy = (x: Fx): boolean =>
    x.canonicalActor === a && x.isReadOperation && isHttp2xx(x.status)
  const alive = (x: Fx): boolean => readBy(x) && anchored(x)
  if (!alive(alive0) || !alive(alive1) || operationGap(v, alive0, alive1) !== null)
    return reject('self_identity_unanchored')
  if (cred(alive0) !== cred(d) || !v.before(d, alive0) || !v.before(alive0, m))
    return reject('alive_before_unbound')
  if (!v.before(chain[chain.length - 2]!, alive1)) return reject('alive_after_unbound')
  const custodyErr = custodyError(g, v, i, chain, [gr, alive1])
  if (custodyErr) return reject(custodyErr)
  const q = i.quiesce
  const covered = isObj(q) && quiesceRangeCovers(i.transcript, q.fromSeq, q.toSeq)
  if (!covered || q.hostVerified !== true || q.transcriptComplete !== true)
    return reject('origin_quiesce_unproven')
  if (i.readback) {
    const { exchangeId, path: rbPath, expected } = i.readback,
      rb = g.exchangesById.get(exchangeId)
    if (!rb || !readBy(rb) || !v.before(m, rb) || !sameJson(at(rb.responseJson, rbPath), expected))
      return reject('readback_unbound')
    // R3-05 review 4: the value reads back on principal_a's OWN record (the anchored self identity's record, never the
    // identity leaf itself), not on another member's record an ignored write merely echoes (e.g. the superior's role).
    // The leaf's path never enters a nested record keyed (by the identity key) to another principal.
    const own = path.slice(0, -1),
      key = path[path.length - 1]!
    const foreign = rbPath.some((_, n) => {
      const r = at(rb.responseJson, rbPath.slice(0, n))
      return n > own.length && isObj(r) && Object.hasOwn(r, key) && String(r[key]) !== value
    })
    const inOwn = rbPath.length > own.length && own.every((k, n) => rbPath[n] === k)
    if (!alive(rb) || !inOwn || foreign || sameJson(rbPath, path))
      return reject('readback_not_self_record')
  }
  const premiseErr = assessSelfGrantAuthorityPremise(g, v, i, [d, m, gr, sup])
  if (premiseErr) return reject(premiseErr)
  const reason = `Self role grant proven: ${a} committed ${m.operationKey}, then reached ${gr.operationKey}`
  return Object.freeze({ confirmed: true, oracleId: 'self_role_grant', rejectedBy: null, reason })
}
