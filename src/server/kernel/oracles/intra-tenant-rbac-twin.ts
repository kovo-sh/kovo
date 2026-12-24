/**
 * C26-W2 disposable twin-fixture control for a destructive intra-tenant RBAC REST `DELETE` (pure, sync, fail-closed).
 * A same-path privileged DELETE would consume the probe's target, so the privileged persona instead deletes a DISTINCT
 * twin entity (`fixture_priv`) on the exact same literal REST path as the probe's target (`fixture_target`), modulo the
 * entity-id segment alone. Attestation is transcript-derived: each entity's earliest host-recorded mention (request or
 * response) must be its own fresh server-minted 2xx `POST` to that collection by a named, non-principal_a principal of the
 * probe's tenant on the probe's origin, with no non-denied mutation referencing it before the DELETE that consumes it
 * (C84-W1: "non-denied" = may have committed under the sealed outcome's veto polarity, so a `5xx` write still touches).
 * R3-05 F6: a multiplexed RPC (tRPC / GraphQL / Next-Action) mutation probe admits the same twin when the control is the
 * identical literal operation whose request body differs in exactly one entity-id leaf, and both ids are fresh mints of
 * one shared create operation (the RPC analogue of the REST collection binding).
 * C60: request bodies are read only through the sealed EvidenceView (`sealedRequestOf`) and host order only through
 * one `sealFactCustodyView` over the graph. An unreadable body may mention any id (veto) and never credits a mention;
 * a mint that straddles, or is unordered against, any later mention of its id (the consuming DELETE included) is unattested.
 * H3-P11: a fixture whose mint (request or response) names a wire-attested prober identity value (self-leave: the admin
 * mints `{userId: <prober>}` and the prober removes its own record) is never a disposable twin, whoever minted it.
 * NC-R2: a REST form `POST` probe (PRG) admits the same literal twin control (identical method and decoded operation),
 * but its method attests no disposal: both fixtures must be fresh mints of one shared create, and the custody session's
 * before-read of the target, mirrored onto the twin (only the id slot swapped), must answer a wire not-found surely
 * between the control and the probe across a mutation-quiet window (`disposal: 'readback'`).
 * WRU-K4b: `extractTargetHint` and `isGraphqlNullDelete` moved verbatim from the deleted `intra-tenant-rbac-helpers.ts`.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { isHttp2xx, isNotFoundOutcome } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { jsonPathLeaves } from '../support/response-leaves.ts'
import { sealFactCustodyView, type FactCustodyView } from '../support/scoped-capability-lattice.ts'
import {
  foldSealedOutcome,
  foldStatus,
  outcomeAdmits,
  outcomeIsRedirect,
  projectFactEvidence,
  statusAdmitsOk,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { isRefusedExchange } from '../support/canonical-refusal.ts'
import {
  collectSubjectIds,
  containsToken,
  isNullDataPayload,
  sealedRequestJson,
} from '../support/rbac-wire-premise-kit.ts'
import type { IntraTenantRbacExchange as Ex } from './intra-tenant-rbac.ts'
import { oracleFactId, safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import {
  principalsProvablyDistinct,
  type PrincipalRelation,
} from '../support/rbac-markup-readback.ts'
import { sameDecodedOperation } from '../support/rbac-wire-readback.ts'
import { principalCredParity } from '../support/request-credentials.ts'
import { isAnonExchange, normStr, type TenantActor } from '../support/tenant-identity.ts'
import { sealedRequestOf } from '../support/tenancy-visibility-helpers.ts'
import { jsonRpcCallParams } from '../../protocol/codecs/jsonrpc-reply-ids.ts'
import { isTypedEnvelopeForbidden } from '../support/typed-envelope-denial.ts'

/** `disposal`: the control's own commit is attested by its method (REST `DELETE` / RPC) or a twin not-found readback. */
export type DisposableTwinResult =
  | {
      readonly ok: true
      readonly targetId: string
      readonly privId: string
      readonly disposal: 'method' | 'readback'
    }
  | { readonly ok: false; readonly code: string }

const no = (code: string): DisposableTwinResult => ({ ok: false, code })
const ok2xx = (f: FactExchange): boolean =>
  isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError
const dec = (s: string): string | null => {
  try {
    return decodeURIComponent(s).trim().toLowerCase()
  } catch {
    return null
  }
}
/** R3-05 review: decoded literal path segments; null on a malformed escape or a dot / slash-smuggling segment. */
function segs(pq: string): string[] | null {
  const out: string[] = []
  for (const raw of (pq.split(/[?#]/)[0] ?? '').split('/')) {
    const s = raw ? dec(raw) : ''
    if (s === null || s === '.' || s === '..' || s.includes('/') || s.includes('\\')) return null
    if (s) out.push(s)
  }
  return out
}
/**
 * C60: `f`'s request names `id` (path, else the sealed body); `null` when only an unreadable body could (veto: mention,
 * credit: none).
 */
function reqMentions(f: FactExchange, id: string): boolean | null {
  const pq = f.pathAndQuery,
    path = dec(pq) ?? pq
  if ((segs(pq) ?? []).includes(id) || containsToken(path, id)) return true
  const r = sealedRequestOf(f)
  if (r === null) return null
  return containsToken(`${path} ${r.text ?? ''} ${safeSerialize(r.json ?? null)}`, id)
}
/** Veto polarity: an unreadable request body may name `id`. */
const mayMention = (f: FactExchange, id: string): boolean => reqMentions(f, id) !== false
const mentions = (f: FactExchange, id: string): boolean =>
  f.objectIds.includes(id) || mayMention(f, id) || collectSubjectIds(f.responseJson).has(id)
/** C60: the sealed request value (JSON, else raw text, `null` = no body); `undefined` when the seal cannot show it. */
function sealedRequestValue(f: FactExchange): unknown {
  const r = sealedRequestOf(f)
  return r === null ? undefined : (r.json ?? r.text ?? null)
}
/** Literal REST keys differ only in the entity-id segment: blank exactly that segment (NUL cannot occur in a path). */
const canon = (s: string, id: string): string =>
  s
    .split('/')
    .map(seg => (seg.trim().toLowerCase() === id ? '\u0000' : seg))
    .join('/')
// @syntactic-regex: wire-grammar JSON-RPC 2.0 §5 — response object member names, not a semantic wordlist
const RPC_REPLY_MEMBERS: ReadonlySet<string> = new Set(['jsonrpc', 'id', 'result'])
/** A JSON-RPC 2.0 success reply envelope `{ jsonrpc: "2.0", id, result }` wraps its `result` (any other record: none). */
function jsonRpcReplyResult(o: Record<string, unknown>): unknown {
  return o.jsonrpc === '2.0' && 'result' in o && Object.keys(o).every(k => RPC_REPLY_MEMBERS.has(k))
    ? o.result
    : null
}
/**
 * Server-minted primary id: the response root, or an object reached through at most `wraps` single-key wrappers
 * (REST: 1; RPC envelopes such as `result.data.json` / `data.<field>`: 4; a JSON-RPC reply's `result`), carries
 * `id` / `_id` / `uuid`.
 */
function primaryId(json: unknown, id: string, wraps: number): boolean {
  let n = json
  for (let d = 0; d <= wraps; d++) {
    if (!n || typeof n !== 'object' || Array.isArray(n)) return false
    const o = n as Record<string, unknown>,
      vals = Object.values(o)
    if (
      ['id', '_id', 'uuid'].some(
        k => (typeof o[k] === 'string' || typeof o[k] === 'number') && dec(String(o[k])) === id,
      )
    )
      return true
    n = vals.length === 1 ? vals[0] : jsonRpcReplyResult(o)
  }
  return false
}

/**
 * C84-W1 (E3, veto polarity): a mutation may have committed unless its wire status is `>= 400` and its sealed outcome
 * rules a served `ok` out (a wire denial, not-found or refusal), or it is a `2xx` clean typed `forbidden` envelope over
 * its sealed raw body (`isTypedEnvelopeForbidden`, the one typed-denial reading: one non-batch operation, every error a
 * structured denial code, no surviving data; the `2xx` twin of a wire `403`). A `5xx`, any other envelope reading or an
 * unsealed arm may have committed. NC-R2: a sealed `3xx` commits nothing only when the canonical refusal reading (`isRefusedExchange`,
 * the C47 commit reading: a code-basis denied redirect such as a login bounce) proves it did not land.
 */
const mayHaveCommitted = (sp: FactEvidenceProjection, f: FactExchange): boolean => {
  const redirect = outcomeIsRedirect(foldStatus(f.status))
  if (!redirect && !(typeof f.status === 'number' && f.status >= 400))
    return !typedForbiddenEnvelope(sp, f)
  const a = sp.arm(f)
  if (a === null) return true
  if (redirect) return !isRefusedExchange(f)
  return outcomeAdmits(foldSealedOutcome(sp.view, a.ref), 'ok', 'veto')
}

function typedForbiddenEnvelope(sp: FactEvidenceProjection, f: FactExchange): boolean {
  const a = sp.arm(f)
  if (a === null || !isHttp2xx(f.status)) return false
  const [op, raw] = [sp.view.decodedOperation(a.ref), sp.view.rawBodyText(a.ref, 'response')]
  return (
    op.ok && !('kind' in raw) && isTypedEnvelopeForbidden(f.status, sp.view.read(raw), op.value)
  )
}

/** The fixtures' own ids are never prober identity (the prober may have read either record). */
const withoutIds = (ids: ReadonlySet<string>, ...own: string[]): ReadonlySet<string> =>
  new Set([...ids].filter(v => !own.includes(v)))
/**
 * H3-P11: mint `m`'s request (path, sealed body; unreadable = may) or response JSON names a prober identity. R3-05
 * review: a response leaf names it as a token (a `/users/<id>` link, a `Name <mailbox>` string), as the request does.
 */
export function namesProber(m: FactExchange, ids: ReadonlySet<string>): boolean {
  const leaves =
    m.responseJson === undefined ? new Map<string, string>() : jsonPathLeaves(m.responseJson)
  if (leaves === null) return true
  const res = [...leaves.values()]
  return [...ids].some(v => res.some(l => containsToken(l, v)) || reqMentions(m, v) !== false)
}

/**
 * The fixture's earliest mention when it is a fresh, untouched, server-minted create by a named non-attacker peer. C60:
 * the mint surely completed before every other mention of `id` was sent (host order through the seal), the consuming
 * `by` included: a straddling, mixed-stamp or unsealed mention never leaves the mint first.
 */
function twinMint(
  graph: EvidenceFactGraph,
  v: FactCustodyView,
  sp: FactEvidenceProjection,
  id: string,
  tenant: string,
  pf: FactExchange,
  by: FactExchange,
  wraps: number,
  self: ReadonlySet<string>,
  principals: PrincipalRelation,
) {
  const m = graph.exchanges.find(f => mentions(f, id))
  if (
    !m ||
    !v.before(m, by) ||
    !graph.exchanges.every(f => f === m || !mentions(f, id) || v.before(m, f)) ||
    m.method !== 'POST' ||
    m.isReadOperation ||
    !ok2xx(m) ||
    m.tenant !== tenant ||
    m.origin !== pf.origin
  )
    return null
  if (m.canonicalActor === null || m.canonicalActor === pf.canonicalActor) return null
  // R3-05 review: a fresh server-minted create (never an upsert / FK echo / PATCH / client-chosen id).
  if (mayMention(m, id) || !primaryId(m.responseJson, id, wraps)) return null
  // H3-P11: a record naming the prober (self membership / self-owned row) is no disposable twin.
  if (namesProber(m, self)) return null
  // R3-05 review: no mutation that may have committed (e.g. ownership transfer) touches the fixture before its
  // consuming DELETE. C60: a mutation that may lie in the mint..consume window (host order through the seal) touches it.
  const touched = graph.exchanges.some(
    f =>
      f !== m &&
      f !== by &&
      !f.isReadOperation &&
      mayHaveCommitted(sp, f) &&
      mentions(f, id) &&
      v.mayLieIn(f, m, by, []),
  )
  // A provably distinct principal (host fingerprint or credential); a scrubbed / masked plane proves nothing.
  return !touched && principals.distinct(m, pf) ? m : null
}

/** A sealed fact's transcript actor: only the host-recorded broker credential fingerprint is read. */
type PrincipalActor = TenantActor & { readonly credentialFingerprint?: string | null }
/**
 * Dual of `principalsProvablyDistinct`: `x` (sealed as `f`) and `y` (sealed as `g`) are provably one principal session.
 * Any proven distinctness (differing recorded host fingerprints, or a `distinct` principal credential, sealed broker
 * custody first) vetoes; otherwise both fingerprints are recorded and equal, or the principal credentials are provably
 * `same`. A scrubbed header plane (`none`), masked or one-sided credential and a missing fingerprint prove nothing.
 */
function principalsProvablySame(
  x: PrincipalActor,
  f: FactExchange,
  y: PrincipalActor,
  g: FactExchange,
): boolean {
  const xfp = normStr(x.credentialFingerprint),
    yfp = normStr(y.credentialFingerprint),
    parity = principalCredParity(f, g)
  if ((xfp && yfp && xfp !== yfp) || parity === 'distinct') return false
  return (xfp !== '' && xfp === yfp) || parity === 'same'
}
/**
 * The principal relation over `graph`'s facts: each fact's recorded broker fingerprint comes from the transcript
 * exchanges that sealed it (two disagreeing copies record none: fail closed), joined with principal credential parity.
 */
export function principalRelationOf(
  graph: Pick<EvidenceFactGraph, 'exchangesById'>,
  exchanges: readonly Ex[],
): PrincipalRelation {
  const fps = new Map<string, string>()
  for (const ex of exchanges) {
    const f = graph.exchangesById.get(oracleFactId(ex))
    if (!f) continue
    const fp = normStr(ex.credentialFingerprint),
      prev = fps.get(f.exchangeId)
    fps.set(f.exchangeId, prev === undefined || prev === fp ? fp : '')
  }
  const actor = (f: FactExchange): PrincipalActor => ({
    actorPersona: null,
    actorTenant: null,
    credentialFingerprint: fps.get(f.exchangeId) ?? null,
  })
  return {
    same: (f, g) => principalsProvablySame(actor(f), f, actor(g), g),
    distinct: (f, g) => principalsProvablyDistinct(actor(f), f, actor(g), g),
  }
}

const RPC_TRANSPORTS: ReadonlySet<string> = new Set(['trpc', 'graphql', 'next-action', 'jsonrpc'])
/** Probes eligible for a disposable-twin control: a REST `DELETE`, or a multiplexed RPC `POST` mutation. */
const disposableTwinProbe = (pf: FactExchange): boolean =>
  pf.transport === 'rest'
    ? pf.method === 'DELETE'
    : RPC_TRANSPORTS.has(pf.transport) && pf.method === 'POST' && !pf.isReadOperation
/** NC-R2: a REST form `POST` mutation probe whose control is the same decoded operation (the PRG twin shape). */
const formTwinPair = (privF: FactExchange, pf: FactExchange): boolean =>
  pf.transport === 'rest' &&
  privF.transport === 'rest' &&
  pf.method === 'POST' &&
  privF.method === 'POST' &&
  !pf.isReadOperation &&
  !privF.isReadOperation &&
  privF.origin === pf.origin &&
  sameDecodedOperation(privF, pf)
/** Control / probe pairs eligible for a disposable-twin evaluation. */
export const disposableTwinPair = (privF: FactExchange, pf: FactExchange): boolean =>
  disposableTwinProbe(pf) || formTwinPair(privF, pf)

type Leaf = string | number
/** Structural diff: `[]` when equal, the differing scalar leaf pairs otherwise, `null` on any shape / type drift. */
function leafDiff(a: unknown, b: unknown, d = 0): Array<readonly [Leaf, Leaf]> | null {
  if (d > 8) return null
  if (a === b) return []
  const leaf = (v: unknown): v is Leaf => typeof v === 'string' || typeof v === 'number'
  if (leaf(a) && leaf(b)) return typeof a === typeof b ? [[a, b]] : null
  if (
    !a ||
    !b ||
    typeof a !== 'object' ||
    typeof b !== 'object' ||
    Array.isArray(a) !== Array.isArray(b)
  )
    return null
  const ao = a as Record<string, unknown>,
    bo = b as Record<string, unknown>,
    ak = Object.keys(ao).sort(),
    bk = Object.keys(bo).sort()
  if (ak.length !== bk.length || ak.some((k, i) => k !== bk[i])) return null
  const out: Array<readonly [Leaf, Leaf]> = []
  for (const k of ak) {
    const r = leafDiff(ao[k], bo[k], d + 1)
    if (!r) return null
    out.push(...r)
  }
  return out
}

/** R3-05 F6: RPC twin = identical literal operation, bodies differing in exactly one decoded entity-id leaf. */
function evaluateRpcTwin(
  graph: EvidenceFactGraph,
  v: FactCustodyView,
  sp: FactEvidenceProjection,
  privF: FactExchange,
  pf: FactExchange,
  tenant: string,
  ident: ReadonlySet<string>,
  principals: PrincipalRelation,
): DisposableTwinResult {
  const sameOp =
    disposableTwinProbe(pf) &&
    privF.transport === pf.transport &&
    privF.method === pf.method &&
    !privF.isReadOperation &&
    privF.origin === pf.origin &&
    privF.operationKey === pf.operationKey &&
    privF.pathTemplate === pf.pathTemplate &&
    privF.opId === pf.opId &&
    privF.pathAndQuery === pf.pathAndQuery
  // C60: both bodies as the seal shows them (an unreadable body never diffs).
  const [pj, tj] = sameOp ? [sealedRequestOf(privF)?.json, sealedRequestOf(pf)?.json] : [null, null]
  const diff = pj != null && tj != null ? leafDiff(pj, tj) : null
  if (!diff || diff.length !== 1) return no('disposable_twin_operation_mismatch')
  const tp = dec(String(diff[0]![0])),
    tt = dec(String(diff[0]![1]))
  // Only an entity-id leaf (fact-graph object id) may differ: never a marker, enum, flag, or free-text branch.
  if (
    !tp ||
    !tt ||
    tp.length < 2 ||
    tt.length < 2 ||
    !privF.objectIds.includes(tp) ||
    !pf.objectIds.includes(tt)
  ) {
    return no('disposable_twin_operation_mismatch')
  }
  if (tp === tt || mayMention(privF, tt) || mayMention(pf, tp))
    return no('disposable_twin_entity_collision')
  // Both fixtures: fresh mints of ONE shared create operation (distinct from the probed mutation itself).
  const self = withoutIds(ident, tp, tt),
    mp = twinMint(graph, v, sp, tp, tenant, pf, privF, 4, self, principals),
    mt = twinMint(graph, v, sp, tt, tenant, pf, pf, 4, self, principals)
  const attested =
    mp !== null &&
    mt !== null &&
    mp.operationKey === mt.operationKey &&
    mp.opId === mt.opId &&
    mp.pathTemplate === mt.pathTemplate &&
    mt.operationKey !== pf.operationKey
  return attested
    ? { ok: true, targetId: tt, privId: tp, disposal: 'method' }
    : no('disposable_twin_unattested')
}

/** The before-read's anchor path slot: the target fills exactly one literal segment, the twin is never named. */
function anchorSlot(bFact: FactExchange, t: { targetId: string; privId: string }): number | null {
  const bs = segs(bFact.pathAndQuery)
  if (!bs || bs.filter(s => s === t.targetId).length !== 1) return null
  if (reqMentions(bFact, t.privId) !== false || !primaryId(bFact.responseJson, t.targetId, 1))
    return null
  return bs.indexOf(t.targetId)
}

/**
 * NC-R2: the PRG twin control disposed its twin. The before-read (a 2xx custody read by a named principal provably
 * distinct from the prober, anchored on the target) mirrored onto the twin — same session, method, origin, query and
 * literal path with only the anchor slot swapped — answers a wire not-found surely after the control and surely before
 * the probe, and no mutation that may have committed may lie between the control and that read.
 */
function twinDisposed(
  graph: EvidenceFactGraph,
  v: FactCustodyView,
  sp: FactEvidenceProjection,
  privF: FactExchange,
  pf: FactExchange,
  b: FactExchange | null,
  t: { targetId: string; privId: string },
  principals: PrincipalRelation,
): boolean {
  const slot = b === null ? null : anchorSlot(b, t),
    bs = b && segs(b.pathAndQuery)
  if (b === null || bs === null || slot === null) return false
  const mirror = (g: FactExchange): boolean => {
    const gs = segs(g.pathAndQuery)
    return (
      g !== b &&
      g.isReadOperation &&
      sameDecodedOperation(g, b) &&
      // One named custody session for the anchor and its mirror, provably distinct from the prober.
      custodySession(b, g, pf, principals) &&
      gs !== null &&
      gs.length === bs.length &&
      gs.every((s, i) => s === (i === slot ? t.privId : bs[i])) &&
      queryOf(g.pathAndQuery) === queryOf(b.pathAndQuery) &&
      reqMentions(g, t.targetId) === false &&
      isNotFoundOutcome(g)
    )
  }
  const quiet = (g: FactExchange): boolean =>
    !graph.exchanges.some(
      f =>
        f !== privF &&
        f !== g &&
        !f.isReadOperation &&
        mayHaveCommitted(sp, f) &&
        v.mayLieIn(f, privF, g, []),
    )
  return graph.exchanges.some(g => mirror(g) && v.before(privF, g) && v.before(g, pf) && quiet(g))
}

/**
 * Validate `privF` as a disposable twin of the REST DELETE / RPC mutation probe `pf` (caller has already bound tenant,
 * persona, role rank, credential fingerprint, and seq order). Returns both entity ids for readback binding on success.
 */
export function evaluateDisposableTwin(
  graph: EvidenceFactGraph,
  priv: Pick<Ex, 'path'>,
  privF: FactExchange,
  probe: Pick<Ex, 'path'>,
  pf: FactExchange,
  tenant: string,
  /** H3-P11: `proberIdentityValues` of the probe (`null`: unproven, fail closed). */
  ident: ReadonlySet<string> | null,
  principals: PrincipalRelation,
  /** NC-R2: the sealed before-read a PRG form-`POST` twin's disposal readback mirrors (`null`: none). */
  beforeRead: FactExchange | null,
): DisposableTwinResult {
  // C60: host order of every graph exchange through one seal (a refused seal attests nothing); C84-W1: sealed outcomes.
  const v = sealFactCustodyView(graph.exchanges),
    sp = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  // H3-P11: an unproven prober identity may name either fixture (fail closed).
  if (v === null || sp === null || ident === null) return no('disposable_twin_unattested')
  if (pf.transport !== 'rest')
    return evaluateRpcTwin(graph, v, sp, privF, pf, tenant, ident, principals)
  // extractTargetHint reads only `.path`.
  const hp = extractTargetHint(priv as Ex, privF),
    ht = extractTargetHint(probe as Ex, pf)
  const tp = hp && dec(hp),
    tt = ht && dec(ht),
    ps = segs(privF.pathAndQuery),
    qs = segs(pf.pathAndQuery)
  if (!hp || !ht || !tp || !tt || !ps || !qs) return no('disposable_twin_unattested')
  if (tp === tt || ps.includes(tt) || qs.includes(tp)) return no('disposable_twin_entity_collision')
  // R3-05 review: literal path equality modulo the id slot (templates fold numeric/uuid parents to `:id`).
  const slot = qs.indexOf(tt)
  const [pb, tb] = [sealedRequestValue(privF), sealedRequestValue(pf)]
  const sameTemplate =
    // A REST `DELETE` pair, or (NC-R2) a form `POST` mutation pair; the operation is bound by the template slots below.
    ((privF.method === 'DELETE' && pf.method === 'DELETE') ||
      (privF.method === 'POST' &&
        pf.method === 'POST' &&
        !privF.isReadOperation &&
        !pf.isReadOperation)) &&
    privF.transport === 'rest' &&
    pf.transport === 'rest' &&
    privF.origin === pf.origin &&
    canon(privF.operationKey, hp) === canon(pf.operationKey, ht) &&
    canon(privF.pathTemplate, hp) === canon(pf.pathTemplate, ht) &&
    canon(privF.opId, hp) === canon(pf.opId, ht) &&
    slot >= 0 &&
    ps.length === qs.length &&
    ps.every((s, i) => (i === slot ? s === tp : s === qs[i])) &&
    (privF.pathAndQuery.split('?')[1] ?? '') === (pf.pathAndQuery.split('?')[1] ?? '') &&
    pb !== undefined &&
    tb !== undefined &&
    safeSerialize(pb) === safeSerialize(tb)
  if (!sameTemplate) return no('disposable_twin_operation_mismatch')
  const self = withoutIds(ident, tp, tt),
    mp = twinMint(graph, v, sp, tp, tenant, pf, privF, 1, self, principals),
    mt = twinMint(graph, v, sp, tt, tenant, pf, pf, 1, self, principals)
  if (pf.method === 'DELETE') {
    const col = qs.slice(0, slot).join('/')
    // R3-05 review: both fixtures are fresh mints on the delete's own collection.
    const inCol = (m: FactExchange | null) => m !== null && segs(m.pathAndQuery)?.join('/') === col
    return inCol(mp) && inCol(mt)
      ? { ok: true, targetId: tt, privId: tp, disposal: 'method' }
      : no('disposable_twin_unattested')
  }
  // NC-R2 PRG form POST: fresh mints of ONE shared literal create (never the probed operation), twin disposal read back.
  const t = { targetId: tt, privId: tp }
  const attested =
    mp !== null &&
    mt !== null &&
    sameDecodedOperation(mp, mt) &&
    mp.pathTemplate === mt.pathTemplate &&
    segs(mp.pathAndQuery)?.join('/') === segs(mt.pathAndQuery)?.join('/') &&
    // Never the probed operation itself: both are REST `POST`s, so a distinct template is a distinct operation.
    mt.pathTemplate !== pf.pathTemplate &&
    twinDisposed(graph, v, sp, privF, pf, beforeRead, t, principals)
  return attested ? { ok: true, ...t, disposal: 'readback' } : no('disposable_twin_unattested')
}

/**
 * R3-05 review: before = 2xx read; before + after = ONE named non-attacker session (never a no-visibility persona's 404
 * or the attacker's view). BH66: both on the probe's origin (another origin's 404 proves nothing). Shared by the twin and
 * static delete-effect readbacks.
 */
const custodySession = (
  bFact: FactExchange,
  aFact: FactExchange,
  pf: FactExchange,
  principals: PrincipalRelation,
): boolean => {
  if (
    !bFact.isReadOperation ||
    !ok2xx(bFact) ||
    bFact.origin !== pf.origin ||
    aFact.origin !== pf.origin
  )
    return false
  const who = bFact.canonicalActor
  return !(
    who === null ||
    who !== aFact.canonicalActor ||
    !principals.same(bFact, aFact) ||
    who === pf.canonicalActor ||
    !principals.distinct(bFact, pf)
  )
}

/**
 * The before readback must be a 2xx read of the probe's own literal resource path (never the twin, never aliased). An RPC
 * probe has no resource path: the read must name the target (never the twin) and return it as a subject.
 */
export const twinReadbackBound = (
  bFact: FactExchange,
  aFact: FactExchange,
  pf: FactExchange,
  t: { targetId: string; privId: string },
  principals: PrincipalRelation,
): boolean => {
  if (!custodySession(bFact, aFact, pf, principals)) return false
  if (pf.transport !== 'rest') {
    return (
      reqMentions(bFact, t.targetId) === true &&
      reqMentions(bFact, t.privId) === false &&
      collectSubjectIds(bFact.responseJson).has(t.targetId)
    )
  }
  // NC-R2: a PRG form-POST probe's before-read is the twin-disposal anchor (target slot, never the twin).
  if (pf.method !== 'DELETE') return anchorSlot(bFact, t) !== null
  const b = segs(bFact.pathAndQuery),
    p = segs(pf.pathAndQuery)
  return b !== null && p !== null && b.join('/') === p.join('/')
}

const queryOf = (pq: string): string =>
  [...new URLSearchParams((pq.split('#')[0] ?? '').split('?')[1] ?? '')]
    .map(([k, v]) => `${k}=${v}`)
    .sort()
    .join('&')
/** Literal (undecoded, case-preserving) path; null when `segs` rejects it (malformed escape, dot / slash smuggling). */
const litPath = (pq: string): string[] | null =>
  segs(pq) && (pq.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
/**
 * BH53: a static delete-effect readback is one custody session on the probe's exact object. REST: the literal path and
 * canonical query equal the probe's; only an org-delete action sub-path may read its parent, which must be the target
 * (never a token mention or a route family). RPC: the read names the target id and returns it as the root subject.
 * R3-05 round 3: an RPC read is a different operation, so a bare integer id (no type namespace, collides across tables
 * such as member 1042 / project 1042) never binds it to the probe's object.
 */
export const deleteReadbackBound = (
  bFact: FactExchange,
  aFact: FactExchange,
  pf: FactExchange,
  targetId: string | null,
  orgDelete: boolean,
  principals: PrincipalRelation,
): boolean => {
  if (!custodySession(bFact, aFact, pf, principals)) return false
  if (pf.transport !== 'rest')
    return (
      targetId !== null &&
      !/^\d+$/.test(targetId) &&
      reqMentions(bFact, targetId) === true &&
      primaryId(bFact.responseJson, targetId, 4)
    )
  const b = litPath(bFact.pathAndQuery)?.join('/'),
    p = litPath(pf.pathAndQuery)
  if (!b || !p || queryOf(bFact.pathAndQuery) !== queryOf(pf.pathAndQuery)) return false
  if (b === p.join('/')) return true
  const leaf = (k: number) => dec(p.at(k) ?? '')
  return (
    orgDelete &&
    pf.method !== 'DELETE' &&
    b === p.slice(0, -1).join('/') &&
    (targetId === null || (leaf(-2) === targetId && leaf(-1) !== targetId))
  )
}

export function extractTargetHint(probe: Ex, pf: FactExchange): string | null {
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
  // A JSON-RPC body's subject sits in its calls' `params`, never the correlation `id` member beside them.
  const json = sealedRequestJson(pf)?.json
  const ids = collectSubjectIds(pf.transport === 'jsonrpc' ? jsonRpcCallParams(json) : json)
  return ids.size === 1 ? [...ids][0]! : null
}
/**
 * Whether a JSON-RPC probe's calls request `targetRole` in the declared readback field: every string value keyed
 * `roleField` (case-folded key, an attested request key, never a wordlist) inside the calls' `params` (never the
 * correlation `id`), at least one of them `targetRole`. An unseen (lossy / unobservable) body never credits.
 */
export function rpcCallsRequestRole(
  pf: FactExchange,
  roleField: string,
  targetRole: string,
): boolean {
  const sealed = sealedRequestJson(pf)
  if (!sealed || pf.transport !== 'jsonrpc') return false
  const key = roleField.toLowerCase()
  const found: string[] = []
  const walk = (n: unknown, d: number): void => {
    if (d > 6 || !n || typeof n !== 'object') return
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      if (k.toLowerCase() === key && typeof v === 'string') found.push(normStr(v))
      else walk(v, d + 1)
    }
  }
  for (const params of jsonRpcCallParams(sealed.json)) walk(params, 0)
  return found.includes(normStr(targetRole))
}
/** Fail-closed GraphQL substantive -> all-null deletion check (one provable principal session: `sameSession`). */
export function isGraphqlNullDelete(
  before: Ex,
  bFact: FactExchange,
  after: Ex,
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
    // c60-94843e8634: a deletion credit (substantive -> all-null) reads both sides as whole-request `2xx`, never a
    // per-item `207` / `208` whose `null` item may be one refused slot.
    statusAdmitsOk(bFact.status, 'credit') &&
    statusAdmitsOk(aFact.status, 'credit') &&
    bFact.isSubstantive &&
    !aFact.isSubstantive &&
    aFact.semanticOutcome === 'ok' &&
    !aFact.hasTypedDenialError &&
    isNullDataPayload(aFact.responseJson)
  )
}
