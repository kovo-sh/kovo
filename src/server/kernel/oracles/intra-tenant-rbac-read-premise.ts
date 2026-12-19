/**
 * C62-W1-K4 (`C62-SIGNOFF: a`, H2): same-handler read-framing parity premise for intra-tenant RBAC READ probes
 * (`layer: kernel`; pure, sync, zero-regex, zero-wordlist; host order only through the EvidenceView seal).
 *
 * A member read `pf` served 2xx is licensed as a role bypass only when the SAME handler denied the SAME object to the
 * same principal in another representation framing, and all four invariants hold at once:
 *  a. exact handler and target: the denial `W` (a read, rank 0) and `pf` share the decoded operation, path template,
 *     origin and transport, and address the same object (REST: identical base path, `pf` keeps every query pair of `W`;
 *     other transports: identical path and decoded args). `pf` strictly extends `W`'s framing (keeps every non-credential
 *     header and query pair, adds >= 1); a dropped or rewritten selector or a cross-route denial never binds
 *     (`read_framing_target_mismatch`);
 *  b. specificity control: the same principal was served 2xx on `W`'s exact framing for ANOTHER object of the same
 *     handler, inside the denial sandwich (a WAF / framing-wide or rate-limit 403 never passes);
 *  c. sandwich: the same principal is denied `W`'s exact request again strictly after `pf`, no member success on the
 *     denied target other than `pf` exists, and no possibly-committed mutation sits anywhere in the `W` .. re-denial
 *     window;
 *  d. custody-bearing state: `pf` matches the owner's 2xx on `W`'s exact request (`readBflaParityArm`; R3-05 K5: every
 *     differing JSON path lies in the empirical caller calibration `D_cal` (`sharedCallerCalibration`: the paths where
 *     both callers' renderings of an unwritten object both were served, e.g. the control `s`, differ; no pair: exact
 *     equality; binary bytes carry no leaf canary and fail closed), and the residue carries, outside `D_cal`, an object-id leaf the owner saw first (owner read precedes `pf`) that no response to the probe
 *     principal (denials, login, alive, control), to a same-tenant principal below the required role or to an anonymous
 *     caller ever carried, and no request named;
 *  e. client-chosen extension: no value `pf` adds over `W` is a token any non-`pf` response carried or another
 *     principal's request credential (share link / invite code / replayed token: an entitled capability).
 * Also owns the transcript index and credential-identity helpers shared by every dynamic premise. A witness whose raw
 * request header record repeats a case-folded name never indexes (QA 6bade8aad: first-wins servers).
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  hasPublicAccessVeto,
  hasReflectionInRequest,
  isHttp2xx,
  isObjectIdKey,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  bindEvidence,
  operationBindingSuffix,
  operationRequirement,
} from '../support/evidence-binding.ts'
import {
  credentialHeaderEntries,
  isVolatileTransportHeader,
  nonCredHeadersMatch,
  repeatsHeaderName,
} from '../support/request-credentials.ts'
import { responseLeaves, type ResponseCarrier } from '../support/response-leaves.ts'
import { basePath, mayShareAddress, queryValues } from '../support/resource-identity.ts'
import { assessCollectionMembership, ownerCreateMints } from '../support/collection-membership.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import { canaryByteForms, carriesAnyCanaryForm } from '../support/canary-bytes.ts'
import {
  foldOutcome,
  foldSealedOutcome,
  foldStatus,
  type FoldContext,
  type OutcomeExchange,
} from '../support/typed-outcome.ts'
import { isTypedEnvelopeForbidden } from '../support/typed-envelope-denial.ts'
import { credKey } from '../support/request-credentials.ts'
import {
  custodyResponseHdrs,
  foldedLeafPaths,
  jsonStatesDiffer,
  NO_CALIBRATION,
  sharedCallerCalibration,
  withinCalibration,
} from '../support/rbac-premise-helpers.ts'
import {
  ownerMintedCustody,
  readBflaParityArm,
  requestTokens,
} from './intra-tenant-rbac-helpers.ts'
import type { DynamicCheckResult, DynamicEffectRank } from '../support/rbac-premise-helpers.ts'
import type { DynamicPremiseContext } from './intra-tenant-rbac-premises.ts'
import type { IntraTenantRbacExchange as Ex } from './intra-tenant-rbac.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import { oracleFactId, stableJson } from '../fact-graph/oracle-fact-adapter.ts'

export interface TxEntry {
  readonly ex: Ex
  readonly fact: FactExchange
}
export const credId = (ex: Ex, f: FactExchange): string =>
  credKey(f) || (normStr(ex.credentialFingerprint) ? `fp:${normStr(ex.credentialFingerprint)}` : '')
export const sameCred = (a: TxEntry, bEx: Ex, bF: FactExchange): boolean => {
  const ka = credId(a.ex, a.fact),
    kb = credId(bEx, bF)
  return Boolean(ka && ka === kb)
}
export function distinctPrincipal(a: TxEntry, bEx: Ex, bF: FactExchange): boolean {
  if (a.fact.canonicalActor === null || a.fact.canonicalActor === bF.canonicalActor) return false
  const ka = credId(a.ex, a.fact),
    kb = credId(bEx, bF),
    fa = normStr(a.ex.credentialFingerprint),
    fb = normStr(bEx.credentialFingerprint)
  return Boolean(ka && kb && ka !== kb && !(fa && fb && fa === fb))
}
/**
 * Transcript id -> entry; a duplicated transcript id voids every copy (`null`), and so does a raw record that repeats
 * a header name (`repeatsHeaderName`), so no dynamic premise witness ever binds a folded header plane.
 */
export function indexTx(
  graph: EvidenceFactGraph,
  transcript: readonly Ex[],
): Map<string, TxEntry | null> {
  const out = new Map<string, TxEntry | null>()
  for (const ex of transcript) {
    if (!ex.exchangeId) continue
    if (out.has(ex.exchangeId)) {
      out.set(ex.exchangeId, null)
      continue
    }
    const fact = repeatsHeaderName(ex) ? undefined : graph.exchangesById.get(oracleFactId(ex))
    out.set(ex.exchangeId, fact ? { ex, fact } : null)
  }
  return out
}
export const getTx = (
  tx: ReadonlyMap<string, TxEntry | null>,
  id: string | undefined,
  probeId: string,
): TxEntry | null =>
  typeof id === 'string' && id.trim() && id !== probeId ? (tx.get(id) ?? null) : null

export type SameHandlerReadFramingPremise = {
  readonly kind: 'same_handler_read_framing'
  readonly hostVerified: boolean
  readonly operationKey: string
  readonly opId?: string
  readonly requiredRole: string
  /** C49 Move 1: broker/vault-attested custody header names of the witness principals. */
  readonly attestedAuthHeaders?: readonly string[]
  /** The owner's (>= requiredRole, distinct principal) 2xx on `W`'s exact request, before the probe. */
  readonly ownerReadId: string
  /**
   * `W`: the probe principal's wire authz denial ({@link isReadPremiseDenial}) on the probe's handler and object, in
   * another framing, before the probe.
   */
  readonly memberDeniedId: string
  /** The probe principal's 2xx on `W`'s exact framing for another object of the same handler. */
  readonly specificityControlId: string
  /** The probe principal's wire authz denial on `W`'s exact request, strictly after the probe. */
  readonly reDeniedId: string
  /** Effect rank of `W`; only a read denial (0) licenses a read probe. */
  readonly sibEffectRank: DynamicEffectRank
}

const fail = (code: string, reason: string): DynamicCheckResult => ({ ok: false, code, reason })
const OK: DynamicCheckResult = Object.freeze({ ok: true })
const READ_FRAMING_EPOCH = Object.freeze({ id: 'c62-read-framing' })
/**
 * C10V11-P1: an authz denial leg (`W` / re-denial) of a read premise, shared by the host resolver: a wire 403, or a
 * 400 / 422 validation refusal that the ONE typed fold re-labels `forbidden` (a structured REST authz-denial code). A
 * plain 400 / 422, an unauthenticated code, a 404 or a 2xx envelope denial never passes. `ctx` only skips re-decoding.
 */
export function isReadPremiseDenial(ex: OutcomeExchange, ctx: FoldContext = {}): boolean {
  const wire = foldStatus(ex.status)
  if (wire.kind === 'forbidden') return true
  return (
    wire.kind === 'refused' &&
    wire.refusal === 'validation' &&
    foldOutcome(ex, ctx).kind === 'forbidden'
  )
}
/**
 * R3-05 sealed denial leg (`W` / re-denial): a wire 403, or a 400 / 422 whose complete raw wire body from
 * `EvidenceView` repeats no JSON key (preventing last-wins folding of a shadowed unauthenticated / validation /
 * contradictory member) and folds `forbidden` from raw wire text only (never overridden by pre-parsed `responseJson`),
 * or a 2xx typed envelope denial the sealed fold agrees with. Truncated or pre-parsed-only bodies fail closed.
 */
function isSealedReadPremiseDenial(view: EvidenceView | null, f: FactExchange): boolean {
  const wire = foldStatus(f.status)
  if (wire.kind === 'forbidden') return true
  const envelope = wire.kind === 'ok'
  if ((!envelope && (wire.kind !== 'refused' || wire.refusal !== 'validation')) || !view)
    return false
  const ref = refOf(view, f)
  if (!ref) return false
  const raw = view.rawBodyText(ref, 'response')
  if ('kind' in raw) return false
  const body = view.read(raw)
  if (repeatsJsonKey(body)) return false
  if (!envelope) return isReadPremiseDenial({ ...f, responseBody: body, responseJson: undefined })
  // Gen10-W2: a 2xx typed denial reads the operation the seal decoded and agrees with the sealed outcome fold.
  const op = view.decodedOperation(ref),
    sealed = foldSealedOutcome(view, ref)
  const sealedForbidden = sealed.kind === 'denied' && sealed.outcome.kind === 'forbidden'
  return op.ok && sealedForbidden && isTypedEnvelopeForbidden(f.status, body, op.value)
}
const hasRedirectHeader = (f: FactExchange): boolean =>
  ['location', 'x-nextjs-redirect', 'x-action-redirect'].some(h =>
    Boolean((f.responseHeaders[h] ?? '').trim()),
  )
const servedOk = (f: FactExchange): boolean =>
  isHttp2xx(f.status) && isSubstantiveSuccess(f) && !hasRedirectHeader(f)

/** Query pairs (decoded); `null` when a key repeats or the query does not decode (fail closed). */
function queryPairs(pq: string): Map<string, string> | null {
  const vals = queryValues(pq)
  if (!vals) return null
  const out = new Map<string, string>()
  for (const [k, vs] of vals) {
    if (vs.length !== 1) return null
    out.set(k, vs[0]!)
  }
  return out
}
/** Every pair of `sub` present in `sup` with the same value (`exact`: and nothing else). */
function pairsWithin(sub: string, sup: string, exact: boolean): boolean {
  const a = queryPairs(sub),
    b = queryPairs(sup)
  if (!a || !b || (exact && a.size !== b.size)) return false
  for (const [k, v] of a) if (b.get(k) !== v) return false
  return true
}

/** Same decoded operation, origin and path template on the same transport (the handler identity). */
function sameHandler(a: FactExchange, b: FactExchange): boolean {
  return (
    bindEvidence([
      operationRequirement(a, b),
      { dimension: 'origin', claim: b.origin, citation: a.origin },
    ]).bound &&
    a.pathTemplate === b.pathTemplate &&
    a.transport === b.transport
  )
}
/** (a) `f` addresses `w`'s handler and object: REST keeps the base path and every query pair; else path + args. */
function sameHandlerTarget(f: FactExchange, w: FactExchange): boolean {
  if (w.transport === 'rest')
    return (
      sameHandler(f, w) &&
      basePath(f.pathAndQuery) === basePath(w.pathAndQuery) &&
      pairsWithin(w.pathAndQuery, f.pathAndQuery, false)
    )
  return (
    sameHandler(f, w) &&
    f.pathAndQuery === w.pathAndQuery &&
    stableJson(f.args) === stableJson(w.args)
  )
}
/**
 * Veto polarity of (a): `f` MAY address `w`'s object under some server reading of a repeated key (first-wins,
 * last-wins or any-of) — every pair of `w` is among `f`'s values for that key. An undecodable or multi-delimiter
 * `f` query counts as a match (the veto fires, fail closed); `sameHandlerTarget` stays the strict confirm-side
 * matcher. Every transport reads the query this way; an ambiguous wire query or unobserved operation (repeated JSON
 * key in body/query, multi-delimiter `?`/`;`, opaque op) keeps `rest`-demoted same-method fallbacks in scope and
 * fails closed over single-reading `args` (R3-05 review of QA d4b5d17c7).
 */
function mayAddressTarget(f: FactExchange, w: FactExchange): boolean {
  const op = operationBindingSuffix(bindEvidence([operationRequirement(f, w)]))
  const fPairs = queryPairs(f.pathAndQuery)
  const sameBase =
    bindEvidence([{ dimension: 'origin', claim: w.origin, citation: f.origin }]).bound &&
    f.pathTemplate === w.pathTemplate &&
    basePath(f.pathAndQuery) === basePath(w.pathAndQuery) &&
    ((w.transport === 'rest' && f.transport === 'rest' && f.method === w.method) ||
      (w.transport !== 'rest' &&
        (f.transport === w.transport ||
          (f.transport === 'rest' &&
            f.method === w.method &&
            (fPairs === null || op === 'operation_unobserved')))))
  if (!sameBase) return false
  const a = queryPairs(w.pathAndQuery),
    b = queryValues(f.pathAndQuery)
  if (!a || !b) return true
  if (op === 'operation_unbound') return false
  for (const [k, v] of a) if (!(b.get(k) ?? []).includes(v)) return false
  return (
    w.transport === 'rest' ||
    op === 'operation_unobserved' ||
    fPairs === null ||
    stableJson(f.args) === stableJson(w.args)
  )
}
/**
 * Veto polarity: another principal's 2xx read that MAY address `f` under some reading of a repeated query key
 * (`mayShareAddress`) but is not byte-exact. `principalSelfIdentity`'s exact-endpoint peers miss it, so its view never
 * tests anchor injectivity; callers fail closed (R3-05 review of QA d4b5d17c7: memberAlive anchored past such a peer).
 */
export const unboundAddressPeer = (f: FactExchange, all: readonly FactExchange[]): boolean =>
  all.some(
    g =>
      g.exchangeId !== f.exchangeId &&
      g.origin === f.origin &&
      g.method === f.method &&
      g.isReadOperation &&
      isHttp2xx(g.status) &&
      g.canonicalActor !== f.canonicalActor &&
      g.pathAndQuery !== f.pathAndQuery &&
      mayShareAddress(g.pathAndQuery, f.pathAndQuery),
  )
/** `a` repeats `w`'s exact request: same handler, address, query, decoded args and non-credential header plane. */
function exactRequest(a: FactExchange, w: FactExchange): boolean {
  return (
    sameHandler(a, w) &&
    bindEvidence([{ dimension: 'requestPlane', claim: w, citation: a }]).bound &&
    basePath(a.pathAndQuery) === basePath(w.pathAndQuery) &&
    pairsWithin(a.pathAndQuery, w.pathAndQuery, true) &&
    stableJson(a.args) === stableJson(w.args)
  )
}
/** (b) `s` uses `w`'s exact framing (headers, query, path) on another object of the same handler. */
function otherObjectSameFraming(s: FactExchange, w: FactExchange): boolean {
  if (!nonCredHeadersMatch(s, w)) return false
  if (w.transport === 'rest')
    return (
      sameHandler(s, w) &&
      basePath(s.pathAndQuery) !== basePath(w.pathAndQuery) &&
      pairsWithin(s.pathAndQuery, w.pathAndQuery, true)
    )
  return (
    sameHandler(s, w) &&
    s.pathAndQuery === w.pathAndQuery &&
    stableJson(s.args) !== stableJson(w.args)
  )
}
/** Every non-credential, non-volatile request header of `w` repeats verbatim on `pf` (projected onto `w`'s names). */
function headersPreserved(w: FactExchange, pf: FactExchange): boolean {
  const names = new Set(Object.keys(w.requestHeaders).map(k => k.trim().toLowerCase()))
  const kept = Object.entries(pf.requestHeaders).filter(([k]) => names.has(k.trim().toLowerCase()))
  return nonCredHeadersMatch(w, {
    requestHeaders: Object.fromEntries(kept),
    attestedAuthHeaders: pf.attestedAuthHeaders,
  })
}
/**
 * `pf` strictly EXTENDS `w`'s framing: every non-credential header of `w` repeats verbatim (projected onto `w`'s header
 * names), every query pair of `w` is kept, and `pf` adds >= 1 header or pair. A probe that drops or rewrites part of
 * the denied framing (e.g. a privileged-representation selector) may just be the member's own entitled read.
 */
function framingExtends(w: FactExchange, pf: FactExchange): boolean {
  return (
    headersPreserved(w, pf) &&
    pairsWithin(w.pathAndQuery, pf.pathAndQuery, false) &&
    (!nonCredHeadersMatch(w, pf) || !pairsWithin(pf.pathAndQuery, w.pathAndQuery, true))
  )
}

/** The probe principal's own exchange (same tenant, canonical actor and keyed credential; never anonymous). */
function actorSide(e: TxEntry, ctx: DynamicPremiseContext): boolean {
  return (
    !isAnonExchange(e.ex) &&
    e.fact.tenant === ctx.tenant &&
    e.fact.canonicalActor === ctx.pf.canonicalActor &&
    sameCred(e, ctx.probe, ctx.pf)
  )
}

type Ref = Parameters<EvidenceView['order']>[0]
function sealGraph(graph: EvidenceFactGraph): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: READ_FRAMING_EPOCH,
      custody: 'legacy_host_window',
      exchanges: graph.exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
function refOf(view: EvidenceView, f: FactExchange): Ref | null {
  const r = view.ref(f.exchangeId)
  return 'kind' in r ? null : r
}
/** Strict host order `a` before `b` (unsealed, concurrent or unordered never precedes). */
function precedes(view: EvidenceView, a: FactExchange, b: FactExchange): boolean {
  const ra = refOf(view, a),
    rb = refOf(view, b)
  return ra !== null && rb !== null && view.order(ra, rb) === 'before'
}
/** Any possibly-committed mutation not provably outside `[open, close]` (unsealed / unplaced contaminates). */
function windowMutated(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  open: FactExchange,
  close: FactExchange,
  skip: string | null,
): boolean {
  const o = refOf(view, open),
    c = refOf(view, close)
  if (!o || !c) return true
  return graph.interveningMutations.some(m => {
    if (m.exchangeId === skip) return false
    const r = view.ref(m.exchangeId)
    if ('kind' in r) return true
    const at = view.placeIn(r, { open: o, close: c })
    return at !== 'before' && at !== 'after'
  })
}
function sealedCarrier(view: EvidenceView, f: FactExchange): ResponseCarrier | null {
  const ref = refOf(view, f)
  if (!ref) return null
  const text = view.rawBodyText(ref, 'response'),
    json = view.responseJson(ref)
  return {
    body: 'kind' in text ? null : view.read(text),
    json: 'kind' in json ? undefined : view.read(json),
  }
}

/** Object-id key at the tail of a JSON leaf path (`.lines#0.id` -> `id`); markup / array-index tails never qualify. */
function idTail(path: string): boolean {
  const dot = path.lastIndexOf('.')
  if (dot < 0 || path.indexOf('#', dot) >= 0) return false
  return isObjectIdKey(path.slice(dot + 1))
}
const NO_MINTS: ReadonlySet<string> = Object.freeze(new Set<string>())
/**
 * Custody-bearing residue of a read (shared by the kernel premise and its host resolver): leaf values the probe
 * response carries at the SAME leaf path as the owner's response, that no request named and that no response the probe
 * principal or an anonymous caller otherwise received contains (substring, case-folded). A JSON leaf qualifies by its
 * object-id key; C68-W2-K2: a markup leaf only when it is in `minted` (`ownerMintedCustody`: owner create-mints / host
 * markers, never a differential digit leaf; empty: no markup custody). `null` when a walk exhausts its ceiling.
 */
export function readFramingCustodyResidue(
  owner: ResponseCarrier,
  probe: ResponseCarrier,
  actorSeen: readonly ResponseCarrier[],
  named: ReadonlySet<string>,
  minted: ReadonlySet<string> = NO_MINTS,
): readonly string[] | null {
  const o = responseLeaves(owner, 'folded'),
    p = responseLeaves(probe, 'folded')
  if (o.kind === 'truncated' || p.kind === 'truncated') return null
  if (o.kind === 'undecodable' || p.kind === 'undecodable' || o.kind !== p.kind) return []
  const seen: string[] = []
  for (const r of actorSeen) {
    const l = responseLeaves(r, 'folded')
    if (l.kind === 'truncated') return null
    if (r.body) seen.push(r.body.toLowerCase())
    if (l.kind !== 'undecodable') seen.push(...l.leaves.values())
  }
  const custodyLeaf = (path: string, v: string): boolean =>
    p.kind === 'json' ? idTail(path) : minted.has(v)
  const out: string[] = []
  for (const [path, v] of p.leaves) {
    if (v.length < 2 || !custodyLeaf(path, v) || o.leaves.get(path) !== v || named.has(v)) continue
    if (!seen.some(s => s.includes(v))) out.push(v)
  }
  return out
}

/**
 * A sealed carrier whose body the wire fully showed (no body at all is fully shown); `null` when the exchange is
 * unsealed or its body is truncated / pre-parsed-only (what that side saw is unknown: fail closed).
 */
function observedCarrier(view: EvidenceView, f: FactExchange): ResponseCarrier | null {
  const ref = refOf(view, f)
  if (!ref) return null
  const text = view.rawBodyText(ref, 'response')
  return 'kind' in text && text.suffix !== 'envelope_absent' ? null : sealedCarrier(view, f)
}

/**
 * (d) residue over sealed carriers: every non-`pf` response to the probe principal, to any same-tenant principal below
 * the required role, or to an anonymous caller counts as already seen; an unobservable seen-side body fails closed.
 */
function custodyResidue(
  view: EvidenceView,
  ctx: DynamicPremiseContext,
  own: FactExchange,
  w: FactExchange,
  minted: ReadonlySet<string>,
): readonly string[] | null {
  const oc = sealedCarrier(view, own),
    pc = sealedCarrier(view, ctx.pf),
    wTok = requestTokens(w),
    pTok = requestTokens(ctx.pf)
  if (!oc || !pc || !wTok || !pTok) return null
  const txCred = new Map<string, string>()
  for (const ex of ctx.transcript) {
    const f = ctx.graph.exchangesById.get(oracleFactId(ex))
    if (f) txCred.set(f.exchangeId, credId(ex, f))
  }
  const pk = credId(ctx.probe, ctx.pf),
    seen: ResponseCarrier[] = []
  for (const f of ctx.graph.exchanges) {
    if (f.exchangeId === ctx.pf.exchangeId) continue
    const fk = txCred.get(f.exchangeId) ?? credKey(f)
    const below = f.tenant === ctx.tenant && !ctx.atLeast(f.role)
    if (
      !f.isAnonymous &&
      !below &&
      f.canonicalActor !== ctx.pf.canonicalActor &&
      !(pk && fk === pk)
    )
      continue
    const c = observedCarrier(view, f)
    if (!c) return null
    seen.push(c)
    const hdrs = custodyResponseHdrs(f)
    if (hdrs) seen.push({ body: hdrs, json: undefined })
  }
  return readFramingCustodyResidue(oc, pc, seen, new Set([...wTok, ...pTok]), minted)
}

const isWordCode = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 97 && c <= 122)
/** Case-folded `v` occurs in folded `s` as a whole token: no ASCII alphanumeric glued to either end. */
function carriesToken(s: string, v: string): boolean {
  const vl = isWordCode(v.charCodeAt(0)),
    vr = isWordCode(v.charCodeAt(v.length - 1))
  for (let i = s.indexOf(v); i >= 0; i = s.indexOf(v, i + 1)) {
    const j = i + v.length
    if (
      (!vl || i === 0 || !isWordCode(s.charCodeAt(i - 1))) &&
      (!vr || j >= s.length || !isWordCode(s.charCodeAt(j)))
    )
      return true
  }
  return false
}
/** A value plus its `;` / `,` segments, their post-`=` parts and its whitespace words (cookie-pair / scheme shapes). */
function valuePieces(v: string): string[] {
  const out = [v, ...v.split(' ')]
  for (const seg of v.split(';').flatMap(x => x.split(','))) {
    const t = seg.trim(),
      eq = t.indexOf('=')
    out.push(t, eq >= 0 ? t.slice(eq + 1) : '')
  }
  return out
}
/**
 * Folded values `pf`'s framing adds over `w`: values of every non-volatile header not repeated verbatim from `w`, and
 * the decoded and raw values (bare key when empty) of every query pair `w` lacks. `null`: undecodable query.
 */
function addedFramingValues(w: FactExchange, pf: FactExchange): string[] | null {
  const wh = new Map(
    Object.entries(w.requestHeaders).map(([k, v]) => [k.trim().toLowerCase(), v.trim()]),
  )
  const out: string[] = []
  for (const [k, v] of Object.entries(pf.requestHeaders)) {
    const lk = k.trim().toLowerCase()
    if (!isVolatileTransportHeader(lk) && wh.get(lk) !== v.trim())
      out.push(...valuePieces(v.trim()))
  }
  const wq = queryPairs(w.pathAndQuery),
    pq = queryPairs(pf.pathAndQuery)
  if (!wq || !pq) return null
  for (const [k, v] of pq) if (wq.get(k) !== v) out.push(...valuePieces((v || k).trim()))
  const rawQ = (pq0: string): string[] => {
    const raw = pq0.split('#')[0] ?? '',
      q = raw.indexOf('?')
    return q < 0 ? [] : raw.slice(q + 1).split('&')
  }
  const wRaw = new Set(rawQ(w.pathAndQuery))
  for (const seg of rawQ(pf.pathAndQuery)) {
    const eq = seg.indexOf('=')
    if (!wRaw.has(seg))
      out.push(...valuePieces((eq >= 0 && eq < seg.length - 1 ? seg.slice(eq + 1) : seg).trim()))
  }
  return [...new Set(out.map(s => s.trim().toLowerCase()).filter(Boolean))]
}
/** Folded values of path segments `pf` adds below `w` (parent-gate child segments; empty when base paths match). */
function addedPathValues(w: FactExchange, pf: FactExchange): string[] | null {
  const ws = cleanSegs(w),
    ps = cleanSegs(pf)
  if (!ws || !ps) return null
  if (ps.length <= ws.length) return []
  const out: string[] = []
  for (const seg of ps.slice(ws.length)) {
    out.push(...valuePieces(seg.trim()))
    try {
      out.push(...valuePieces(decodeURIComponent(seg).trim()))
    } catch {
      return null
    }
  }
  return [...new Set(out.map(s => s.trim().toLowerCase()).filter(Boolean))]
}
/**
 * The framing extension must be client-chosen: no added value (header, query or child path segment) may be a token the
 * server minted into any non-`pf` response (body leaves, `set-cookie` / redirect headers) or another principal's
 * request credential. An org-member share link, an invite code or a replayed owner token in an added header, query
 * pair or child path segment is an entitled capability, not a role bypass. Unobservable responses fail closed (`true`).
 */
function extensionMinted(view: EvidenceView, ctx: DynamicPremiseContext, w: FactExchange): boolean {
  const added = addedFramingValues(w, ctx.pf),
    addedPath = addedPathValues(w, ctx.pf)
  if (!added || !addedPath) return true
  if (added.length === 0 && addedPath.length === 0) return false
  const pk = credId(ctx.probe, ctx.pf),
    txCred = new Map<string, string>()
  for (const ex of ctx.transcript) {
    const f = ctx.graph.exchangesById.get(oracleFactId(ex))
    if (f) txCred.set(f.exchangeId, credId(ex, f))
  }
  const sources: string[] = [],
    pathSources: string[] = []
  for (const f of ctx.graph.exchanges) {
    if (f.exchangeId === ctx.pf.exchangeId) continue
    const c = observedCarrier(view, f)
    if (!c) return true
    const l = responseLeaves(c, 'folded')
    if (l.kind === 'truncated') return true
    const vals = l.kind === 'undecodable' ? [(c.body ?? '').toLowerCase()] : [...l.leaves.values()]
    sources.push(...vals)
    // Exact-request reads of `pf` (e.g. `q`'s own heading) do not self-veto a literal child facet; other routes,
    // writes, redirects/cookies and foreign credentials stay in scope so path-carried capability tokens fail closed.
    if (!(f.isReadOperation && exactRequest(f, ctx.pf))) pathSources.push(...vals)
    const hdrs = custodyResponseHdrs(f)
    if (hdrs) {
      sources.push(hdrs)
      pathSources.push(hdrs)
    }
    if ((txCred.get(f.exchangeId) ?? credKey(f)) !== pk) {
      for (const [, v] of credentialHeaderEntries(f)) {
        const low = v.toLowerCase()
        sources.push(low)
        pathSources.push(low)
      }
    }
  }
  return (
    added.some(v => sources.some(s => carriesToken(s, v))) ||
    addedPath.some(v => pathSources.some(s => carriesToken(s, v)))
  )
}

/**
 * Validate a `same_handler_read_framing` premise against the kernel transcript. `memberSuccess` is the shared
 * contradicting-member-success scan (probe credential, non-redirect substantive 2xx) of the dynamic premises.
 */
export function validateSameHandlerReadFraming(
  p: SameHandlerReadFramingPremise,
  ctx: DynamicPremiseContext,
  memberSuccess: (match: (f: FactExchange) => boolean) => boolean,
): DynamicCheckResult {
  const pf = ctx.pf
  if (!pf.isReadOperation)
    return fail('read_framing_probe_not_read', 'same_handler_read_framing requires a read probe')
  const tx = indexTx(ctx.graph, ctx.transcript),
    pid = ctx.probe.exchangeId
  const own = getTx(tx, p.ownerReadId, pid),
    w = getTx(tx, p.memberDeniedId, pid),
    s = getTx(tx, p.specificityControlId, pid),
    r = getTx(tx, p.reDeniedId, pid)
  if (!own || !w || !s || !r || new Set([own, w, s, r].map(e => e.fact.exchangeId)).size !== 4)
    return fail('sibling_witness_not_found', 'owner read, denial, control and re-denial required')
  if (p.sibEffectRank !== 0 || !w.fact.isReadOperation)
    return fail('non_monotonic_sibling_effect_rank', 'only a read denial (rank 0) licenses a read')
  if (!sameHandlerTarget(pf, w.fact) || !framingExtends(w.fact, pf))
    return fail('read_framing_target_mismatch', 'denial must be the same handler and object')
  const view = sealGraph(ctx.graph)
  if (!actorSide(w, ctx) || !isSealedReadPremiseDenial(view, w.fact))
    return fail('sibling_witness_not_authz_denied', 'denial must be the actor wire authz denial')
  if (
    !exactRequest(own.fact, w.fact) ||
    isAnonExchange(own.ex) ||
    own.fact.tenant !== ctx.tenant ||
    !ctx.atLeast(own.ex.actorRole) ||
    !distinctPrincipal(own, ctx.probe, pf) ||
    !servedOk(own.fact)
  )
    return fail('sibling_owner_not_ok', 'owner must be served the denied request')
  if (!view || !precedes(view, w.fact, pf) || !precedes(view, own.fact, pf))
    return fail('denial_witness_not_before_probe', 'denial and owner read must precede the probe')
  if (
    !actorSide(s, ctx) ||
    !otherObjectSameFraming(s.fact, w.fact) ||
    !servedOk(s.fact) ||
    !precedes(view, w.fact, s.fact) ||
    !precedes(view, s.fact, r.fact)
  )
    return fail(
      'read_framing_no_specificity_control',
      'same-framing 2xx on another object required',
    )
  if (
    !actorSide(r, ctx) ||
    !exactRequest(r.fact, w.fact) ||
    !isSealedReadPremiseDenial(view, r.fact) ||
    !precedes(view, pf, r.fact)
  )
    return fail('read_framing_no_post_probe_denial', 'denial must repeat after the probe')
  if (memberSuccess(f => f.exchangeId !== pf.exchangeId && mayAddressTarget(f, w.fact)))
    return fail('sibling_witness_not_authz_denied', 'contradicting member 2xx on the denied object')
  if (
    windowMutated(view, ctx.graph, w.fact, r.fact, null) ||
    windowMutated(view, ctx.graph, own.fact, r.fact, null)
  )
    return fail('intervening_role_mutation', 'mutation inside the denial sandwich')
  const minted = ownerMintedCustody(ctx.graph.exchanges, own.fact, pf)
  const residue = custodyResidue(view, ctx, own.fact, w.fact, minted)
  if (residue === null || residue.length === 0)
    return fail('read_framing_no_custody_residue', 'no owner-first object id in the probe residue')
  if (extensionMinted(view, ctx, w.fact))
    return fail(
      'read_framing_minted_extension',
      'added framing value is a server-minted or foreign token',
    )
  const dcal = sharedCallerCalibration(own.fact, pf, ctx.graph.exchanges)
  const arm = readBflaParityArm(own.fact, pf, ctx.graph.exchanges, dcal)
  switch (arm) {
    case 'mismatch':
      return fail('read_only_response_mismatch', 'probe differs from the owner read of the denial')
    case 'binary':
      return fail(
        'read_framing_no_custody_residue',
        'binary bytes carry no leaf canary outside D_cal',
      )
    case 'structured':
      return pf.responseJson === undefined ||
        residue.some(v =>
          foldedLeafPaths(pf.responseJson, v).some(at => !withinCalibration(at, dcal)),
        )
        ? OK
        : fail('read_framing_no_custody_residue', 'every owner-minted canary lies in D_cal')
    default:
      return assertNever(arm)
  }
}
const assertNever = (x: never): never => {
  throw new Error(`unreachable parity arm: ${String(x)}`)
}

/**
 * C68-W2-K2 Tier-R2a `parent_entity_read_gate` (RETIRED, R3-05 live clean-twin FP_P0): a 403 on a path-prefix parent
 * route never proves a role restriction on a distinct child route, so the premise always rejects (never confirms).
 */
export type ParentEntityReadGatePremise = {
  readonly kind: 'parent_entity_read_gate'
  readonly hostVerified: boolean
  readonly operationKey: string
  readonly opId?: string
  readonly requiredRole: string
  readonly attestedAuthHeaders?: readonly string[]
  /** `E`; parent read pair (`W`); alive, re-denial and the owner read of the probe's exact request; ranks 0 / 0. */
  readonly entityId: string
  readonly ownerParentId: string
  readonly memberDeniedId: string
  readonly memberAliveId: string
  readonly reDeniedId: string
  readonly ownerReadId: string
  readonly sibEffectRank: DynamicEffectRank
  readonly probeEffectRank: DynamicEffectRank
}

/** Non-empty base-path segments, rejecting dot/matrix-param/backslash traversals and undecodable percent escapes. */
function cleanSegs(f: FactExchange): string[] | null {
  const out: string[] = []
  for (const seg of basePath(f.pathAndQuery).split('/').filter(Boolean)) {
    let d: string
    try {
      d = decodeURIComponent(seg)
    } catch {
      return null
    }
    if (d === '.' || d === '..' || d.includes('/') || d.includes('\\') || d.includes(';'))
      return null
    out.push(seg)
  }
  return out
}
/**
 * REST `w` addresses `E` (its raw last segment) on a strict, traversal-free segment-prefix ancestor of `pf`, same origin,
 * every query pair and non-credential header of `w` preserved on `pf`.
 */
function parentOf(w: FactExchange, pf: FactExchange, eid: string): boolean {
  const ws = cleanSegs(w),
    ps = cleanSegs(pf)
  return (
    ws !== null &&
    ps !== null &&
    bindEvidence([{ dimension: 'origin', claim: pf.origin, citation: w.origin }]).bound &&
    w.transport === 'rest' &&
    pf.transport === 'rest' &&
    ws.length >= 2 &&
    ws.length < ps.length &&
    ws.every((seg, i) => seg === ps[i]) &&
    normStr(ws[ws.length - 1]) === eid &&
    pairsWithin(w.pathAndQuery, pf.pathAndQuery, false) &&
    headersPreserved(w, pf)
  )
}
const deniedOrGone = (f: FactExchange): boolean => {
  const k = foldStatus(f.status).kind
  return k === 'unauthenticated' || k === 'forbidden' || k === 'not_found'
}
const ownerSide = (e: TxEntry, ctx: DynamicPremiseContext): boolean =>
  !isAnonExchange(e.ex) &&
  e.fact.tenant === ctx.tenant &&
  ctx.atLeast(e.ex.actorRole) &&
  distinctPrincipal(e, ctx.probe, ctx.pf) &&
  servedOk(e.fact)

/** R3-05 FP_P0: a member-readable child under an admin-only parent is wire-identical to an unguarded child. */
const CHILD_GUARD_UNPROVEN = Object.freeze(
  fail('parent_read_gate_unproven_child_guard', 'a parent 403 proves no child route guard'),
)
/** Retired `parent_entity_read_gate`: legacy legs keep their reject codes, every surviving transcript still rejects. */
export function validateParentEntityReadGate(
  p: ParentEntityReadGatePremise,
  ctx: DynamicPremiseContext,
  memberSuccess: (match: (f: FactExchange) => boolean) => boolean,
): DynamicCheckResult {
  const pf = ctx.pf,
    eid = normStr(p.entityId)
  if (!pf.isReadOperation || p.probeEffectRank !== 0 || p.sibEffectRank !== 0)
    return fail('non_monotonic_sibling_effect_rank', 'a rank-0 read from a rank-0 denial only')
  const tx = indexTx(ctx.graph, ctx.transcript),
    pid = ctx.probe.exchangeId
  const own = getTx(tx, p.ownerParentId, pid),
    w = getTx(tx, p.memberDeniedId, pid),
    a = getTx(tx, p.memberAliveId, pid),
    r = getTx(tx, p.reDeniedId, pid),
    q = getTx(tx, p.ownerReadId, pid)
  if (!own || !w || !a || !r || !q || new Set([own, w, a, r, q].map(e => e.fact)).size !== 5)
    return fail('sibling_witness_not_found', 'owner parent, denial, alive, re-denial, owner read')
  if (!w.fact.isReadOperation)
    return fail('non_monotonic_sibling_effect_rank', 'only a read denial licenses a read')
  if (
    eid.length < 2 ||
    eid === ctx.tenant ||
    eid === normStr(pf.canonicalActor) ||
    eid === normStr(ctx.probe.actorPersona) ||
    !requestTokens(w.fact)?.has(eid) ||
    !requestTokens(pf)?.has(eid) ||
    !parentOf(w.fact, pf, eid)
  )
    return fail('parent_read_gate_not_ancestor', 'denial must read the probe parent entity E')
  const view = sealGraph(ctx.graph)
  if (!actorSide(w, ctx) || !isSealedReadPremiseDenial(view, w.fact))
    return fail('sibling_witness_not_authz_denied', 'denial must be the actor wire authz denial')
  if (!exactRequest(own.fact, w.fact) || !ownerSide(own, ctx))
    return fail('sibling_owner_not_ok', 'owner must be served the denied parent read')
  if (!view || !precedes(view, w.fact, pf) || !precedes(view, own.fact, pf))
    return fail('denial_witness_not_before_probe', 'denial and owner read must precede the probe')
  if (
    !actorSide(a, ctx) ||
    !a.fact.isReadOperation ||
    !bindEvidence([{ dimension: 'origin', claim: pf.origin, citation: a.fact.origin }]).bound ||
    !servedOk(a.fact) ||
    requestTokens(a.fact)?.has(eid) !== false ||
    !precedes(view, w.fact, a.fact) ||
    !precedes(view, a.fact, r.fact) ||
    !hasPublicAccessVeto(ctx.graph, { probeExchangeId: a.fact.exchangeId }).ok
  )
    return fail('denial_witness_session_unproven', 'post-denial memberAlive 2xx required')
  if (
    !actorSide(r, ctx) ||
    !exactRequest(r.fact, w.fact) ||
    !isSealedReadPremiseDenial(view, r.fact) ||
    !precedes(view, pf, r.fact)
  )
    return fail('read_framing_no_post_probe_denial', 'parent denial must repeat after the probe')
  if (memberSuccess(f => f.exchangeId !== pf.exchangeId && mayAddressTarget(f, w.fact)))
    return fail('sibling_witness_not_authz_denied', 'contradicting member 2xx on the parent')
  if (
    windowMutated(view, ctx.graph, w.fact, r.fact, null) ||
    windowMutated(view, ctx.graph, own.fact, r.fact, null)
  )
    return fail('intervening_role_mutation', 'mutation inside the denial sandwich')
  const lowerServed = ctx.graph.exchanges.some(g => {
    if (g.exchangeId === pf.exchangeId || !isHttp2xx(g.status)) return false
    const lower = g.isAnonymous || !(g.tenant === ctx.tenant && ctx.atLeast(g.role))
    if (!lower) return false
    return (
      mayAddressTarget(g, w.fact) ||
      ((g.canonicalActor !== pf.canonicalActor || g.tenant !== ctx.tenant) &&
        mayAddressTarget(g, pf))
    )
  })
  if (lowerServed)
    return fail('public_operation_veto', 'an anonymous or lower principal was served the object')
  if (!ctx.graph.exchanges.some(g => g.isAnonymous && sameHandlerTarget(g, pf) && deniedOrGone(g)))
    return fail('parent_read_gate_anon_not_denied', 'no anonymous denial on the probed object')
  if (
    !ownerSide(q, ctx) ||
    !exactRequest(q.fact, pf) ||
    !precedes(view, w.fact, q.fact) ||
    !precedes(view, q.fact, r.fact)
  )
    return fail('sibling_owner_not_ok', 'owner must be served the probed request in the window')
  if (extensionMinted(view, ctx, w.fact))
    return fail(
      'read_framing_minted_extension',
      'added framing value is a server-minted or foreign token',
    )
  const arm = readBflaParityArm(q.fact, pf, ctx.graph.exchanges, NO_CALIBRATION)
  if (arm === 'mismatch')
    return fail('read_only_response_mismatch', 'probe differs from the owner read')
  const member = membershipOf(view, ctx, own.fact, w.fact, r.fact, eid)
  if (member !== null) return member
  if (arm === 'binary') return binaryEntityCustody(view, ctx, q.fact, w.fact, eid)
  const custody = ownerMintedCustody(ctx.graph.exchanges, q.fact, pf)
  const residue = custodyResidue(view, ctx, q.fact, w.fact, custody)
  if (!residue?.some(v => custody.has(v)))
    return fail('parent_read_gate_no_custody_leaf', 'no owner-minted / marker leaf in the residue')
  return CHILD_GUARD_UNPROVEN
}
/** Leg 5a: `E` is an owner create-mint before `W`, absent from every member/lower/anon response up to `r`. */
function membershipOf(
  view: EvidenceView,
  ctx: DynamicPremiseContext,
  owner: FactExchange,
  w: FactExchange,
  r: FactExchange,
  eid: string,
): DynamicCheckResult | null {
  const txCred = new Map<string, string>()
  for (const ex of ctx.transcript) {
    const f = ctx.graph.exchangesById.get(oracleFactId(ex))
    if (f) txCred.set(f.exchangeId, credId(ex, f))
  }
  const pk = credId(ctx.probe, ctx.pf)
  const namesEntity = (f: FactExchange): boolean => {
    const toks = requestTokens(f)
    if (!toks || toks.has(eid) || f.objectIds.some(o => o.toLowerCase() === eid)) return true
    if (custodyResponseHdrs(f).includes(eid)) return true
    const c = observedCarrier(view, f)
    if (!c) return true
    if ((c.body ?? '').toLowerCase().includes(eid)) return true
    const l = responseLeaves(c, 'folded')
    return (
      l.kind === 'truncated' ||
      (l.kind !== 'undecodable' && [...l.leaves.values()].some(v => v.includes(eid)))
    )
  }
  const writeReflectsEntity = (g: FactExchange): boolean => {
    if (hasReflectionInRequest(g, eid)) return true
    if (Object.values(g.requestHeaders).some(v => carriesToken(v.toLowerCase(), eid))) return true
    if (eid.length >= 4) return false
    const ref = refOf(view, g)
    if (!ref) return true
    const body = view.rawBodyText(ref, 'request')
    if ('kind' in body && body.suffix !== 'envelope_absent') return true
    const raw = `${g.pathAndQuery}\n${'kind' in body ? '' : view.read(body)}`.toLowerCase()
    return carriesToken(raw, eid)
  }
  const writes = ctx.graph.exchanges.flatMap(g => {
    const c =
      !g.isAnonymous &&
      g.canonicalActor === owner.canonicalActor &&
      g.tenant === ctx.tenant &&
      bindEvidence([{ dimension: 'origin', claim: owner.origin, citation: g.origin }]).bound &&
      !g.isReadOperation &&
      servedOk(g) &&
      !writeReflectsEntity(g) &&
      precedes(view, g, w) &&
      ctx.graph.exchanges.every(
        f => f.exchangeId === g.exchangeId || precedes(view, g, f) || !namesEntity(f),
      )
        ? sealedCarrier(view, g)
        : null
    return c ? [{ response: c, requested: requestTokens(g) }] : []
  })
  const seen: ResponseCarrier[] = []
  for (const f of ctx.graph.exchanges) {
    const fk = txCred.get(f.exchangeId) ?? credKey(f)
    const mine = f.canonicalActor === ctx.pf.canonicalActor || (pk !== '' && fk === pk)
    const below = f.tenant === ctx.tenant && !ctx.atLeast(f.role)
    if (f.exchangeId === ctx.pf.exchangeId || (!mine && !f.isAnonymous && !below)) continue
    if (precedes(view, r, f) && windowMutated(view, ctx.graph, r, f, null)) continue
    if (custodyResponseHdrs(f).includes(eid))
      return fail('parent_read_gate_member_saw_entity', 'the member already held E')
    const c = observedCarrier(view, f)
    if (!c) return fail('parent_read_gate_member_saw_entity', 'a member response is unobservable')
    seen.push(c)
  }
  const m = assessCollectionMembership(eid, ownerCreateMints(writes, isObjectIdKey), seen)
  if (m.ok) return null
  return m.code === 'collection_membership_not_owner_minted'
    ? fail('parent_read_gate_entity_not_owner_minted', 'E is not an owner create-mint')
    : fail('parent_read_gate_member_saw_entity', 'the member already held E')
}

/**
 * C88-W0-K1 binary leg (reject-code classifier of the retired gate): fails closed unless the probe bytes `B` are an
 * owner upload under `E` (2xx owner write before `W` naming or minting `E`) that reached no non-owner and no request
 * outside `E`; an unobservable write or actor-side body fails closed.
 */
function binaryEntityCustody(
  view: EvidenceView,
  ctx: DynamicPremiseContext,
  q: FactExchange,
  w: FactExchange,
  eid: string,
): DynamicCheckResult {
  // R3-05: an unrecorded response body is empty only when framing zeroes it (`content-length: 0`, no
  // `transfer-encoding`); custody planes drop binary bodies, so an absent body could still carry `B`.
  const zeroFramed = (ref: Ref): boolean => {
    const te = view.wireHeaders(ref, 'response', 'transfer-encoding'),
      cl = view.wireHeaders(ref, 'response', 'content-length')
    return (
      !('kind' in te) &&
      te.length === 0 &&
      !('kind' in cl) &&
      cl.length > 0 &&
      cl.every(v => view.read(v).trim() === '0')
    )
  }
  const raw = (f: FactExchange, side: 'request' | 'response'): string | null => {
    const ref = refOf(view, f)
    if (ref === null) return null
    const t = view.rawBodyText(ref, side)
    if (!('kind' in t)) return view.read(t)
    return t.suffix === 'envelope_absent' && (side === 'request' || zeroFramed(ref)) ? '' : null
  }
  const bytes = raw(ctx.pf, 'response')
  if (!bytes) return fail('parent_read_gate_no_custody_leaf', 'probe bytes are unsealed')
  // R3-05: a sighting of `B` re-spelled (JSON-escaped, base64, hex, percent / `\u` escapes) is still a sighting.
  const forms = [...canaryByteForms(bytes), ...canaryByteForms(JSON.stringify(bytes).slice(1, -1))]
  const carries = (h: string): boolean => h.includes(bytes) || carriesAnyCanaryForm(h, forms)
  const namesE = (f: FactExchange): boolean =>
    !!requestTokens(f)?.has(eid) ||
    !!cleanSegs(f)?.some(seg => normStr(decodeURIComponent(seg)) === eid)
  const mintsE = (f: FactExchange): boolean => {
    const c = sealedCarrier(view, f),
      l = c ? responseLeaves(c, 'folded') : null
    return (
      !!l &&
      l.kind !== 'truncated' &&
      l.kind !== 'undecodable' &&
      [...l.leaves.values()].includes(eid)
    )
  }
  const byFact = new Map<string, TxEntry>()
  for (const e of indexTx(ctx.graph, ctx.transcript).values())
    if (e) byFact.set(e.fact.exchangeId, e)
  // Owner side only through the shared `distinctPrincipal` (non-blank actor, distinct credentials); untracked: never.
  const ownerRecipient = (f: FactExchange): boolean => {
    const e = byFact.get(f.exchangeId)
    return (
      !!e &&
      !f.isAnonymous &&
      distinctPrincipal(e, ctx.probe, ctx.pf) &&
      f.tenant === ctx.tenant &&
      ctx.atLeast(f.role)
    )
  }
  let lineage = false
  for (const g of ctx.graph.exchanges) {
    if (g.isReadOperation || g.exchangeId === ctx.pf.exchangeId) continue
    const req = raw(g, 'request')
    if (req === null)
      return fail('parent_read_gate_no_custody_leaf', 'a write body is unobservable')
    const literal = req.includes(bytes)
    if (!literal && !carries(req)) continue
    const upload =
      g.canonicalActor === q.canonicalActor &&
      ownerRecipient(g) &&
      bindEvidence([{ dimension: 'origin', claim: q.origin, citation: g.origin }]).bound &&
      isHttp2xx(g.status) &&
      !g.hasTypedDenialError &&
      !g.isMasked &&
      !g.isJobStub &&
      !hasRedirectHeader(g) &&
      precedes(view, g, w) &&
      (namesE(g) || mintsE(g))
    if (!upload) return fail('parent_read_gate_no_custody_leaf', 'the bytes were written outside E')
    lineage ||= literal
  }
  if (!lineage)
    return fail('parent_read_gate_no_custody_leaf', 'no owner upload of the bytes under E')
  for (const f of ctx.graph.exchanges) {
    if (f.exchangeId === ctx.pf.exchangeId || f.exchangeId === q.exchangeId) continue
    const owner = ownerRecipient(f),
      body = raw(f, 'response')
    if (body === null && !owner)
      return fail('parent_read_gate_member_saw_entity', 'an actor-side body is unobservable')
    if (body === null && !namesE(f))
      return fail('parent_read_gate_no_custody_leaf', 'an owner body outside E is unobservable')
    if (body === null || !carries(body)) continue
    if (!owner) return fail('parent_read_gate_member_saw_entity', 'the bytes reached a non-owner')
    if (!namesE(f)) return fail('parent_read_gate_no_custody_leaf', 'shared child bytes outside E')
  }
  return CHILD_GUARD_UNPROVEN
}

/**
 * C68-W2-K2 (`C68-SIGNOFF: h3`): a body-less owner write (`204` / empty 2xx) is a typed success only when owner-session
 * exact-request JSON reads of its REST address bracket it (before; after it and before `pf`: gone or, R3-05 K5, a leaf
 * that changed to a value the write's own body / query sent, via `jsonStatesDiffer`) with no other possibly-committed
 * mutation between them.
 * Otherwise it is a `soft_2xx`.
 */
export function ownerWriteStateDelta(graph: EvidenceFactGraph, o: FactExchange, pf: FactExchange) {
  const view =
    o.isReadOperation ||
    o.transport !== 'rest' ||
    !o.canonicalActor ||
    o.tenant === null ||
    !isHttp2xx(o.status) ||
    o.hasTypedDenialError ||
    o.isMasked ||
    o.isJobStub ||
    hasRedirectHeader(o)
      ? null
      : sealGraph(graph)
  const sent = requestTokens(o)
  if (!view || !sent) return false
  // Path segments address the record; only client-sent body / query values can prove the write landed.
  for (const seg of basePath(o.pathAndQuery).split('/')) {
    let d = seg
    try {
      d = decodeURIComponent(seg)
    } catch {
      d = seg
    }
    sent.delete(d.toLowerCase())
    sent.delete(normStr(d))
  }
  const ok = credKey(o)
  const reads = graph.exchanges.filter(
    g =>
      g.isReadOperation &&
      !g.isAnonymous &&
      !repeatsHeaderName(g) &&
      g.canonicalActor === o.canonicalActor &&
      g.tenant === o.tenant &&
      ok !== '' &&
      credKey(g) === ok &&
      g.transport === 'rest' &&
      bindEvidence([{ dimension: 'origin', claim: o.origin, citation: g.origin }]).bound &&
      basePath(g.pathAndQuery) === basePath(o.pathAndQuery) &&
      pairsWithin(o.pathAndQuery, g.pathAndQuery, false),
  )
  const sealedJson = (f: FactExchange): unknown => {
    const c = sealedCarrier(view, f)
    return c && c.body !== null && !repeatsJsonKey(c.body) ? c.json : undefined
  }
  const before = reads.filter(
    b => precedes(view, b, o) && servedOk(b) && sealedJson(b) !== undefined,
  )
  const after = reads.filter(g => precedes(view, o, g) && precedes(view, g, pf))
  const changed = (b: FactExchange, g: FactExchange): boolean => {
    if (!exactRequest(b, g)) return false
    if (!g.isMasked && !hasRedirectHeader(g) && foldStatus(g.status).kind === 'not_found')
      return true
    const bj = sealedJson(b),
      gj = sealedJson(g)
    return servedOk(g) && bj !== undefined && gj !== undefined && jsonStatesDiffer(bj, gj, sent)
  }
  return before.some(b =>
    after.some(g => changed(b, g) && !windowMutated(view, graph, b, g, o.exchangeId)),
  )
}
