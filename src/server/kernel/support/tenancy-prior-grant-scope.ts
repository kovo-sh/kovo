import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { mutationMayHaveCommitted, selectorValues } from '../fact-graph/builder.ts'
import { isHttp2xx, servedRecord } from '../fact-graph/predicates.ts'
import { isTransportResponseHeaderKey } from '../fact-graph/transport-response-headers.ts'
import { parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import { MAX_WIRE_BODY_CHARS, wireHeaderValues } from '../wire-leaves.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { sealFactCustodyView, type FactCustodyView } from './scoped-capability-lattice.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  isHostFreshTenantAttestation,
  type ProvenanceExchange,
} from './tenancy-grant-provenance.ts'
import { nonRestSiblingGrant, type NonRestGrantCtx } from './tenancy-prior-grant-nonrest.ts'
import { evaluateObligationTree } from '../primitives/index.ts'
import { citationOf } from './kernel-citations.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  foldStatus,
  outcomeIsClientRejection,
  outcomeIsOk,
  outcomeIsRedirect,
} from './typed-outcome.ts'
import * as TV from './share-grant-visibility.ts'
import { isPriorRoundSetupGrant } from './round-setup-grant.ts'
import { scopeGrantAblated } from './grant-ablation-witness.ts'
import {
  type OracleExchangeLike,
  oracleFactId,
  safeSerialize,
  stableJson,
} from '../fact-graph/oracle-fact-adapter.ts'
import { boundedContains } from './bounded-contains.ts'
import {
  addLeaves,
  aliasesId,
  allDigits,
  antiForgeryEchoes,
  bodyBoundSibling,
  CANON_SEG_RE,
  coLinked,
  coLinkedWithHeads,
  custody,
  grantLeaves,
  hasEnabledFlag,
  headerTokens,
  headLinked,
  idSeg,
  idValue,
  inRunGrantPlane,
  inRunMintedCanaries,
  isFlatObject,
  keySegments,
  keysOf,
  type Leaves,
  linked,
  mailbox,
  opaqueRequest,
  pageHandles,
  pairsPublic,
  percentDecode,
  proberOwnOf,
  proofPool,
  queryRecordOf,
  relation,
  requestJsonOf,
  requestLeaves,
  rosterAttests,
  SCOPE_BEFORE,
  SCOPE_EPOCH,
  scopeCtx,
  type ScopeCtx,
  type ScopeCustody,
  type ScopeInput,
  seatsProber,
  segsOf,
  sequenced,
  type Side,
  sideOf,
} from './tenancy-grant-scope-helpers.ts'
import { inertOutsideHop, ownTenantContainerGrant } from './tenancy-own-tenant-grant.ts'
import { scopeBareGet } from './bare-object-action-get.ts'
import { isRefusedExchange } from './canonical-refusal.ts'
import * as TPR from './tenancy-third-party-reach.ts'
import {
  handsNoCredential,
  onForeignFork,
  opaqueRun,
  proofObjectRuns,
  roundPresentsNothing,
} from './tenancy-foreign-fork.ts'
import { innermostCanaryObjectId, responseLeaf } from './canary-object-custody.ts'
import { stripErrorSubtrees } from './tenancy-response-leaf-primitives.ts'
import { capabilityTokensLenient } from './wire-capability-tokens.ts'
import { isWireIdentityValue } from './wire-identity-floor.ts'
import {
  ambiguousTarget,
  isMethodOverridden,
  isOpenGrantSegment,
  objectHasPublicAudience,
  sameConcreteTarget,
} from './tenancy-visibility-helpers.ts'
import { isAnonExchange, isNamedTenant, normStr, PUBLIC_TENANTS } from './tenant-identity.ts'
const factOf = (x: OracleExchangeLike): FactExchange =>
  TV.buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!
function sealScope(exs: readonly OracleExchangeLike[]): ScopeCustody {
  const facts = new Map<OracleExchangeLike, FactExchange>()
  const prints = new Map<OracleExchangeLike, string>()
  const byId = new Map<string, string | null>()
  for (const x of exs) {
    if (facts.has(x)) continue
    const f = factOf(x),
      fp = stableJson(x)
    facts.set(x, f)
    prints.set(x, fp)
    if (!sequenced(x)) continue
    const prev = byId.get(f.exchangeId)
    // Two different exchanges under one fact key order nothing (neither is sealed): fail closed.
    byId.set(f.exchangeId, prev === undefined || prev === fp ? fp : null)
  }
  const fact = (x: OracleExchangeLike): FactExchange => facts.get(x) ?? factOf(x)
  const ordered = (x: OracleExchangeLike): boolean =>
    sequenced(x) && byId.get(fact(x).exchangeId) === (prints.get(x) ?? stableJson(x))
  const sealed = new Map<string, FactExchange>()
  for (const [x, f] of facts)
    if (ordered(x) && !sealed.has(f.exchangeId)) sealed.set(f.exchangeId, f)
  // C78-W1A: host order is the `Before` obligation on one legacy host-window view (a refused seal orders nothing).
  let order: EvidenceView | null = null
  try {
    const exchanges = [...sealed.values()]
    order = sealLiveEvidenceView({ kind: 'fact_exchanges', epoch: SCOPE_EPOCH, custody, exchanges })
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
  }
  // Each exchange's own wire is read through its own seal (order-free: a fabricated index seq is never compared). A
  // statusless fact seals as `0` (as C60 `sealFacts`): its absent response envelope shows only what it recorded.
  const views = new Map<OracleExchangeLike, FactCustodyView | null>()
  const own = (x: OracleExchangeLike): { v: FactCustodyView | null; f: FactExchange } => {
    const f = fact(x)
    if (!views.has(x)) views.set(x, sealFactCustodyView([{ ...f, status: f.status ?? 0 }]))
    return { v: views.get(x) ?? null, f }
  }
  return {
    fact,
    before: (a, b) =>
      order !== null &&
      ordered(a) &&
      ordered(b) &&
      evaluateObligationTree(SCOPE_BEFORE, order, {
        arms: { a: fact(a).exchangeId, b: fact(b).exchangeId },
        groups: {},
      }).ok,
    request: x => {
      const { v, f } = own(x)
      return v === null ? { kind: 'unobserved' } : v.requestPayload(f)
    },
    response: x => {
      const { v, f } = own(x)
      const b = f.status === null || v === null ? null : v.responsePayload(f)
      return b?.kind === 'wire' ? b.text : b?.kind === 'none' || b?.kind === 'lossy' ? '' : null
    },
    query: x => {
      const merged = parseQueryPairs(fact(x).pathAndQuery),
        wire = parseQueryPairs(x.path)
      if (merged.kind !== 'parsed' || merged.secondQuestionMark) return null
      if (wire.kind !== 'parsed' || wire.secondQuestionMark) return null
      // R3-05 review: H0b paths carry every wire occurrence of a repeated key beside a last-value record that the
      // merged target collapses; a wire pair the record overrides is a second reading (kept: repeated key, fail closed).
      const extra = wire.pairs.filter(
        ([k, v]) => !merged.pairs.some(([mk, mv]) => mk === k && mv === v),
      )
      return [...merged.pairs, ...extra]
    },
  }
}

const nonRest = (ctx: ScopeCtx): NonRestGrantCtx => ({
  probe: ctx.cv.fact(ctx.probe),
  probePathAddressed: ctx.probeSegs.some(idSeg),
  prober: ctx.prober,
  run: ctx.run,
  factOf: ctx.cv.fact,
  idValue,
  proofLinked: v => linked(ctx.proofSide, v),
  proberLinked: v => linked(ctx.proberSide, v),
  exchangeLinked: (x, v) => linked(sideOf([x], ctx.cv), v),
  pathCoLinked: (a, b) => coLinked(ctx.run, ctx.cv, a, b),
})
/**
 * Gate-2 #3a: did the prober side use grant `g`? A prober-like non-DELETE hop that landed (2xx / 3xx / status-less, not
 * denied / not found; any method: an emailed accept link is a plain GET answered by a redirect), or effective grant, whose
 * request (path, query, body, raw text) presents a handle `g`'s response minted (not echoed from `g`'s request / path),
 * or a prober-like effective grant with an opaque request or on `g`'s own container id. Run-wide and seq-free (a race may
 * reorder it); an opaque or too-deep `g` response fails closed (redeemed). */
function grantRedeemed(
  g: OracleExchangeLike,
  segs: readonly string[],
  r: ReadonlySet<string>,
  ctx: ScopeCtx,
): boolean {
  const minted: Leaves = { vals: new Set(), truncated: false }
  addLeaves(g.responseJson, minted)
  for (const h of Object.values(g.responseHeaders ?? {}))
    for (const t of h.split(/[/?&=#;,]/)) if (normStr(t)) minted.vals.add(normStr(t))
  // C60: a cut or unobservable sealed response is opaque (redeemed: fail closed). FIX-C10V17-P0-2: a complete plain
  // `text/html` body (a PRG redirect page) mints every id-character run instead; any other non-JSON text stays opaque.
  const text = ctx.cv.response(g)
  const page =
    text !== null &&
    text.trim() !== '' &&
    (g.responseJson === null || typeof g.responseJson !== 'object')
      ? pageHandles(g, text, ctx.cv)
      : []
  if (minted.truncated || text === null || page === null) return true
  const pageIds = page.filter(v => idValue(v) && !r.has(v) && !segs.includes(v))
  const handles = [
    ...[...minted.vals].filter(v => idValue(v) && !r.has(v) && !segs.includes(v)),
    ...pageIds,
  ]
  const containers = segs.filter(idSeg)
  return ctx.proberLike.some(x => {
    const f = ctx.cv.fact(x),
      grant = TV.isEffectiveGrant(f, x.isShareOrGrantMutation)
    // R3-05 review: same redeemer notion as the canary's handoff scan (a GET / redirect accept still redeems).
    const landed =
      (isMethodOverridden(f) || x.method.toUpperCase() !== 'DELETE') &&
      (x.status == null ||
        outcomeIsOk(foldStatus(Math.trunc(x.status))) ||
        outcomeIsRedirect(foldStatus(Math.trunc(x.status)))) &&
      !isRefusedExchange(f) // c60-4dbb02aa5b: a GraphQL partial-data redeem whose root committed landed
    if (!grant && !landed) return false
    const req = requestLeaves(x, ctx.cv),
      xs = segsOf(x.path),
      body = ctx.cv.request(x)
    if (grant && (req === null || containers.some(c => xs.includes(c)))) return true
    if (opaqueRequest(body)) return true
    const text = body.kind === 'wire' ? body.text.toLowerCase() : ''
    // C56-M2B: decoded operation arguments too (a tRPC GET `input` query carries the handle JSON-encoded).
    const args: Leaves = { vals: new Set(), truncated: false }
    addLeaves(f.args, args)
    const originNorm = normStr(g.origin)
    const headPageIds = pageIds.filter(
      h => !(originNorm && boundedContains(originNorm, h)) && (!allDigits(h) || h.length >= 4),
    )
    const reqHeads =
      headPageIds.length > 0 ? headerTokens(nonContentTypeHeaders(f.requestHeaders)) : []
    if (headPageIds.length > 0 && (headerTokens(f.requestHeaders) === null || reqHeads === null))
      return true
    // FIX-C10V17-P0-2: a page run may be one piece of a longer handle (`+` / `/` / `.` joined): any bounded piece of
    // the raw / decoded request target, a request leaf or a non-content-type request header presents it.
    const target = [normStr(x.path), normStr(percentDecode(x.path))]
    return (
      handles.some(
        h =>
          xs.includes(h) ||
          (req !== null && req.has(h)) ||
          boundedContains(text, h) ||
          args.truncated ||
          args.vals.has(h),
      ) ||
      pageIds.some(
        h =>
          [...target, ...(req ?? [])].some(t => boundedContains(t, h)) ||
          [...args.vals].some(t => boundedContains(t, h)),
      ) ||
      headPageIds.some(h =>
        allDigits(h)
          ? reqHeads!.some(t => t === h || normStr(percentDecode(t)) === h)
          : reqHeads!.some(
              t => boundedContains(t, h) || boundedContains(normStr(percentDecode(t)), h),
            ),
      )
    )
  })
}
/** Copy of headers without `content-type` (avoids matching `<meta charset="utf-8">` against a request media type). */
function nonContentTypeHeaders(
  h: Readonly<Record<string, string>> | null | undefined,
): Readonly<Record<string, string>> {
  // `fromEntries` defines own keys, so a `__proto__` header stays one.
  return Object.fromEntries(Object.entries(h ?? {}).filter(([k]) => normStr(k) !== 'content-type'))
}
/** Gate-2 #3a: grant `g` names only witnessed non-prober mailboxes (plus own path ids) and was never redeemed. */
function addressedElsewhere(
  g: OracleExchangeLike,
  r: ReadonlySet<string> | null,
  segs: readonly string[],
  ctx: ScopeCtx,
): boolean {
  if (r === null || !ctx.proberForeign) return false
  const query = queryRecordOf(g, ctx.cv)
  const req = requestJsonOf(g, ctx.cv)
  if (query === null || req === null || hasEnabledFlag(req.json) || hasEnabledFlag(query))
    return false
  if (req.form?.some(([, v]) => hasEnabledFlag(v))) return false
  const boxes = [...r].filter(mailbox)
  return (
    boxes.length > 0 &&
    !r.has(ctx.prober) &&
    !boxes.some(v => seatsProber(v, ctx)) &&
    [...r].every(v => !idValue(v) || boxes.includes(v) || segs.includes(v)) &&
    ctx.proberMailboxSeen() &&
    !grantRedeemed(g, segs, r, ctx)
  )
}

/** R305-GRANT-02: can effective owner grant `g` have authorized the proof's principal on the proof's resource? */
export function grantReachesProof(g: OracleExchangeLike, f: FactExchange, ctx: ScopeCtx): boolean {
  // C60: sealed request body and query. A request the seal cannot enumerate (opaque / over-ceiling / unobservable body,
  // undecodable or repeated query key, too deep) reads as public intent: never a plain revocation.
  const reqJson = requestJsonOf(g, ctx.cv),
    query = queryRecordOf(g, ctx.cv),
    r = grantLeaves(g, ctx.cv),
    ids = r === null ? [] : [...r].filter(idValue)
  // A form-body verb override (`_method`, like the query / header one) leaves the effective method unknown.
  const formOverride = reqJson?.form?.some(([k]) => normStr(k) === '_method') ?? false
  const method = isMethodOverridden(f) || formOverride ? null : f.method.toUpperCase()
  const publicIntent =
    r === null ||
    reqJson === null ||
    query === null ||
    objectHasPublicAudience(reqJson.json) ||
    objectHasPublicAudience(query) ||
    pairsPublic(reqJson.form ?? [])
  if (method === 'DELETE' && !publicIntent) return false
  const segs = segsOf(g.path)
  let j = -1
  segs.forEach((s, i) => {
    if (idSeg(s)) j = i
  })
  const openGrant = publicIntent || segs.some(isOpenGrantSegment) || isOpenGrantSegment(f.opId)
  /** The grant's recipient carries the prober: it seats the prober in the owner tenant, so it is never a mere sibling. */
  const proberSeat =
    r !== null &&
    ((ctx.prober.length > 0 && r.has(ctx.prober)) || ids.some(v => linked(ctx.proberSide, v)))
  /** Recipients are not a roster-attested, prober-unlinked owner-tenant member set (needs a foreign prober). */
  const recipientUnattested = (): boolean =>
    r === null || !ctx.proberForeign || proberSeat || !rosterAttests(g, r, ctx)
  // FIX-C10V17-P0-2: a witnessed anti-forgery echo addresses no recipient (addressed-elsewhere / entity update only).
  const echoes = r === null || !reqJson?.form ? new Set<string>() : antiForgeryEchoes(g, ctx),
    named = r === null ? null : new Set([...r].filter(v => !echoes.has(v)))
  if (!publicIntent && addressedElsewhere(g, named, segs, ctx)) return false
  if (j >= 0 && j < segs.length - 1) {
    const prefix = segs.slice(0, j + 1)
    if (relation(prefix, ctx.probeSegs) !== 'sibling') return true
    const differs = (s: string, i: number): boolean =>
      i < ctx.probeSegs.length && s !== ctx.probeSegs[i]
    // R3-05 review: a prober seat, or an opaque recipient on a sibling id the prober side carried, vetoes unlinked too.
    if (
      proberSeat ||
      (r === null && prefix.some((s, i) => differs(s, i) && linked(ctx.proberSide, s)))
    )
      return true
    const reaches = prefix.some(
      (s, i) =>
        differs(s, i) &&
        (linked(ctx.proofSide, s) || coLinked(ctx.run, ctx.cv, s, ctx.probeSegs[i]!)),
    )
    return reaches && (openGrant || ids.length === 0 || recipientUnattested())
  }
  if (j < 0 && r !== null && !publicIntent && bodyBoundSibling(segs, r, ids, ctx)) return false
  // C56-M2B: decoded-operation twin of the REST sibling scope (a non-REST path segment is a procedure, never an id).
  if (
    (j < 0 || f.transport !== 'rest') &&
    r !== null &&
    !openGrant &&
    !proberSeat &&
    nonRestSiblingGrant(g, f, r, ids, nonRest(ctx))
  )
    return grantRedeemed(g, segs, r, ctx)
  if (openGrant || !ctx.proberForeign || r === null) return true
  if (j === segs.length - 1 && j >= 0) {
    const nestedForm =
      reqJson?.form?.some(([k]) => {
        const p = keySegments(k)
        return p === null || p.segs.length > 2
      }) ?? false
    return (
      !(method === 'PUT' || method === 'PATCH') ||
      !isFlatObject(reqJson?.json) ||
      nestedForm ||
      [...named!].some(idValue) ||
      (ctx.prober.length > 0 && r.has(ctx.prober)) ||
      linked(ctx.proberSide, segs[j]!)
    )
  }
  return ids.length === 0 || recipientUnattested()
}
/** `ex` was issued by the probe's own actor persona or credential. */
function proberIssued(ex: OracleExchangeLike, probe: OracleExchangeLike): boolean {
  const fp = probe.credentialFingerprint ?? null
  return (
    normStr(ex.actorPersona) === normStr(probe.actorPersona) ||
    (fp !== null && ex.credentialFingerprint === fp)
  )
}
/** BH95 outcome of an outside grant: no veto, a veto, or a third-tenant veto naming its `thirdPartyReachOf` conjunct. */
type OutsideGrant =
  | { readonly kind: 'clear' }
  | { readonly kind: 'vetoes' }
  | { readonly kind: 'third_party'; readonly via: TPR.ThirdPartyReachVia }
/**
 * BH95: the one classifier for an effective grant recorded outside the proof window (pre-anchor pool or run-wide). An
 * owner-tenant non-prober grant vetoes only on the proof object (`sameObject`) or when `grantReachesProof`; a prober /
 * anonymous / third-tenant grant vetoes unless `inertOutsideHop` (UNBLOCK-BIG-4 A) / `thirdPartyReachOf`. */
function outsideGrantOf(
  ex: OracleExchangeLike,
  f: FactExchange,
  owner: string | null,
  probe: OracleExchangeLike,
  sameObject: boolean,
  ctx: () => ScopeCtx,
): OutsideGrant {
  if (!TV.isEffectiveGrant(f, ex.isShareOrGrantMutation)) return { kind: 'clear' }
  if (!sameObject && ownTenantContainerGrant(ex, ctx(), grantRedeemed, TV.isEffectiveGrant))
    return { kind: 'clear' }
  if (sameObject || proberIssued(ex, probe)) return { kind: 'vetoes' }
  if (inertOutsideHop(ex, f, ctx())) return { kind: 'clear' }
  if (normStr(ex.actorTenant) !== normStr(owner)) {
    const reach = TPR.thirdPartyReachOf(ex, f, ctx())
    return reach.kind === 'reaches' ? { kind: 'third_party', via: reach.via } : { kind: 'clear' }
  }
  return { kind: grantReachesProof(ex, f, ctx()) ? 'vetoes' : 'clear' }
}
/** `outsideGrantOf` vetoes (any arm). */
function outsideGrantVetoes(...a: Parameters<typeof outsideGrantOf>): boolean {
  return outsideGrantOf(...a).kind !== 'clear'
}

/**
 * W4-01: does proof-pool exchange `ex` (fact `f`) veto as an intervening share/grant through the window `end`? BH95 / C60:
 * sealed host event order (`ScopeCustody.before`) places it. A grant surely sent after `end` completed never vetoes; an
 * unsequenced / unsealed / anchor-straddling one always vetoes; one surely sent after the anchor completed vetoes unless
 * it is an attested leaf sibling grant (`inWindowLeafSiblingGrant`); a grant that surely completed before the anchor was
 * sent is a prior grant (`outsideGrantVetoes`; the pre-anchor pool is run context, never proof). */
export function windowGrantVetoes(
  // C10V4: no principal_b canary means no in-window exemption (fail closed: the grant vetoes).
  i: ScopeInput & { readonly victimCanary?: string },
  ex: OracleExchangeLike,
  f: FactExchange,
  w: { readonly anchor: OracleExchangeLike; readonly end: OracleExchangeLike },
  owner: string,
  sameObject: boolean,
): boolean {
  // EP-PROBE-ISO P0-3 (also run-wide): an undeclared bare `GET` action on the proof route vetoes (fail closed).
  const bare = scopeBareGet(i, ex, f, owner, sealScope)
  if (!bare && !TV.isEffectiveGrant(f, ex.isShareOrGrantMutation)) return false
  // C60: host order through one sealed view (unsequenced / straddling / mixed-stamp arms are never `before`).
  const pool = proofPool(i),
    cv = sealScope([ex, w.end, w.anchor, ...pool, ...(i.priorRunGrants ?? [])])
  if (cv.before(w.end, ex)) return false
  // R3-05 review: the principal_b setup describes the proof object itself (parent / container links), so it stays proof.
  const pre = (x: OracleExchangeLike): boolean =>
    x !== i.victimSetupExchange && cv.before(x, w.anchor)
  const run = [...(i.priorRunGrants ?? []), ...pool.filter(pre)]
  // C10V4: an in-window grant leaves the proof side (it trivially carries its own object id); every copy stays proof.
  const ctx = () =>
    scopeCtx(
      cv,
      pool.filter(x => !pre(x) && x !== ex),
      run,
      owner,
      i.probeExchange,
    )
  if (foreignForkInert(ex, f, pool, ctx) || foreignForkUnpresented(i, ex, f, pool, ctx))
    return false
  if (bare) return true
  // S1-RK4: a strictly in-window inert grant-object read (`inertGrantObjectRead` only) by a non-prober re-scopes no one.
  const inWindow = cv.before(w.anchor, ex) && !sameObject && !proberIssued(ex, i.probeExchange)
  if (inWindow && TPR.inertGrantObjectRead(ex, f, ctx())) return false
  if (!cv.before(ex, w.anchor))
    return (
      (!cv.before(w.anchor, ex) ||
        !inWindowLeafSiblingGrant(ex, f, owner, sameObject, i.victimCanary ?? '', ctx(), {
          proof: pool.filter(x => !pre(x) && x !== ex),
        })) &&
      !scopeGrantAblated(i, cv, [...pool, ...run], TV.isEffectiveGrant, ex)
    )
  return outsideGrantVetoes(ex, f, owner, i.probeExchange, sameObject, ctx)
}
/**
 * C10V4-INWINDOW-GRANT-SCOPE: a grant sealed strictly inside the window (sent after the anchor completed) is exempt only
 * when the BH95 classifier clears it AND it is positively a REST grant on a same-template leaf sibling of the proof
 * object: path `<probe template up to the proof id with only that id swapped>/<sub>`, a foreign prober, a persona-
 * attributed owner-tenant issuer, an enumerable request with no public intent and no prober seat, a grant (path, query,
 * bodies) naming no probe id or alias of it, canonical raw segments, a sibling id unlinked to the proof / prober side and never co-carried with the proof id,
 * an unredeemed grant, and an owner-tenant 2xx safe read (pre-anchor / run-wide) attesting the sibling object. A
 * container / org / membership / collection / body-addressed / straddling / unsequenced grant keeps vetoing.
 */
function inWindowLeafSiblingGrant(
  g: OracleExchangeLike,
  f: FactExchange,
  owner: string,
  sameObject: boolean,
  victimCanary: string,
  ctx: ScopeCtx,
  w: { readonly proof: readonly OracleExchangeLike[] },
): boolean {
  const canary = normStr(victimCanary)
  if (sameObject || !canary || f.transport !== 'rest' || !ctx.proberForeign) return false
  if (!normStr(g.actorPersona) || outsideGrantVetoes(g, f, owner, ctx.probe, false, () => ctx))
    return false
  // R3-05 review: a dot segment or any non-canonical raw segment may route elsewhere once a server normalizes it.
  const raw = (g.path.split('?', 1)[0] ?? '').split('/').filter(Boolean)
  if (ambiguousTarget(g.path) || !raw.every(x => CANON_SEG_RE.test(x))) return false
  const segs = segsOf(g.path),
    ps = ctx.probeSegs,
    pj = ps.findLastIndex(idSeg)
  // R3-05 round 3: the proof id is the probe's last path segment with no query (a query-addressed object makes `pj` a
  // container), and the grant is exactly `<sibling>/<sub-collection>` (a deeper tail may route to a container).
  if (pj < 0 || pj !== ps.length - 1 || ctx.cv.query(ctx.probe)?.length !== 0) return false
  if (segs.length !== pj + 2 || segs.findLastIndex(idSeg) !== pj) return false
  const sib = segs[pj]!,
    proofId = ps[pj]!
  if (aliasesId(sib, proofId) || !idSeg(sib) || segs.slice(0, pj).some((s, k) => s !== ps[k]))
    return false
  const r = grantLeaves(g, ctx.cv),
    reqJson = requestJsonOf(g, ctx.cv),
    pairs = ctx.cv.query(g)
  if (r === null || reqJson === null || pairs === null) return false
  // Every lossless wire / form pair (repeated keys included) is read on its own: any public reading vetoes.
  const wirePairs = [...pairs, ...(reqJson.form ?? [])]
  if (objectHasPublicAudience(reqJson.json) || pairsPublic(wirePairs)) return false
  const seat = (v: string): boolean => idValue(v) && linked(ctx.proberSide, v)
  if ((ctx.prober.length > 0 && r.has(ctx.prober)) || [...r].some(seat)) return false
  // R3-05 review: no token the grant carries (path, query keys / values, body keys / leaves, response) aliases the proof id.
  const own = sideOf([g], ctx.cv),
    keys = keysOf(
      reqJson.json,
      wirePairs.map(([k]) => k),
    )
  if (own.leaves.truncated || keys === null || linked(own, proofId) || linked(own, canary))
    return false
  // R3-05 round 2: request header names / values and response header values are grant tokens too.
  const heads = [
    ...Object.entries(g.requestHeaders ?? {}).flat(),
    ...Object.values(g.responseHeaders ?? {}),
  ]
  const tokens = [...own.leaves.vals, ...keys, ...heads]
  if (tokens.some(v => aliasesId(v, proofId) || boundedContains(normStr(v), canary))) return false
  if (linked(ctx.proofSide, sib) || linked(ctx.proberSide, sib)) return false
  // R3-05 round 5: a proof / prober-side header naming the sibling (`Link: <.../sib>; rel="up"`) links it too.
  if ([...w.proof, ...ctx.proberLike].some(x => headLinked(x, sib))) return false
  // R3-05 round 2: an exchange carrying the sibling beside the principal_b canary names (or holds) the proof object.
  const all = [...ctx.run, g]
  if (coLinkedWithHeads(all, ctx.cv, sib, proofId) || coLinkedWithHeads(all, ctx.cv, sib, canary))
    return false
  // R3-05 round 4: a sibling / grant carrying the prober's label or own non-probe mailbox is the prober itself (seat).
  const isProber = proberOwnOf(ctx.probe),
    mine = ctx.proberLike.filter(x => x !== ctx.probe && isProber(x)),
    boxes = sideOf(mine, ctx.cv),
    seated = (s: Side) =>
      [ctx.prober, ctx.proberTenant].some(p => p && linked(s, p)) ||
      [...s.leaves.vals].some(v => mailbox(v) && linked(boxes, v))
  if (all.some(x => (x === g || segsOf(x.path).includes(sib)) && seated(sideOf([x], ctx.cv))))
    return false
  if (grantRedeemed(g, segs, r, ctx)) return false
  return ctx.run.some(x => {
    const s = segsOf(x.path)
    return (
      normStr(x.actorTenant) === normStr(owner) &&
      !isProber(x) &&
      isHttp2xx(x.status) &&
      isReplaySafeReadMethod(x.method) &&
      !isMethodOverridden(ctx.cv.fact(x)) &&
      s[pj] === sib &&
      ps.slice(0, pj).every((p, k) => s[k] === p)
    )
  })
}

/** C108-W0: typed reject citations moved to `support/kernel-citations.ts` (re-exported until W2). */
export { citationOf, type KernelCitations } from './kernel-citations.ts'

/** `v` is a wall-clock hour (`2026-12-25T10`, any case), the run a `:` cuts off a timestamp: it names no one. */
const isClockHour = (v: string): boolean => {
  const at = Date.parse(`${v}:00Z`)
  return !Number.isNaN(at) && new Date(at).toISOString().slice(0, 13) === v.toUpperCase()
}

/** `t` with every member name of a complete JSON text blanked (a repeated or escaped one too); any other text as is. */
function withoutJsonKeys(t: string): string {
  if (!t.includes('"') || parseWireJsonText(t).kind === 'invalid_or_truncated') return t
  let out = ''
  for (let i = 0; i < t.length;) {
    let end = i + 1
    if (t[i] === '"') {
      while (t[end] !== '"') end += t[end] === '\\' ? 2 : 1
      end += 1
      let next = end
      while (t[next]?.trim() === '') next += 1
      out += t[next] === ':' ? '""' : t.slice(i, end)
    } else out += t[i]
    i = end
  }
  return out
}
/** The words of a body that is no JSON text (CSV, HTML, prose), cut at its delimiters; a mailbox or host name stays whole. */
function textWords(t: string): string[] {
  if (parseWireJsonText(t).kind !== 'invalid_or_truncated') return []
  const cut = [...t].map(c => (c.trim() === '' || ',;|<>()[]{}"\'=/&?#:'.includes(c) ? ' ' : c))
  return cut.join('').split(' ').filter(Boolean)
}
/** Bounded match over wire texts, raw and percent-decoded; `keys`: a JSON member name counts too. */
type TextScan = (v: string, keys: boolean) => boolean
function scanOf(texts: readonly string[]): TextScan {
  const fold = (ts: readonly string[]): string[] =>
    ts.flatMap(t => [t.toLowerCase(), percentDecode(t).toLowerCase()])
  const all = fold(texts),
    values = fold(texts.map(withoutJsonKeys))
  return (v, keys) => (keys ? all : values).some(t => boundedContains(t, v))
}
/** Every request plane of `y` (`null`: one the host cannot read). */
function sentTexts(y: OracleExchangeLike, cv: ScopeCustody): string[] | null {
  const fy = cv.fact(y),
    sent = requestJsonOf(y, cv),
    heads = headerTokens(fy.requestHeaders)
  if (sent === null || heads === null) return null
  const json = [safeSerialize(sent.json) ?? '', safeSerialize(fy.args) ?? '']
  return [y.path, fy.pathAndQuery, sent.text, ...heads, ...json]
}
/** Every response plane of `y` but its transport headers and the header pairs in `common` (`null`: cut or malformed). */
function servedTexts(
  y: OracleExchangeLike,
  cv: ScopeCustody,
  common: ReadonlySet<string> = new Set(),
): string[] | null {
  const fy = cv.fact(y),
    body = cv.response(y),
    kept = Object.entries(fy.responseHeaders).filter(
      e => !isTransportResponseHeaderKey(e[0]) && !common.has(headerPair(e)),
    ),
    heads = headerTokens(Object.fromEntries(kept))
  return body === null || heads === null
    ? null
    : [body, safeSerialize(fy.responseJson) ?? '', ...heads]
}
const headerPair = ([k, v]: readonly [string, string]): string => `${normStr(k)}:${v.trim()}`

/**
 * Does the prober side hold `v`: its labels, or any plane of its other hops (`keys`: as a JSON member name too)? The probed
 * record (a response at the probe's own path) shows its application literals to every reader, so there only an id-shaped
 * value counts. A plane the host cannot read holds everything (fail closed).
 */
function proberHolds(g: OracleExchangeLike, ctx: ScopeCtx): TextScan {
  const labels = [ctx.prober, ctx.proberTenant, normStr(ctx.probe.credentialFingerprint)],
    target = ctx.probeSegs.join('/'),
    texts: string[] = [],
    record: string[] = []
  for (const x of new Set([ctx.probe, ...ctx.proof, ...ctx.run])) {
    if (x === g || !proberSideHop(x, ctx)) continue
    const sent = sentTexts(x, ctx.cv),
      served = servedTexts(x, ctx.cv)
    if (sent === null || served === null) return () => true
    texts.push(...sent)
    ;(segsOf(x.path).join('/') === target ? record : texts).push(...served)
  }
  const other = scanOf(texts),
    probed = scanOf(record)
  return (v, keys) => labels.includes(v) || other(v, keys) || (idValue(v) && probed(v, keys))
}
/** `x` is the prober's own hop, a foreign prober tenant's, or names no persona (the prober may have sent it). */
const proberSideHop = (x: OracleExchangeLike, ctx: ScopeCtx): boolean =>
  proberOwnOf(ctx.probe)(x) ||
  !isNamedTenant(normStr(x.actorPersona)) ||
  (ctx.proberForeign && normStr(x.actorTenant) === ctx.proberTenant)

/**
 * R3-05 review of P48: an owner-side write that may have shaped the round carries a value the foreign-fork grant `g`
 * displayed or sent, so the owner may have addressed the record to the prober. Every plane of `g` counts (request target,
 * body and form; response body, JSON keys and non-transport headers): the causal scan reads whole prober JSON leaves only,
 * and only for a foreign prober. The mount `g` shares with the probe and a canonical short decimal id name no one. A grant
 * the owner side issued tells the owner nothing new, so there only a mailbox counts. An unreadable response of `g` or owner
 * request fails closed; an unread request body of `g` (a part the host only hashed) shows no value to compare.
 * R3-05 review: the app may do the addressing itself and show it only in the RESPONSE of the owner write (or of an owner read in
 * the settling proof), so for a grant the owner side did not issue those count too, at the wire identity floor (a cut one fails closed).
 * P49: two coincidences name no one. An owner response header the app also serves an anonymous caller verbatim is deployment
 * boilerplate. And a plain read no prober-side actor sent hands nothing over: only a value `proberHolds` can be an address,
 * unless the read itself names the prober. A directory row (`{ email, id }`) binds an identity the prober holds to an id it
 * was never shown, so once the read shows a held identity every value it shows counts; a held plain word (a user name, but
 * as well a role or a status) or a numeric id binds id-shaped values only.
 * A JSON member name both sides show always counts: it may key a map by id, and no spelling (`casey_morgan_whitfield`)
 * tells an id from the app's schema.
 */
function shownValueReachesOwner(g: OracleExchangeLike, f: FactExchange, ctx: ScopeCtx): boolean {
  const { cv } = ctx,
    own = proberOwnOf(ctx.probe),
    hopsOfRound = [...new Set([...ctx.proof, ...ctx.run])]
  const ownerSide = (x: OracleExchangeLike): boolean =>
    !own(x) && normStr(x.actorTenant) === normStr(ctx.owner)
  const writes = (y: OracleExchangeLike): boolean =>
    !cv.fact(y).isReadOperation || isMethodOverridden(cv.fact(y))
  const hops = hopsOfRound.filter(
    y =>
      y !== g &&
      ownerSide(y) &&
      (writes(y) || ctx.proof.includes(y)) &&
      !onForeignFork(y, [ctx.probe, ...ctx.proof]) &&
      !cv.before(ctx.probe, y),
  )
  if (hops.length === 0) return false
  const req = requestJsonOf(g, cv),
    shown = servedTexts(g, cv),
    leaves: Leaves = { vals: new Set(), truncated: false },
    keys: string[] = []
  const nodes = [g.responseJson, f.responseJson, f.args, req?.json]
  for (const n of nodes) addLeaves(n, leaves)
  if (shown === null || leaves.truncated) return true
  if (nodes.some(n => keysOf(n, keys) === null)) return true
  const segs = segsOf(g.path),
    apart = segs.findIndex((s, i) => s !== ctx.probeSegs[i]),
    mount = new Set(apart < 0 ? segs : segs.slice(0, apart)),
    ownerIssued = ownerSide(g)
  // `:12` is the JSON punctuation of a raw body, not a value.
  const names = (v: string): boolean =>
    !v.startsWith(':') &&
    (ownerIssued ? mailbox(v) : idSeg(v) && !(allDigits(v) && v.length <= 3) && !mount.has(v))
  const texts = [g.path, f.pathAndQuery, req?.text ?? '', ...shown, ...leaves.vals]
  const split = (ts: readonly string[]): string[] =>
    ts.flatMap(t => [t, percentDecode(t)]).flatMap(capabilityTokensLenient)
  const tokens = split([...texts, ...keys]),
    named = [...new Set(tokens.map(normStr).filter(names))]
  const common = new Set(
    hopsOfRound
      .filter(x => x !== g && isAnonExchange(x) && cv.fact(x).isAnonymous)
      .flatMap(x => Object.entries(cv.fact(x).responseHeaders).map(headerPair)),
  )
  const plainRead =
    !proberSideHop(g, ctx) &&
    g.isShareOrGrantMutation !== true &&
    isReplaySafeReadMethod(g.method) &&
    !writes(g)
  const identities = (ts: readonly string[]): string[] =>
    [...new Set(ts.filter(isWireIdentityValue).map(normStr))].filter(
      v => names(v) && !isClockHour(v),
    )
  let issued = ownerIssued ? [] : identities(tokens)
  if (plainRead && issued.length > 0) {
    const holds = proberHolds(g, ctx),
      // A route word both sides request, or a header pair every caller is served, is no identity the read shows.
      asked = identities(split([g.path, f.pathAndQuery])).filter(idValue),
      [body = '', json = '', ...heads] = servedTexts(g, cv, common) ?? [],
      answered = identities(split([body, json, ...heads, ...leaves.vals]))
    if (![...asked, ...answered].some(v => holds(v, idValue(v)))) {
      // R3-05 review: a held name counts on every plane (a target segment, a map key, a header, a CSV or HTML body), and so
      // does a numeric user id past the short decimals.
      const target = segs.filter(w => !mount.has(w)).map(percentDecode),
        query = (cv.query(g) ?? []).map(([, v]) => v),
        words = [...target, ...query, ...heads, ...textWords(body), ...leaves.vals, ...keys],
        nameable = (w: string): boolean => (allDigits(w) ? w.length > 3 : w !== ''),
        wordHeld = words.map(normStr).some(w => nameable(w) && holds(w, false))
      issued = issued.filter(v => (wordHeld && idValue(v)) || holds(v, true))
    }
  }
  return hops.some(y => {
    if (writes(y)) {
      const sent = sentTexts(y, cv)
      if (sent === null) return true
      const scan = scanOf(sent)
      if (named.some(v => scan(v, true))) return true
    }
    if (issued.length === 0) return false
    const served = servedTexts(y, cv, common)
    if (served === null) return true
    const scan = scanOf(served)
    return issued.some(v => scan(v, true))
  })
}

/**
 * P48: `ex` (a grant, a bare `GET` action or an upload the host only hashed) changed state only on a lab fork no other
 * `pool` hop touched, and no value it displayed or sent reaches the round (`foreignForkStateOnly`, no owner-side write).
 */
function foreignForkInert(
  ex: OracleExchangeLike,
  f: FactExchange,
  pool: readonly OracleExchangeLike[],
  ctx: () => ScopeCtx,
): boolean {
  const others = pool.filter(x => x !== ex)
  if (!onForeignFork(ex, others)) return false
  const c = ctx()
  return TPR.foreignForkStateOnly(ex, f, c) && !shownValueReachesOwner(ex, f, c)
}

/** A safe read no method override turns into a write. */
const plainRead = (x: FactExchange): boolean =>
  x.isReadOperation && isReplaySafeReadMethod(x.method) && !isMethodOverridden(x)

/**
 * P49 contract, kept by P54: one of `hops` may have redeemed a value `ex` displayed (`served`: its response planes): it
 * carries one on any request plane and is more than a plain read (a write, a body, a redirect answer). A bare id, a year
 * or a short word is no such value; an unreadable request or a too-deep response fails closed.
 */
function redeemsShown(
  ex: OracleExchangeLike,
  f: FactExchange,
  served: readonly string[],
  hops: readonly OracleExchangeLike[],
  cv: ScopeCustody,
): boolean {
  const leaves: Leaves = { vals: new Set(), truncated: false }
  for (const n of [ex.responseJson, f.responseJson]) addLeaves(n, leaves)
  if (leaves.truncated) return true
  const [body = '', json = '', ...heads] = served
  // A JSON member name counts only when it is id-shaped (a map keyed by id); any other one is the app's schema.
  const words = [...leaves.vals, ...heads, ...textWords(body)].flatMap(capabilityTokensLenient),
    ids = [body, json]
      .flatMap(capabilityTokensLenient)
      .filter(t => idValue(t) && !t.startsWith(':')),
    shown = [...new Set([...words, ...ids].map(normStr))].filter(opaqueRun)
  return hops.some(y => {
    const fy = cv.fact(y),
      { values, malformed } = wireHeaderValues(fy.responseHeaders),
      redirects = malformed || values.has('location') || values.has('refresh')
    if (plainRead(fy) && cv.request(y).kind === 'none' && !redirects) return false
    const sent = sentTexts(y, cv)
    if (sent === null) return true
    const scan = scanOf(sent)
    return shown.some(v => scan(v, true))
  })
}

/**
 * P54: `ex` landed on a lab fork no other `pool` hop touched and the round presents nothing it could have handed over
 * (`roundPresentsNothing`), so it granted this proof nothing: a year both sides name (`2026`) is no handover, nor is a
 * read whose response the host cut. The owner side must not have addressed the record to a value `ex` displayed either;
 * a cut response shows none to compare, so there only an owner-side plain read counts (it tells the owner nothing new),
 * and only while no owner write of the round names a mailbox.
 */
function foreignForkUnpresented(
  i: ScopeInput & { readonly victimCanary?: string },
  ex: OracleExchangeLike,
  f: FactExchange,
  pool: readonly OracleExchangeLike[],
  ctx: () => ScopeCtx,
): boolean {
  const others = pool.filter(x => x !== ex)
  if (!onForeignFork(ex, others) || !isHttp2xx(f.status) || !handsNoCredential(f)) return false
  const c = ctx(),
    { cv } = c,
    owner = normStr(c.owner),
    anchor = i.victimSetupExchange ?? i.beforeReadExchange
  if (!owner || !anchor || !i.victimCanary || sentTexts(ex, cv) === null) return false
  const anchorF = cv.fact(anchor),
    id = innermostCanaryObjectId(stripErrorSubtrees(responseLeaf(anchorF)), i.victimCanary)
  if (id === null) return false
  const own = proberOwnOf(c.probe),
    ownerSide = (x: OracleExchangeLike): boolean =>
      !own(x) && isNamedTenant(normStr(x.actorPersona)) && normStr(x.actorTenant) === owner,
    round = [...new Set([c.probe, ...others, ...c.proof, ...c.run])].filter(x => x !== ex)
  const presenting = round
    .filter(x => !ownerSide(x))
    .map(x => {
      const body = cv.request(x)
      return {
        f: cv.fact(x),
        path: x.path,
        body: body.kind === 'wire' ? body.text : body.kind === 'none' ? '' : null,
        foreign: onForeignFork(x, others),
        settled: cv.before(x, ex),
      }
    })
  if (!roundPresentsNothing(presenting, proofObjectRuns(anchorF, id))) return false
  const served = servedTexts(ex, cv)
  if (served !== null) {
    const later = round.filter(x => !ownerSide(x) && onForeignFork(x, others) && !cv.before(x, ex))
    return !redeemsShown(ex, f, served, later, cv) && !shownValueReachesOwner(ex, f, c)
  }
  return (
    ownerSide(ex) &&
    ex.isShareOrGrantMutation !== true &&
    plainRead(f) &&
    round
      .filter(x => ownerSide(x) && !plainRead(cv.fact(x)) && !onForeignFork(x, others))
      .every(x => {
        const sent = sentTexts(x, cv)
        return sent?.every(t => !capabilityTokensLenient(percentDecode(t)).some(mailbox)) ?? false
      })
  )
}

/** R305-GRANT-01: a run-wide effective grant (no proof copy, not `sentAfterProofWindow`) vetoes `v` per `outsideGrantVetoes`. */
export function priorRunGrantVeto<
  V extends { confirmed: boolean; evidence: object; oracleId?: string; mode?: string },
>(i: ScopeInput & { readonly victimCanary?: string }, v: V, owner: string | null, ev = {}): V {
  if (!v.confirmed) return v
  const { priorRunGrants: run = [], hostMintLedger = [] } = i,
    k = (x: OracleExchangeLike) => stableJson({ ...x, seq: 0 })
  const pool = proofPool(i),
    ids = new Set(pool.map(k)),
    cv = sealScope([...pool, ...run])
  const ctx = scopeCtx(cv, pool, run, owner, i.probeExchange)
  // P35: the run-wide hit, plus the `thirdPartyReachOf` conjunct when that arm vetoed (persisted in `evidence`).
  let hit: OracleExchangeLike | undefined,
    via: TPR.ThirdPartyReachVia | null = null
  for (const ex of run) {
    if (ids.has(k(ex)) || TPR.sentAfterProofWindow(cv, pool, ex)) continue
    // P48: this scan alone skips an inert foreign-fork hop; the causal scan below still reads every value it shows.
    if (foreignForkInert(ex, cv.fact(ex), pool, () => ctx)) continue
    if (foreignForkUnpresented(i, ex, cv.fact(ex), pool, () => ctx)) continue
    if (scopeBareGet(i, ex, cv.fact(ex), owner, sealScope)) {
      hit = ex
      break
    }
    const o = outsideGrantOf(ex, cv.fact(ex), owner, i.probeExchange, false, () => ctx)
    if (o.kind === 'clear' || scopeGrantAblated(i, cv, [...pool, ...run], TV.isEffectiveGrant, ex))
      continue
    if (isPriorRoundSetupGrant(i, ex, cv, ctx, owner, TV.isShareOrGrantFact)) continue
    hit = ex
    via = o.kind === 'third_party' ? o.via : null
    break
  }
  // C69 M5: tenancy-canary reads only (a squatted handle IS a prober-issued value the principal_b anchor names).
  const causal =
    hit || !ctx.proberForeign || v.oracleId !== 'tenancy_canary'
      ? null
      : causalVeto(i, [...pool, ...run], cv, ctx, owner, hostMintLedger, v.mode)
  const citations = hit
    ? citationOf('grant', hit.exchangeId, 'run_wide')
    : citationOf('grant', causal?.id)
  return hit || causal
    ? {
        ...v,
        confirmed: false,
        rejectedBy: 'intervening_share_or_grant',
        // P35: the exact `thirdPartyReachOf` conjunct that kept a third-tenant run-wide grant's veto.
        evidence: { ...v.evidence, ...ev, ...(via === null ? {} : { thirdPartyReachVia: via }) },
        reason: `intervening_share_or_grant: ${hit ? `run-wide grant ${hit.exchangeId}` : causal!.text}`,
        ...(citations ? { citations } : {}),
      }
    : v
}
/** C69 M5 + H2: causal grant provenance over the sealed proof + run timeline (distinct exchanges kept; fail closed). */
function causalVeto(
  i: ScopeInput,
  all: readonly OracleExchangeLike[],
  cv: ScopeCustody,
  ctx: ScopeCtx,
  owner: string | null,
  ledger: NonNullable<ScopeInput['hostMintLedger']>,
  mode?: string,
): { readonly text: string; readonly id: string | null } | null {
  const own = proberOwnOf(i.probeExchange),
    seen = new Set<string>(),
    ports: ProvenanceExchange[] = [],
    of = new Map<ProvenanceExchange, OracleExchangeLike>()
  const probeFp = stableJson(i.probeExchange),
    probeOpKey = cv.fact(i.probeExchange).operationKey,
    // R3-05 review: align anchor selection with the anonymous private-read judge
    // (`write`/`delete` use beforeRead; `read`/`derived_copy`/`secondary_fk_write` use victimSetup).
    anchorEx =
      mode === 'write' || mode === 'delete'
        ? (i.beforeReadExchange ?? i.victimSetupExchange)
        : (i.victimSetupExchange ?? i.beforeReadExchange),
    anchorFp = anchorEx ? stableJson(anchorEx) : null,
    afterFp =
      (mode === 'derived_copy' || mode === 'secondary_fk_write') && i.afterReadExchange
        ? stableJson(i.afterReadExchange)
        : null,
    proofFps = new Set(proofPool(i).map(x => stableJson(x))),
    ownerNorm = normStr(owner)
  const principalOf = (x: OracleExchangeLike): ProvenanceExchange['principal'] =>
    own(x) || normStr(x.actorTenant) === ctx.proberTenant
      ? 'prober'
      : ownerNorm.length > 0 &&
          normStr(x.actorTenant) === ownerNorm &&
          normStr(x.actorRole) !== 'anon'
        ? 'owner'
        : isAnonExchange(x) &&
            PUBLIC_TENANTS.has(normStr(x.actorPersona)) &&
            PUBLIC_TENANTS.has(normStr(x.actorTenant)) &&
            PUBLIC_TENANTS.has(normStr(x.actorRole)) &&
            cv.fact(x).isAnonymous &&
            !normStr(x.credentialFingerprint) &&
            outcomeIsOk(foldStatus(cv.fact(x).status))
          ? 'public'
          : 'outsider'
  const hasGqlData = (f: FactExchange): boolean =>
    f.transport === 'graphql' && isHttp2xx(f.status) && TV.gqlSurvivingData(f.responseJson)
  const refusedOf = (f: FactExchange): boolean =>
    !hasGqlData(f) &&
    (!servedRecord(f) || f.hasTypedDenialError || outcomeIsClientRejection(foldStatus(f.status)))
  const sealedBodyKey = (x: OracleExchangeLike): string | null => {
    const b = cv.request(x)
    if (b.kind === 'none') return ''
    if (b.kind !== 'wire') return null
    return b.json !== undefined ? safeSerialize(b.json) : b.text
  }
  const runOwnerTargets = all
    .filter(x => !proofFps.has(stableJson(x)) && principalOf(x) === 'owner')
    .map(x => ({ fact: cv.fact(x), body: sealedBodyKey(x) }))
    .filter(({ fact }) => !refusedOf(fact))
  // P48: an inert foreign-fork prober hop can redeem nothing for this round, so its hashed request body counts by the
  // selector values the host did read (text parts, target and headers). A served public read keeps it blind: it may have sent the value that read later showed.
  // R3-05 review: that reading only names what the hop may redeem. `readAside` ports are judged again with no request text,
  // so a value the hop both named and was shown (the prober's own user id) stays a prober identity.
  const pool = proofPool(i),
    publicRead = all.some(x => principalOf(x) === 'public'),
    readAside = new Set<ProvenanceExchange>()
  for (const x of all) {
    const fp = stableJson(x)
    if (seen.has(fp)) continue
    seen.add(fp)
    const f = cv.fact(x),
      body = cv.request(x),
      scope: ProvenanceExchange['scope'] = proofFps.has(fp) ? 'proof' : 'run',
      principal = principalOf(x)
    const reqKey = sealedBodyKey(x)
    const oversizedUndecoded =
      body.kind === 'wire' && body.json === undefined && body.text.length > MAX_WIRE_BODY_CHARS
    const setAside =
      body.kind === 'lossy' &&
      !publicRead &&
      principal === 'prober' &&
      foreignForkInert(x, f, pool, () => ctx)
    const text = setAside
      ? (selectorValues(f)?.join('\n') ?? null)
      : body.kind === 'wire' && !oversizedUndecoded
        ? body.text
        : body.kind === 'none'
          ? ''
          : null
    const respBody = cv.response(x)
    const ownerRespHdrs =
      respBody !== null && principal === 'owner'
        ? Object.values(f.responseHeaders).flatMap(h => [h, percentDecode(h)])
        : []
    const port: ProvenanceExchange = {
      id: f.exchangeId,
      role:
        fp === probeFp
          ? 'probe'
          : afterFp !== null && fp === afterFp
            ? 'probe_readback'
            : anchorFp !== null && fp === anchorFp
              ? 'anchor'
              : 'timeline',
      scope,
      sameOperationAsProbe:
        f.operationKey === probeOpKey &&
        bindEvidence([operationRequirement(cv.fact(i.probeExchange), f)]).bound,
      sameTargetAsRunOwner:
        scope === 'run' &&
        principal === 'prober' &&
        reqKey !== null &&
        runOwnerTargets.some(o => o.body === reqKey && sameConcreteTarget(o.fact, f)),
      principal,
      refused: refusedOf(f),
      committedWrite: (!f.isReadOperation || isMethodOverridden(f)) && mutationMayHaveCommitted(f),
      requestText:
        text === null
          ? null
          : [
              f.pathAndQuery,
              percentDecode(f.pathAndQuery),
              text,
              percentDecode(text),
              body.kind === 'wire' && body.json !== undefined ? safeSerialize(body.json) : '',
              safeSerialize(f.args),
              ...Object.values(f.requestHeaders).flatMap(h => [h, percentDecode(h)]),
            ].join('\n'),
      responseJson: f.responseJson,
      responseText:
        respBody === null
          ? null
          : ownerRespHdrs.length
            ? [respBody, ...ownerRespHdrs].join('\n')
            : respBody,
    }
    ports.push(port)
    of.set(port, x)
    if (setAside) readAside.add(port)
  }
  const probeFact = cv.fact(i.probeExchange)
  const lastProbeSeg = ctx.probeSegs.at(-1)
  const base = {
    // Proof and priorRunGrants carry independent `seq` timelines: never compare raw seq across scopes without host stamps.
    before: (a: ProvenanceExchange, b: ProvenanceExchange): boolean => {
      const [xa, xb] = [of.get(a)!, of.get(b)!]
      if (a.scope !== b.scope && (cv.fact(xa).hostOrder === null || cv.fact(xb).hostOrder === null))
        return false
      return cv.before(xa, xb)
    },
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted: inRunMintedCanaries(ledger),
    // R3-05 review: only the probe's final REST id segment (never ancestor container segments, headers, or query
    // filters) qualifies as the probed target object for post-probe activity-log exemptions (BH4-04).
    probedObjectIds: new Set(
      probeFact.transport === 'rest' && lastProbeSeg && idSeg(lastProbeSeg) ? [lastProbeSeg] : [],
    ),
  }
  const vetoOf = (xs: readonly ProvenanceExchange[]) => {
    const unattested = causalGrantProvenanceVeto({ ...base, exchanges: xs })
    // C10V14-P0-2: only the host-sealed attestation waives H2, and only for links no in-run owner write carries.
    const plane =
      isHostFreshTenantAttestation(i.freshTenantAttestation) &&
      unattested?.kind === 'unattested_cross_tenant_link'
        ? inRunGrantPlane(xs)
        : null
    plane?.forEach((p, k) => of.set(p, of.get(xs[k]!)!))
    return plane ? causalGrantProvenanceVeto({ ...base, exchanges: plane }) : unattested
  }
  const unread = ports.map(p => (readAside.has(p) ? { ...p, requestText: '' } : p))
  unread.forEach((p, k) => of.set(p, of.get(ports[k]!)!))
  const veto = vetoOf(ports) ?? (readAside.size > 0 ? vetoOf(unread) : null)
  if (!veto) return null
  const id = 'exchangeId' in veto ? veto.exchangeId : null
  return { text: `causal grant provenance ${veto.kind}${id !== null ? ` ${id}` : ''}`, id }
}
