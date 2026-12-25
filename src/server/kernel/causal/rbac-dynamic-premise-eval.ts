/**
 * WRU-K4b rank-2 wire causal evaluator for the three dynamic intra-tenant RBAC role premises (`server_page_gate`,
 * `dynamic_sibling_denial`, `same_handler_read_framing`): `validateDynamicPremise` proves the premise and
 * `verifyDynamicReadback` the post-probe state readback, each over sealed host facts only (the `EvidenceView` /
 * `FactCustodyView` seal, the `support/rbac-wire-*` principal, read-premise, readback and soft-denial helpers).
 * Moved verbatim from the deleted `oracles/intra-tenant-rbac-premises.ts`; zero `kernel/oracles/**` imports.
 * Pure, sync, deterministic, fail-closed: no I/O, clocks, randomness, or module-level mutable state.
 */
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import { htmlFormScopes } from '../../core/http/html-wire-codec.ts'
import { classifyNextActionResponse, decodeNextFlightPayload } from '../../core/http/next-flight.ts'
import {
  decodesDenied,
  hasPublicAccessVeto,
  isHttp2xx,
  isObjectIdKey,
  isSubstantiveSuccess,
  isSubstantiveVetoSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { asJson, repeatsJsonKey } from '../support/json-leaves.ts'
import { basePath, mayShareAddress } from '../support/resource-identity.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  credentialHeaderEntries,
  nonCredHeadersMatch,
  repeatsHeaderName,
} from '../support/request-credentials.ts'
import { responseLeaves } from '../support/response-leaves.ts'
import {
  type FactCustodyView,
  type SealedRequestBody,
  sealFactCustodyView,
} from '../support/scoped-capability-lattice.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsClientRejection,
  outcomeIsOk,
  outcomeIsRedirect,
  isWholeOkStatus,
} from '../support/typed-outcome.ts'
import { isLossyWireJson } from '../support/wire-collision.ts'
import { requestTokens } from '../support/rbac-wire-readback.ts'
import {
  canonicalCustodyAnchors,
  guarded401DenialGap,
  isWire401Denial,
  principalSelfIdentity,
  principalShadow,
  selfIdNorm,
  withAttestedCarriers,
} from '../support/rbac-wire-principal.ts'
import {
  credId,
  distinctPrincipal,
  getTx,
  indexTx,
  ownerWriteStateDelta,
  principalCredKey,
  sameCred,
  unboundAddressPeer,
  validateSameHandlerReadFraming,
  type SameHandlerReadFramingPremise,
  type TxEntry,
} from '../support/rbac-wire-read-premise.ts'
import { assessFactSoftDenial, softTemplateOf } from '../support/rbac-wire-soft-denial.ts'
import {
  carriesForeignMintedMaterial,
  htmlFormAddressesProbe,
  isPairedRole404,
  pageAddressesProbe,
  txCredKey,
  validateVisibilityItemCollectionParity,
  type VisibilityItemCollectionPremise,
} from '../support/rbac-wire-visibility-denial.ts'
import {
  deriveVisibilityCalibration,
  leafValues,
  type ValidatedPremiseCalibrationResult,
} from '../support/rbac-wire-visibility-calibration.ts'
import type {
  DynamicPremiseContext,
  IntraTenantRbacExchange as Ex,
} from '../support/rbac-wire-principal.ts'
import { canonicalBodyText, oracleFactId, stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import {
  collectCollectionItemPrimaryIds,
  collectSubjectIds,
  type DynamicCheckResult,
  type DynamicEffectRank,
  type DynamicSiblingDenialPremise,
  isSerialEntityId,
  isSubjectIdKey,
  markerSwapLeaves,
  readOwnPrimaryId,
  NO_CALIBRATION,
  samePathAndQuery,
  type ServerPageGatePremise,
  sharedCallerCalibration,
} from '../support/rbac-wire-premise-kit.ts'
import { principalCredParity } from '../support/request-credentials.ts'
import {
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import {
  evaluateWireRoleDominancePremise,
  verifyWireRoleDominanceReadback,
  type WireRoleDominancePremise,
} from './wire-role-dominance-premise.ts'
import { soleResponseJson } from '../support/capability-lattice.ts'

export type DynamicRolePremise =
  | ServerPageGatePremise
  | DynamicSiblingDenialPremise
  | SameHandlerReadFramingPremise
  | VisibilityItemCollectionPremise
  | WireRoleDominancePremise
  | WriteFieldMaskPremise
export const isDynamicRolePremise = (p: { readonly kind: string }): p is DynamicRolePremise =>
  p.kind === 'server_page_gate' ||
  p.kind === 'dynamic_sibling_denial' ||
  p.kind === 'same_handler_read_framing' ||
  p.kind === 'visibility_item_collection_parity' ||
  p.kind === 'wire_role_dominance' ||
  p.kind === 'write_field_mask'
export type { DynamicPremiseContext }
/** The context with its sealed custody view (minted once per premise / readback check). */
type Ctx = DynamicPremiseContext & { readonly v: FactCustodyView }

const OK: DynamicCheckResult = Object.freeze({ ok: true })
const no = (code: string, reason: string): DynamicCheckResult => ({ ok: false, code, reason })
const WINDOW_MUTATION: DynamicCheckResult = Object.freeze({
  ok: false,
  code: 'intervening_role_mutation',
  reason: 'window mutation',
  windowMutation: true,
})
const UNSEALED = no(
  'unverified_role_restriction_premise',
  'evidence view refused the exchange custody',
)
/** Seals the graph once (`null` when the seal refuses its custody or the probe repeats a header name: fail closed). */
function sealCtx(ctx: DynamicPremiseContext): Ctx | null {
  if (repeatsHeaderName(ctx.probe)) return null
  const v = sealFactCustodyView(ctx.graph.exchanges)
  return v ? { ...ctx, v } : null
}
/** A request body the seal cannot show (kept only pre-parsed, or unsealed): it never matches, swaps or is id-free. */
const unreadable = (r: SealedRequestBody): boolean => r.kind === 'lossy' || r.kind === 'unobserved'
const wireText = (r: SealedRequestBody): string | null => (r.kind === 'wire' ? r.text : null)
/** Both request bodies sealed and canonically equal without folding empty-vs-`null`, dup/case keys, or unsafe numerals. */
function sameSealedBody(v: FactCustodyView, a: FactExchange, b: FactExchange): boolean {
  const [ra, rb] = [v.requestPayload(a), v.requestPayload(b)]
  if (unreadable(ra) || unreadable(rb)) return false
  const [ta, tb] = [wireText(ra) ?? '', wireText(rb) ?? '']
  if (ta === tb) return true
  if ((ta.length === 0) !== (tb.length === 0)) return false
  return (
    canonicalBodyText(ta) === canonicalBodyText(tb) && !isLossyWireJson(ta) && !isLossyWireJson(tb)
  )
}
const BASE_URL = 'http://kernel.invalid'
const isOk2xx = (f: FactExchange): boolean =>
  isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError
const readHdr = (f: FactExchange, name: string): string => (f.responseHeaders[name] ?? '').trim()
const hasRedirHdr = (f: FactExchange): boolean =>
  Boolean(
    readHdr(f, 'location') || readHdr(f, 'x-nextjs-redirect') || readHdr(f, 'x-action-redirect'),
  )
function pathSegs(raw: string): string[] {
  const q = raw.indexOf('?'),
    h = raw.indexOf('#'),
    cut = q >= 0 && h >= 0 ? Math.min(q, h) : q >= 0 ? q : h >= 0 ? h : raw.length
  const out: string[] = []
  for (const s of raw.slice(0, cut).split('/')) {
    if (!s) continue
    try {
      out.push(decodeURIComponent(s).trim().toLowerCase())
    } catch {
      out.push(s.trim().toLowerCase())
    }
  }
  return out
}
const isAsciiUpper = (ch: string): boolean => ch >= 'A' && ch <= 'Z'
const isAsciiLower = (ch: string): boolean => ch >= 'a' && ch <= 'z'
const isAsciiAlpha = (ch: string): boolean => isAsciiLower(ch) || isAsciiUpper(ch)
const isAsciiAlnum = (ch: string): boolean => isAsciiAlpha(ch) || (ch >= '0' && ch <= '9')
function redirectDiffers(raw: string, srcPath: string, origin: string): boolean {
  const low = raw.trim().toLowerCase()
  const clean = low.endsWith(';replace')
    ? raw.trim().slice(0, -8).trim()
    : low.endsWith(';push')
      ? raw.trim().slice(0, -5).trim()
      : raw.trim()
  if (!clean) return false
  const base = origin || BASE_URL
  try {
    const t = new URL(clean, base),
      s = new URL(srcPath, base)
    if (t.origin.toLowerCase() !== s.origin.toLowerCase()) return true
    const ts = pathSegs(t.pathname),
      ss = pathSegs(s.pathname)
    if (ts.length === ss.length && ts.every((x, i) => x === ss[i])) return false
    if (
      ss.length === 0 &&
      ts.length === 1 &&
      ts[0]!.length === 2 &&
      isAsciiAlpha(ts[0]![0]!) &&
      isAsciiAlpha(ts[0]![1]!)
    )
      return false
    if (ss.length > 0 && ts.length > ss.length) {
      if (
        ss.every((x, i) => ts[i] === x) ||
        ss.every((x, i) => ts[ts.length - ss.length + i] === x)
      )
        return false
    }
    return true
  } catch {
    return false
  }
}
function isPageGateDenied(f: FactExchange, v: FactCustodyView): boolean {
  const wire = foldStatus(f.status)
  if (outcomeIsAuthDenial(wire)) return true
  const nr = readHdr(f, 'x-nextjs-redirect') || readHdr(f, 'x-action-redirect')
  if (
    nr &&
    (outcomeIsOk(wire) || outcomeIsRedirect(wire)) &&
    redirectDiffers(nr, f.pathAndQuery, f.origin)
  )
    return true
  if (outcomeIsRedirect(wire) && redirectDiffers(readHdr(f, 'location'), f.pathAndQuery, f.origin))
    return true
  // A cut or unsealed body never credits a flight-body denial (null: fail closed).
  const body = v.responseText(f)
  const cls =
    body === null
      ? null
      : classifyNextActionResponse({
          status: f.status,
          headers: f.responseHeaders,
          body,
          json: f.responseJson,
          requestHeaders: f.requestHeaders,
          requestOrigin: f.origin,
        })
  if (
    body !== null &&
    (cls === 'rsc_auth_denial' || cls === 'auth_redirect') &&
    decodeNextFlightPayload(body, readHdr(f, 'content-type'), f.origin) === undefined
  )
    return true
  return !f.isSubstantive && f.hasTypedDenialError && decodesDenied(f)
}
function isStrictAuthzDenial(f: FactExchange): boolean {
  const out = foldOutcome(f)
  return (
    out.kind === 'forbidden' &&
    (out.source === 'wire' || (!f.isSubstantive && f.hasTypedDenialError))
  )
}
/**
 * C59 structural custody (zero wordlist): every committed mutation strictly inside the witness->probe window may have
 * changed the actor's authorization, the actor's own included (self-service elevation is wire-undecidable). Only the
 * host-custodied privileged control is exempt, and only while its request binds none of the actor's attested
 * identities (`actorSubject` + custody; none attested or undecodable request => fail closed).
 * R3-05 (C59-W3-K4B): the actor's identities also include its alive-anchored self set (`aliveSelf`), so a control
 * naming the actor by an alias its own read exposes (not the attested subject) still contaminates.
 * R3-05 (C59 review 9): the exempt control's request must also be the probe's own request modulo the host-marker leaf;
 * any extra or differing leaf (e.g. a group / role / ACL reference the actor holds without being named) contaminates.
 */
function hasInterveningWindowMutation(
  ctx: Ctx,
  witnesses: readonly [FactExchange, FactExchange],
  excluded: ReadonlySet<string>,
  actor: { readonly actorSubject?: string; readonly actorCustody?: readonly string[] },
  aliveSelf: ReadonlySet<string> | null,
  targetIds: readonly (string | null | undefined)[],
): boolean {
  const ids = new Set(canonicalCustodyAnchors([actor.actorSubject, ...(actor.actorCustody ?? [])]))
  for (const id of aliveSelf ?? []) ids.add(id)
  // Cycle2-L3 PR-2: a one-digit serial id names a target only as a REST path parameter (`/tickets/3`) that sits once on
  // the path and is no raw actor identity (custody / subject / persona / tenant, pre-anchor); every other stays >= 2.
  const segs = pathSegs(ctx.pf.pathAndQuery),
    tpl = pathSegs(ctx.pf.pathTemplate),
    actorRaw = [actor.actorSubject, ...(actor.actorCustody ?? []), ctx.probe.actorPersona]
  const raw = new Set([...actorRaw, ctx.pf.canonicalActor, ctx.tenant].map(t => normStr(t)))
  const restParam = (t: string): boolean =>
    ctx.pf.transport === 'rest' &&
    tpl.length === segs.length &&
    isSerialEntityId(t) &&
    !raw.has(t) &&
    segs.indexOf(t) === segs.lastIndexOf(t) &&
    isParam(tpl[segs.indexOf(t)] ?? '')
  // A decimal path id is a table-local sequence value: another field equal to it (`groupId: 12` on `/tickets/12`)
  // carries no identity, so it binds only by primary-id key (`serialPath`); every other id binds by value.
  const keep = (t: string): boolean => (t.length >= 2 || restParam(t)) && !ids.has(t)
  const serialPath = new Set(segs.filter(t => keep(t) && isDigits(t)))
  const byValue = [...segs, ...targetIds.map(t => normStr(t))]
  const target: WindowTarget = {
    serialPath,
    value: new Set(byValue.filter(t => keep(t) && !serialPath.has(t))),
  }
  const [w1, w2] = witnesses
  for (const mut of ctx.graph.interveningMutations) {
    if (excluded.has(mut.exchangeId)) continue
    const mf = ctx.graph.exchangesById.get(mut.exchangeId)
    if (!mf) return true
    // The window opens at the earlier witness: possibly inside either witness->probe window contaminates.
    if (!ctx.v.mayLieIn(mf, w1, ctx.pf, [w2]) && !ctx.v.mayLieIn(mf, w2, ctx.pf, [w1])) continue
    const cf = mut.exchangeId === ctx.privControlKey ? mf : undefined
    if (!cf || ids.size === 0 || namesSelf(cf, ids) || !swapOnly(cf, ctx, target)) return true
  }
  return false
}
/** `serialPath`: decimal probe-path ids (bind only by primary-id key); `value`: every other target id (by value). */
interface WindowTarget {
  readonly serialPath: ReadonlySet<string>
  readonly value: ReadonlySet<string>
}
function hasContradictingMemberSuccess(
  ctx: DynamicPremiseContext,
  match: (f: FactExchange) => boolean,
): boolean {
  const pk = credId(ctx.probe, ctx.pf),
    ck = txCredKey(ctx)
  for (const f of ctx.graph.exchanges) {
    if (!pk || ck(f) !== pk || !match(f) || hasRedirHdr(f)) continue
    if (outcomeIsOk(foldOutcome(f)) && isSubstantiveVetoSuccess(f)) return true
  }
  return false
}
/** P0-1: the witness's differentially derived soft-200 refusal template (`null` = no soft denial). */
function softDeniedTemplate(mem: TxEntry, ctx: DynamicPremiseContext): string | null {
  const v = assessFactSoftDenial(
    mem.fact,
    ctx.graph.exchanges,
    txCredKey(ctx),
    f => f.tenant === ctx.tenant && ctx.atLeast(f.role) && !ctx.atLeast(ctx.probe.actorRole),
  )
  return v.ok ? v.skeleton : null
}
/**
 * C60 (QA P1 n8): the post-denial alive read must be host-ordered strictly after the denial (`denied.done <
 * alive.sent`); completion seq alone admits a read sent before the denial landed (a straddle), and a one-sided stamp is
 * unordered. Either fails closed.
 */
function resolveAlive(
  tx: ReadonlyMap<string, TxEntry | null>,
  id: string,
  denied: FactExchange,
  ctx: Ctx,
): TxEntry | null {
  const a = getTx(tx, id, ctx.probe.exchangeId)
  if (!a || a.fact.exchangeId === denied.exchangeId || !ctx.v.before(denied, a.fact)) return null
  if (!a.fact.isReadOperation || idFreeRead(a.fact, a.fact, ctx, 'filter') !== 'free') return null
  if (
    a.fact.operationKey === ctx.pf.operationKey ||
    a.fact.origin !== ctx.pf.origin ||
    isAnonExchange(a.ex)
  )
    return null
  if (
    a.fact.tenant !== ctx.tenant ||
    a.fact.canonicalActor !== ctx.pf.canonicalActor ||
    !sameCred(a, ctx.probe, ctx.pf)
  )
    return null
  if (hasRedirHdr(a.fact) || !outcomeIsOk(foldOutcome(a.fact)) || !isOk2xx(a.fact)) return null
  return hasPublicAccessVeto(ctx.graph, { probeExchangeId: a.fact.exchangeId }).ok ? a : null
}
/**
 * C50: the actor's self-identity (shared differential owner) unioned over its custody-anchored same-credential id-free
 * reads plus every attested custody identifier; `null` unless the `memberAlive` read is anchored and attests
 * `actorSubject`.
 */
function aliveSelfIds(
  alive: TxEntry,
  p: { readonly actorSubject?: string; readonly actorCustody?: readonly string[] },
  ctx: Ctx,
): ReadonlySet<string> | null {
  const aSub = normStr(p.actorSubject),
    custody = p.actorCustody ?? [],
    excluded = [ctx.tenant, ...ctx.transcript.map(e => normStr(e.actorRole))]
  if (
    aSub.length < 2 ||
    !alive.fact.isReadOperation ||
    idFreeRead(alive.fact, alive.fact, ctx, 'filter') !== 'free' ||
    requestTokens(alive.fact)?.has(aSub) !== false
  )
    return null
  if (unboundAddressPeer(alive.fact, ctx.graph.exchanges)) return null
  const ck = txCredKey(ctx),
    okIds = new Set<string>()
  for (const f of ctx.graph.exchanges)
    if (outcomeIsOk(foldOutcome(f)) && isOk2xx(f)) okIds.add(f.exchangeId)
  const own = principalSelfIdentity(alive.fact, ctx.graph.exchanges, custody, excluded)
  // FIX-C10V9: an id-free markup read anchors only as a custody-anchored 2-read stable differential (c68 W1 parity).
  const markup =
    own.kind === 'unanchored' && own.reason === 'markup_record_unaddressed'
      ? stableMarkupAliveIds(alive.fact, custody, excluded, ctx, { ck, okIds })
      : null
  const ownIds = own.kind === 'anchored' ? own.ids : markup
  if (!ownIds?.has(aSub)) return null
  // R3-05 (C50): an id-less anchored read (`{user:{email}}`) cannot exclude the actor's own object id; fail closed.
  // C62-W1-K3: anchored markup is the principal owner's addressed-read record custody (record id already in `ids`).
  const json = alive.fact.responseJson
  if (
    json !== undefined &&
    (own.kind !== 'anchored' || !anchorRecordId(json, own.anchors, own.ids, 0))
  )
    return null
  const pk = credId(ctx.probe, ctx.pf),
    anchorSet = new Set(canonicalCustodyAnchors(custody, excluded)),
    exSet = new Set(excluded.map(selfIdNorm).filter(Boolean)),
    all = new Set<string>([...ownIds, ...anchorSet])
  // R3-05: single-digit serial custody ids never anchor a read (`anchorSet` stays >=2 chars), but still widen the
  // veto-only self set so self-scoped probes, readbacks and window mutations naming an attested serial id fail closed.
  for (const c of custody) {
    const n = selfIdNorm(c)
    if (isSerialEntityId(n) && !exSet.has(n)) all.add(n)
  }
  // FIX-C10V9 (C50 parity): an id-free markup alive names no record, so some same-credential read must bind the actor's
  // own record id via a sealed, non-echoed, peer-injective self read (JSON `anchorRecordId` or C62 addressed markup
  // record custody); veto-only `custodyRows` widens `all` but never satisfies `recordBound`.
  let recordBound = markup === null
  for (const f of ctx.graph.exchanges) {
    const fk = ck(f)
    if (!pk || fk !== pk || f.origin !== ctx.pf.origin || hasRedirHdr(f)) continue
    if (!f.isReadOperation || !okIds.has(f.exchangeId)) continue
    // R3-05 (C50): a same-credential read's record directly holding a custody anchor is the actor's own row, even when
    // the read names that id (`GET /users/<own id>`); request echo is irrelevant (widening self only fails closed). An
    // exhausted walk could hide such a row, so the self set is unproven: fail closed.
    const rows = custodyRows(f.responseJson, anchorSet)
    if (!rows) return null
    for (const id of rows.direct) all.add(id)
    // BH66: an exhausted id walk could hide a self-read; the self set is unproven, fail closed. `literal`: an
    // operator-filtered self-read still widens self (R3-05 review).
    const idScan = idFreeRead(f, f, ctx, 'literal')
    if (idScan === 'unknown') return null
    const sameActorRead = f.tenant === ctx.tenant && f.canonicalActor === ctx.pf.canonicalActor
    if (idScan === 'bound') {
      if (f.responseJson === undefined && !unboundAddressPeer(f, ctx.graph.exchanges)) {
        const sid = principalSelfIdentity(f, ctx.graph.exchanges, custody, excluded)
        if (sid.kind === 'anchored') {
          if (sameActorRead) recordBound = true
          for (const id of sid.ids) all.add(id)
        }
      }
      continue
    }
    // R3-05 (QA d4b5d17c7): a may-share-address peer escapes the byte-exact endpoint differential; fail closed.
    if (unboundAddressPeer(f, ctx.graph.exchanges)) return null
    // Anchored reads add their differential ids; an unanchored one adds its principal-specific singleton fields (shadow).
    const sid = principalSelfIdentity(f, ctx.graph.exchanges, custody, excluded),
      extra = sid.kind === 'anchored' ? sid.ids : principalShadow(f, ctx.graph.exchanges, excluded)
    if (!extra) return null
    const fToks = requestTokens(f),
      kept = new Set<string>()
    for (const id of extra)
      if (!fToks?.has(id)) {
        all.add(id)
        kept.add(id)
      }
    if (
      sameActorRead &&
      sid.kind === 'anchored' &&
      (f.responseJson === undefined ||
        (fToks !== null &&
          idFreeRead(f, f, ctx, 'filter') === 'free' &&
          anchorRecordId(f.responseJson, sid.anchors, kept, 0)))
    )
      recordBound = true
  }
  return recordBound ? all : null
}
/** Folded markup leaves of `f` read through the sealed view (`null`: unseen, JSON, undecodable or past the budget). */
function markupLeavesOf(f: FactExchange, v: FactCustodyView): ReadonlyMap<string, string> | null {
  const body = f.responseJson === undefined ? v.responseText(f) : null
  const l = body === null ? null : responseLeaves({ body, json: undefined }, 'folded')
  return l?.kind === 'markup' ? l.leaves : null
}
/**
 * FIX-C10V9-RBAC-SERIAL-ID-AND-HTML-ALIVE (c68 W1 custody-anchored 2-read HTML `memberAlive`, kernel side): the id-free
 * markup alive read `a` anchors the actor only when a leaf carries an actor custody anchor (whole folded value; request
 * echoes and excluded values never anchor) that (1) no other reader's ok 2xx read of the same page shows anywhere, with
 * >= 1 distinct keyed principal among them (non-redirect, matching target/body/non-cred headers, distinct credential in
 * the same identity domain), and (2) a second ok 2xx read of that page by the same actor and credential (same session
 * generation, non-redirect, matching target/body/non-cred headers) repeats at the same leaf path: one read, or a
 * nonce-only diff, never anchors. Any unseen page read is unproven. Returns the anchors plus every own leaf value no
 * other reader shows, or `null` (fail closed).
 */
function stableMarkupAliveIds(
  a: FactExchange,
  custody: readonly string[],
  excluded: readonly string[],
  ctx: Ctx,
  // `ck`: transcript-aware credential key; `okIds`: ok-folded 2xx exchanges (both minted once by `aliveSelfIds`).
  { ck, okIds }: { readonly ck: (f: FactExchange) => string; readonly okIds: ReadonlySet<string> },
): ReadonlySet<string> | null {
  const toks = requestTokens(a),
    own = markupLeavesOf(a, ctx.v),
    ak = ck(a)
  if (!toks || !own || !ak || a.canonicalActor === null) return null
  const txFp = new Map<string, string>()
  for (const ex of ctx.transcript) {
    const f = ctx.graph.exchangesById.get(oracleFactId(ex))
    const fp = normStr(ex.credentialFingerprint)
    if (f && fp) txFp.set(f.exchangeId, fp)
  }
  const afp = txFp.get(a.exchangeId) ?? ''
  const anchors = new Set(canonicalCustodyAnchors(custody, [...excluded, ...toks]))
  const others: Array<ReadonlyMap<string, string>> = [],
    twins: Array<ReadonlyMap<string, string>> = []
  let distinctPeer = false
  for (const g of ctx.graph.exchanges) {
    if (g.exchangeId === a.exchangeId || g.origin !== a.origin || !okIds.has(g.exchangeId)) continue
    // Same page: same decoded operation (method + route, bound) and the same concrete path and query.
    if (!(samePathAndQuery(g, a) && bindEvidence([operationRequirement(g, a)]).bound)) continue
    const leaves = markupLeavesOf(g, ctx.v),
      gk = ck(g),
      sameActor = g.canonicalActor === a.canonicalActor
    if (!leaves) return null
    const sameReq =
      sameConcreteTarget(g, a) &&
      sameQueryReading(g.pathAndQuery, a.pathAndQuery) &&
      sameBodyReading(g, a) &&
      sameBodyReading(a, g) &&
      sameSealedBody(ctx.v, g, a) &&
      nonCredHeadersMatch(g, a)
    if (sameActor && gk === ak) {
      if (g.tenant === a.tenant && !hasRedirHdr(g) && sameReq) twins.push(leaves)
      continue
    }
    // Another session of the same actor is neither side; every other reader (anonymous included) is a value peer.
    if (sameActor) continue
    others.push(leaves)
    const gfp = txFp.get(g.exchangeId) ?? ''
    const distinctCred =
      gk.length > 0 &&
      gk !== ak &&
      gk.startsWith('fp:') === ak.startsWith('fp:') &&
      !(afp && gfp && afp === gfp)
    if (
      g.canonicalActor !== null &&
      g.tenant === a.tenant &&
      distinctCred &&
      !hasRedirHdr(g) &&
      sameReq
    )
      distinctPeer = true
  }
  if (!distinctPeer || twins.length === 0) return null
  const peerValues = new Set(others.flatMap(l => [...l.values()]))
  const stable = [...own].filter(
    ([path, v]) => anchors.has(v) && !peerValues.has(v) && twins.some(t => t.get(path) === v),
  )
  if (stable.length === 0) return null
  const ex = new Set(excluded.map(normStr)),
    ids = new Set(stable.map(([, v]) => v))
  for (const v of own.values()) if (!peerValues.has(v) && !ex.has(v)) ids.add(v)
  return ids
}
/** Some record holding a custody anchor directly also carries its own primary / subject id inside the self set. */
function anchorRecordId(
  node: unknown,
  anchors: ReadonlySet<string>,
  ids: ReadonlySet<string>,
  d: number,
): boolean {
  if (d > 4 || !node || typeof node !== 'object') return false
  const vals = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>)
  if (!Array.isArray(node) && vals.some(v => anchors.has(selfIdNorm(v)))) {
    const rec = node as Record<string, unknown>,
      flat = Object.fromEntries(Object.entries(rec).filter(([, v]) => typeof v !== 'object'))
    const pid = readOwnPrimaryId(rec)
    if ((pid && ids.has(pid)) || [...collectSubjectIds(flat)].some(s => ids.has(s))) return true
  }
  return vals.some(v => anchorRecordId(v, anchors, ids, d + 1))
}
/** Primary ids of records holding a custody anchor as an own field (`direct`) or anywhere below (`subtree`). */
interface CustodyRows {
  readonly direct: ReadonlySet<string>
  readonly subtree: ReadonlySet<string>
}
/**
 * pmr-900961faee73 / pmr-b0fdd3c48020: one registered-budget walk (`walkJsonBounded`) for every custody-row question;
 * `null` when the walk is `budget_exhausted` (an unseen anchor may hide an own row, so callers must reject).
 */
function custodyRows(root: unknown, anchors: ReadonlySet<string>): CustodyRows | null {
  const direct = new Set<string>(),
    subtree = new Set<string>()
  if (anchors.size === 0) return { direct, subtree }
  const isAnchor = (v: unknown): boolean => anchors.has(selfIdNorm(v))
  const open: Array<{ readonly rec: Record<string, unknown>; hit: boolean }> = []
  const onLeaf = (v: unknown): void => {
    const top = open[open.length - 1]
    if (top && isAnchor(v)) top.hit = true
  }
  const skipObject = (rec: Record<string, unknown>): boolean => {
    const pid = Object.values(rec).some(isAnchor) ? readOwnPrimaryId(rec) : null
    if (pid) direct.add(pid)
    open.push({ rec, hit: false })
    return false
  }
  const onObjectEnd = (): void => {
    const done = open.pop()
    if (!done?.hit) return
    const pid = readOwnPrimaryId(done.rec)
    if (pid) subtree.add(pid)
    const parent = open[open.length - 1]
    if (parent) parent.hit = true
  }
  const walk = walkJsonBounded(root, leafVisitor(onLeaf, { skipObject, onObjectEnd }))
  return walk.kind === 'complete' ? { direct, subtree } : null
}
/**
 * Control body == probe body except probe host-marker leaves swapped for a benign scalar (no marker: identical).
 * R3-05 (C59 review 11): a leaf the control repeats verbatim from the probe is not decided by the swap and may itself be
 * the in-window authorization change (e.g. a group / ACL reference the actor holds), so every unswapped probe leaf must
 * name the probe's own target: a probe path segment, the page gate's `targetSubject`, or the collection gate's listed
 * pre-existing item. Query values and the codec `args` bind the same way; an undecoded raw body never swaps.
 * QA c60-7250d83ff8: where the codec `args` stand in for the body (GraphQL inline literals, form / text fields: the body
 * is not walked), a failed argument decode on either side (an unparsed document keeps only its `variables`) never swaps.
 */
const swapOnly = (cf: FactExchange, ctx: Ctx, target: WindowTarget): boolean => {
  const [pr, cr] = [ctx.v.requestPayload(ctx.pf), ctx.v.requestPayload(cf)]
  if (unreadable(pr) || unreadable(cr)) return false
  const [p, c] = [pr, cr].map(r => (r.kind === 'wire' ? (r.json ?? r.text) : null))
  const argsCarryBody = ctx.pf.transport === 'graphql' || typeof p === 'string'
  if (argsCarryBody && (!ctx.pf.decodeSucceeded || !cf.decodeSucceeded)) return false
  const mk = ctx.readbackMarker
  const swapped = mk ? markerSwapLeaves(p, c, mk, 0) : -1
  if (mk ? swapped < 0 : canonicalBodyText(p) !== canonicalBodyText(c)) return false
  // Cycle2-L3 PR-2 key binding: a decimal probe-path id names the probe's own record only positionally (no enclosing
  // record) or under a primary-id key (`readOwnPrimaryId`) of the first record; a colliding secondary leaf (`groupId: 12`
  // on `/tickets/12`, a nested `group.id`) never binds. `byValue` = this leaf may bind a decimal path id.
  const bound = (v: unknown, d: number, byValue: boolean): boolean => {
    if (v === null || v === undefined) return true
    if (typeof v !== 'object') {
      const nv = normStr(String(v))
      return (
        (!!mk && typeof v === 'string' && v.includes(mk)) ||
        target.value.has(nv) ||
        (byValue && target.serialPath.has(nv))
      )
    }
    return (
      d < 32 &&
      (Array.isArray(v)
        ? v.every(x => bound(x, d + 1, byValue))
        : Object.entries(v).every(([k, x]) => bound(x, d + 1, byValue && primaryLeaf(k, x))))
    )
  }
  const recordBound = (
    entries: Iterable<readonly [string, unknown]>,
    keyOf: (k: string) => KeySlot,
  ) =>
    [...entries].every(([k, x]) => {
      const s = keyOf(k)
      return bound(x, 1, s.kind === 'positional' || primaryLeaf(s.key, x))
    })
  // Codec `args` carry form fields and every GraphQL variable / inline literal (the document itself is the operation);
  // each arg key is read as a record key or a positional slot by `argKeySlot`.
  const transport = ctx.pf.transport,
    args = ctx.pf.args,
    q = ctx.pf.pathAndQuery.split('#', 1)[0]!.split('?')[1] ?? ''
  return (
    !(typeof p === 'string' && p.trim() && Object.keys(args).length === 0) &&
    recordBound(Object.entries(args), k => argKeySlot(k, transport)) &&
    (argsCarryBody || bound(p, 0, true)) &&
    recordBound(new URLSearchParams(q), k => ({ kind: 'keyed', key: k }))
  )
}
type KeySlot = { readonly kind: 'positional' } | { readonly kind: 'keyed'; readonly key: string }
const isDigits = (s: string): boolean => s.length > 0 && [...s].every(ch => ch >= '0' && ch <= '9')
/**
 * A codec arg key as a record key or a positional slot. REST keys (query / body / form fields) are verbatim. Other codecs
 * drop a batch prefix `<n>.`; GraphQL then keys a variable by its name and a root field's inline argument
 * (`<field>.<arg>`) by `<arg>` (a nested field's argument keeps its full dotted key, so it never reads as a primary id);
 * any other codec's `$<n>` / `<n>` is an argument position.
 */
function argKeySlot(raw: string, transport: FactExchange['transport']): KeySlot {
  if (transport === 'rest') return { kind: 'keyed', key: raw }
  const dot = raw.indexOf('.'),
    key = dot > 0 && isDigits(raw.slice(0, dot)) ? raw.slice(dot + 1) : raw
  if (transport === 'graphql') {
    const parts = key.split('.')
    return { kind: 'keyed', key: parts.length === 2 ? parts[1]! : key }
  }
  return isDigits(key.startsWith('$') ? key.slice(1) : key)
    ? { kind: 'positional' }
    : { kind: 'keyed', key }
}
/** A scalar under `key` the record's own primary id would read (`id` / `_id` / `uuid`; serial-eligible). */
const primaryLeaf = (key: string, v: unknown): boolean =>
  (typeof v === 'string' || typeof v === 'number') && readOwnPrimaryId({ [key]: v }) !== null
const namesSelf = (f: FactExchange, self: ReadonlySet<string>): boolean => {
  const toks = requestTokens(f)
  if (!toks) return true
  for (const id of self) if (toks.has(id)) return true
  return false
}
const wireMinRank = (f: FactExchange): DynamicEffectRank =>
  f.method === 'DELETE' ? 2 : f.isReadOperation ? 0 : 1
const isParam = (s: string): boolean => s.startsWith(':') || (s.startsWith('{') && s.endsWith('}'))
function splitOpTokens(raw: string): Set<string> {
  const tail = raw.slice(raw.lastIndexOf(':') + 1),
    out = new Set<string>()
  let cur = ''
  const flush = (): void => {
    const t = cur.toLowerCase()
    cur = ''
    if (t.length < 4) return
    out.add(t)
    if (t.length >= 5 && t.endsWith('s')) out.add(t.slice(0, -1))
  }
  for (let i = 0; i < tail.length; i += 1) {
    const ch = tail[i]!,
      prev = i > 0 ? tail[i - 1]! : '',
      next = i + 1 < tail.length ? tail[i + 1]! : ''
    if (!isAsciiAlnum(ch)) {
      flush()
      continue
    }
    if (
      cur.length > 0 &&
      isAsciiUpper(ch) &&
      (isAsciiLower(prev) || (isAsciiUpper(prev) && isAsciiLower(next)))
    )
      flush()
    cur += ch
  }
  flush()
  return out
}
/**
 * BH66: under `filter` an id key binds the read when any scalar under it (operator-wrapped `{id:{_eq:x}}`, `_in` arrays)
 * names a non-tenant value; `literal` binds only a scalar directly under the key. An exhausted walk is `unknown`, never
 * id-free. R3-05 review: accept gates use `filter`; the self-set union uses `literal`, since a `bound` read is skipped
 * there and skipping an operator-filtered self-read narrows self (the permissive direction).
 */
type IdScan = 'free' | 'bound' | 'unknown'
type IdBinding = 'filter' | 'literal'
function scanEntityIds(
  node: unknown,
  tenant: string,
  mode: IdBinding,
  idKey = false,
  d = 0,
): IdScan {
  if (typeof node === 'string' || typeof node === 'number') {
    const nv = normStr(String(node))
    return idKey && nv && nv !== tenant ? 'bound' : 'free'
  }
  if (!node || typeof node !== 'object') return 'free'
  if (d > 6) return 'unknown'
  let out: IdScan = 'free'
  for (const [k, v] of Array.isArray(node)
    ? node.map(x => ['', x] as const)
    : Object.entries(node)) {
    const r = scanEntityIds(
      v,
      tenant,
      mode,
      isObjectIdKey(k) || (mode === 'filter' && idKey),
      d + 1,
    )
    if (r === 'bound') return r
    if (r === 'unknown') out = r
  }
  return out
}
function idFreeRead(
  sib: FactExchange,
  pf: FactExchange,
  c: { readonly tenant: string; readonly v: FactCustodyView },
  mode: IdBinding,
  shared?: readonly string[],
): IdScan {
  const tenant = c.tenant,
    pfToks = requestTokens(pf),
    allowed = new Set<string>([tenant])
  for (const raw of shared ?? []) {
    const s = normStr(raw)
    if (s && pfToks?.has(s)) allowed.add(s)
  }
  if (sib.transport === 'rest') {
    const ts = pathSegs(sib.pathTemplate),
      cs = pathSegs(sib.pathAndQuery),
      ids = new Set(sib.objectIds)
    if (ts.length === 0 || ts.length !== cs.length) return 'bound'
    for (let i = 0; i < ts.length; i += 1) {
      if ((isParam(ts[i]!) || ids.has(cs[i]!)) && (i === ts.length - 1 || !allowed.has(cs[i]!)))
        return 'bound'
    }
  }
  const qi = sib.pathAndQuery.indexOf('?')
  if (qi >= 0) {
    const hi = sib.pathAndQuery.indexOf('#', qi),
      qs = hi >= 0 ? sib.pathAndQuery.slice(qi + 1, hi) : sib.pathAndQuery.slice(qi + 1)
    for (const [k, v] of new URLSearchParams(qs)) {
      const nv = normStr(v)
      if (isObjectIdKey(k) && nv && nv !== tenant) return 'bound'
    }
  }
  const req = c.v.requestPayload(sib)
  if (unreadable(req)) return 'unknown'
  const body = scanEntityIds(req.kind === 'wire' ? req.json : undefined, tenant, mode)
  if (body !== 'free') return body
  const sibToks = requestTokens(sib)
  if (!sibToks) return 'unknown'
  return sib.objectIds.every(oid => !sibToks.has(oid) || allowed.has(oid)) ? 'free' : 'bound'
}
function sharesNarrowRouter(sib: FactExchange, pf: FactExchange, routeModuleId?: string): boolean {
  if (sib.transport !== pf.transport || sib.origin !== pf.origin) return false
  const mod = (routeModuleId ?? '').trim()
  if (sib.transport === 'rest') {
    const st = pathSegs(sib.pathTemplate),
      pt = pathSegs(pf.pathTemplate),
      sc = pathSegs(sib.pathAndQuery),
      pc = pathSegs(pf.pathAndQuery)
    if (
      st.length === 0 ||
      st.length > pt.length ||
      sc.length !== st.length ||
      pc.length !== pt.length
    )
      return false
    if (st.length === 1 && pt.length > 1) {
      const segToks = splitOpTokens(st[0]!),
        modToks = splitOpTokens(mod)
      if (mod.length < 4 || modToks.size === 0 || ![...modToks].every(t => segToks.has(t)))
        return false
    }
    return st.every((seg, i) => seg === pt[i] && sc[i] === pc[i])
  }
  if (sib.transport === 'trpc') {
    const sd = sib.opId.lastIndexOf('.'),
      pd = pf.opId.lastIndexOf('.')
    if (
      sd > 0 &&
      pd > 0 &&
      sib.opId.slice(0, sd).toLowerCase() === pf.opId.slice(0, pd).toLowerCase()
    )
      return true
  }
  if (mod.length < 4 || mod.includes('/') || mod.includes('.') || mod.includes(':')) return false
  if (mod.toLowerCase() === sib.transport) return false
  if (
    sib.transport === 'next-action' &&
    (!samePathAndQuery(sib, pf) || !sameQueryReading(sib.pathAndQuery, pf.pathAndQuery))
  )
    return false
  const modToks = splitOpTokens(mod),
    sibToks = splitOpTokens(sib.opId),
    pfToks = splitOpTokens(pf.opId)
  return modToks.size > 0 && [...modToks].every(t => sibToks.has(t) && pfToks.has(t))
}
function collectResponsePrimaryIds(node: unknown, out = new Set<string>(), d = 0): Set<string> {
  if (d > 4 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    for (const x of node) collectResponsePrimaryIds(x, out, d + 1)
    return out
  }
  const rec = node as Record<string, unknown>,
    id = readOwnPrimaryId(rec)
  if (id) {
    out.add(id)
    return out
  }
  for (const v of Object.values(rec)) {
    if (v && typeof v === 'object') collectResponsePrimaryIds(v, out, d + 1)
  }
  return out
}
/**
 * R3-05: whether `r` addresses E's own REST resource in the probe's origin (`collection` = E's collection path,
 * `item` = E's exact item path or, when `subtree` is true on write provenance, a sub-resource below E). `entitySegIdx`
 * pins E's exact segment index in `pf` so repeated serial ids in nested paths (`/orgs/1/projects/1/...`) never bind
 * an ancestor segment; without an index, an ambiguous repeated `eid` fails closed (`'none'`).
 */
function probeEntityAddress(
  r: FactExchange,
  pf: FactExchange,
  eid: string,
  entitySegIdx: number | null,
  subtree = false,
): 'none' | 'collection' | 'item' {
  if (r.transport !== 'rest' || pf.transport !== 'rest' || r.origin !== pf.origin) return 'none'
  const rc = pathSegs(r.pathAndQuery),
    pc = pathSegs(pf.pathAndQuery)
  const i =
    entitySegIdx !== null
      ? pc[entitySegIdx] === eid
        ? entitySegIdx
        : -1
      : pc.indexOf(eid) === pc.lastIndexOf(eid)
        ? pc.indexOf(eid)
        : -1
  if (i < 1 || !pc.slice(0, i).every((seg, k) => rc[k] === seg)) return 'none'
  if (rc.length === i) return 'collection'
  if (rc[i] === eid && (subtree ? rc.length > i : rc.length === i + 1)) return 'item'
  return 'none'
}
/** Subject-id leaf matching `eid` (single-digit serial ids included; zero-regex parity with `collectSubjectIds`). */
function responseNamesSubjectId(node: unknown, eid: string, d = 0): boolean {
  if (d > 6 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => responseNamesSubjectId(x, eid, d + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (
      isSubjectIdKey(k) &&
      (typeof v === 'string' || typeof v === 'number') &&
      normStr(String(v)) === eid
    )
      return true
    if (v && typeof v === 'object' && responseNamesSubjectId(v, eid, d + 1)) return true
  }
  return false
}
/**
 * The first event establishing E decides: a non-read 2xx naming E attributes creation to its actor (another actor's
 * write only when host-ordered before the probe and every non-4xx probe-principal write); an earlier
 * outranking same-tenant substantive 2xx read of E's own resource carrying E as a record primary id proves E
 * pre-existed, but only before ANY non-4xx write of the probe principal (an opaque earlier create could have minted E).
 */
function entityCreatedByAttacker(ctx: Ctx, entityId: string, entitySegIdx: number | null): boolean {
  // DV8: a broker-scrubbed fact (no credential headers) keys by its transcript fingerprint, as at hasContradictingMember-
  // Success; any transcript copy sharing the probe's credential id or fingerprint is the probe principal (fail closed).
  const pk = credId(ctx.probe, ctx.pf),
    pfp = normStr(ctx.probe.credentialFingerprint),
    ck = txCredKey(ctx),
    probeTx = new Set<string>()
  for (const ex of ctx.transcript) {
    const f = ctx.graph.exchangesById.get(oracleFactId(ex))
    const fp = normStr(ex.credentialFingerprint)
    if (f && ((pk && credId(ex, f) === pk) || (pfp && fp === pfp))) probeTx.add(f.exchangeId)
  }
  const byProbe = (f: FactExchange): boolean =>
    f.canonicalActor === ctx.pf.canonicalActor ||
    Boolean(pk && ck(f) === pk) ||
    probeTx.has(f.exchangeId)
  const mayMint = (f: FactExchange): boolean =>
    !f.isReadOperation && byProbe(f) && !outcomeIsClientRejection(foldStatus(f.status))
  // R3-05 review: the read must be host-ordered before EVERY non-4xx probe write (subsumes the old iteration-order
  // `probeWrote` latch); a create sent before the read but completing after it (a straddle) may have minted E first.
  const probeWrites = ctx.graph.exchanges.filter(mayMint)
  const namesE = (f: FactExchange): boolean =>
    f.objectIds.includes(entityId) ||
    collectSubjectIds(f.responseJson).has(entityId) ||
    responseNamesSubjectId(f.responseJson, entityId)
  for (const f of ctx.graph.exchanges) {
    if (f.isReadOperation) {
      const rk = ck(f)
      if (
        ctx.v.before(f, ctx.pf) &&
        probeWrites.every(w => ctx.v.before(f, w)) &&
        isOk2xx(f) &&
        isSubstantiveSuccess(f) &&
        !f.isAnonymous &&
        f.tenant === ctx.tenant &&
        ctx.atLeast(f.role) &&
        f.canonicalActor !== null &&
        !byProbe(f) &&
        // R3-05 review (DV8): distinctness only within one identity domain; a fingerprint-only read vs a header-only
        // probe (or the reverse) is incomparable and never proves a distinct principal.
        Boolean(pk && rk && rk !== pk) &&
        (rk.startsWith('fp:') ? pfp !== '' : principalCredParity(f, ctx.pf) === 'distinct') &&
        probeEntityAddress(f, ctx.pf, entityId, entitySegIdx) !== 'none' &&
        collectResponsePrimaryIds(f.responseJson).has(entityId)
      )
        return false
      continue
    }
    if (!isOk2xx(f) || !namesE(f)) continue
    // R3-05 (C10v9 review): another actor's write settles E only for a same-tenant non-anonymous principal; on REST
    // probes, only on E's own resource (item/subtree by path, or collection create whose primary id is E — never a
    // cross-type, non-REST, ancestor-segment, or foreign-key/subject-id collision).
    if (!byProbe(f)) {
      if (f.isAnonymous || f.tenant !== ctx.tenant || f.canonicalActor === null) continue
      if (ctx.pf.transport === 'rest') {
        const addr = probeEntityAddress(f, ctx.pf, entityId, entitySegIdx, true)
        if (
          addr === 'none' ||
          (addr === 'collection' && !collectResponsePrimaryIds(f.responseJson).has(entityId))
        )
          continue
      }
    }
    // R3-05 review (QA 8e3ea2a05): like the pre-existence read, another actor's write settling E (item/subtree or
    // collection) must be host-ordered before the probe and EVERY non-4xx probe-principal write; a collection write
    // may be a bulk PATCH/PUT, read-over-POST array, upsert, or find-or-create returning an E minted by an earlier or
    // straddling opaque / Location-header probe create.
    return byProbe(f) || !(ctx.v.before(f, ctx.pf) && probeWrites.every(w => ctx.v.before(f, w)))
  }
  return false
}
function findExistingCollectionTarget(
  ownSib: FactExchange,
  ctx: Ctx,
  self: ReadonlySet<string>,
  custody: readonly string[] | undefined,
  probeEffectRank: DynamicEffectRank,
  shared?: readonly string[],
  wantEid?: string,
): string | null {
  if (self.size === 0 || namesSelf(ctx.pf, self)) return null
  const itemIds = collectCollectionItemPrimaryIds(ownSib.responseJson)
  if (itemIds.size === 0) return null
  // R3-05 (C50): an anchored read's own id may be a session / profile id, not the user id; a pre-probe listed row
  // carrying the actor's custody anchor is the actor's own row (self-mutation), never a non-self target.
  const ownRows = custodyRows(
    ownSib.responseJson,
    new Set(canonicalCustodyAnchors(custody, [ctx.tenant])),
  )
  if (!ownRows) return null
  const respIds = collectResponsePrimaryIds(ctx.pf.responseJson)
  const allowEmptyDel =
    probeEffectRank === 2 &&
    ctx.pf.method === 'DELETE' &&
    ctx.pf.responseJson == null &&
    ctx.v.responseText(ctx.pf)?.trim() === ''
  if (respIds.size === 0 && !allowEmptyDel) return null
  for (const pid of respIds) if (!itemIds.has(pid)) return null
  const excluded = new Set<string>(
    [
      ctx.tenant,
      normStr(ctx.pf.canonicalActor),
      normStr(ctx.probe.actorPersona),
      ...self,
      ...ownRows.subtree,
      ...(shared ?? []).map(normStr),
    ].filter(Boolean),
  )
  const isRest = ownSib.transport === 'rest' && ctx.pf.transport === 'rest'
  const sc = isRest ? pathSegs(ownSib.pathAndQuery) : [],
    pc = isRest ? pathSegs(ctx.pf.pathAndQuery) : []
  if (isRest && (ownSib.pathTemplate === ctx.pf.pathTemplate || pc.length !== sc.length + 1))
    return null
  const restItemSeg = isRest ? pc[sc.length]! : null
  const pfToks = requestTokens(ctx.pf),
    want = normStr(wantEid)
  for (const id of itemIds) {
    // Cycle2-L3 PR-2: a REST item binds by its exact path position, so a one-digit serial id (`isSerialEntityId`, via
    // `readOwnPrimaryId`) is admitted there; a non-REST id binds only through request tokens and stays >= 2 chars.
    if ((restItemSeg === null && id.length < 2) || excluded.has(id) || (want && id !== want))
      continue
    if (respIds.size > 0 && !respIds.has(id)) continue
    const bound = restItemSeg !== null ? restItemSeg === id : !!pfToks?.has(id)
    if (bound && !entityCreatedByAttacker(ctx, id, isRest ? sc.length : null)) return id
  }
  return null
}
function scopeACoversProbe(sib: FactExchange, pf: FactExchange, eid: string): boolean {
  if (sib.transport !== 'rest' || pf.transport !== 'rest' || !sib.isReadOperation) return false
  const sc = pathSegs(sib.pathAndQuery),
    pc = pathSegs(pf.pathAndQuery)
  return (
    sc.length >= 2 &&
    sc[sc.length - 1] === eid &&
    sc.length <= pc.length &&
    sc.every((s, i) => s === pc[i])
  )
}
/**
 * C62-W1-K3 write-ancestor tier (open-read / bit-gated-write apps): the actor's denied sibling WRITE is on E itself and
 * the DELETE probe (caller-gated: rank 2, durable delete custody) addresses ONE literal facet segment directly below E on the same concrete REST ancestor (template and
 * concrete segments equal up to E, E once per side). A collection item below E (`/E/items/:id`, >= 2 segments) is a
 * distinct resource with its own ACL and a sibling child write (`/E/a` vs `/E/b`) is heterogeneous: neither is covered
 * (R3-05 C32 P0-1).
 */
function writeAncestorCoversProbe(sib: FactExchange, pf: FactExchange, eid: string): boolean {
  if (sib.transport !== 'rest' || pf.transport !== 'rest' || sib.isReadOperation) return false
  const segs = (f: FactExchange): [string[], string[]] => [
    pathSegs(f.pathAndQuery),
    pathSegs(f.pathTemplate),
  ]
  const [sc, st] = segs(sib),
    [pc, pt] = segs(pf)
  const i = pc.indexOf(eid)
  if (i < 1 || pc.lastIndexOf(eid) !== i || sc.indexOf(eid) !== i || sc.length !== i + 1)
    return false
  if (pc.length !== i + 2 || st.length !== sc.length || pt.length !== pc.length) return false
  if (isParam(pt[i + 1]!) || pf.objectIds.includes(pc[i + 1]!)) return false
  return pc.slice(0, i + 1).every((seg, k) => seg === sc[k] && pt[k] === st[k])
}
/**
 * C62-W1-K3 self-scoped probe veto (zero wordlist): a write-ancestor probe never binds a principal-relative target. The
 * probe request or response names an actor self id, OR a 2xx read that may address the probe (`mayShareAddress`: any
 * reading of a repeated query key) carries one, OR two distinct principals' 2xx reads of that address differ (a
 * session-resolved alias shows each viewer itself).
 */
/** The request or any response leaf names an actor self id (an exhausted leaf walk is unproven: named). */
function factNamesSelf(f: FactExchange, self: ReadonlySet<string>, v: FactCustodyView): boolean {
  const vals = leafValues(f, v)
  return namesSelf(f, self) || !vals || [...self].some(id => vals.has(id))
}
function selfScopedProbe(ctx: Ctx, self: ReadonlySet<string>): boolean {
  if (factNamesSelf(ctx.pf, self, ctx.v)) return true
  const views = new Map<string, string>()
  for (const f of ctx.graph.exchanges) {
    const addr = f.origin === ctx.pf.origin && mayShareAddress(f.pathAndQuery, ctx.pf.pathAndQuery)
    if (!f.isReadOperation || !addr) continue
    if (!isOk2xx(f)) continue
    if (factNamesSelf(f, self, ctx.v) || f.canonicalActor === null) return true
    const view = [...(leafValues(f, ctx.v) ?? [])].sort().join('\u0000')
    for (const [actor, v] of views) if (actor !== f.canonicalActor && v !== view) return true
    views.set(f.canonicalActor, view)
  }
  return false
}
function validateServerPageGate(p: ServerPageGatePremise, ctx: Ctx): DynamicCheckResult {
  if (p.routeExclusiveVerified !== true)
    return no('unverified_role_restriction_premise', 'routeExclusiveVerified: true required')
  if (ctx.pf.isReadOperation)
    return no('page_gate_probe_is_read', 'server_page_gate requires non-read probe')
  const aSub = normStr(p.actorSubject),
    tSub = normStr(p.targetSubject)
  if (aSub.length < 2 || aSub === tSub || requestTokens(ctx.pf)?.has(aSub) !== false) {
    return no('page_gate_self_mutation', 'server_page_gate requires non-self attested actorSubject')
  }
  const tx = indexTx(ctx.graph, ctx.transcript),
    own = getTx(tx, p.ownerPageId, ctx.probe.exchangeId),
    mem = getTx(tx, p.memberDeniedPageId, ctx.probe.exchangeId)
  const direct = !!own && pageAddressesProbe(own.fact, ctx.pf)
  // DJ-VIS S1: a page whose one `<form>` posts to the probe gates it (CE-5 / CE-6 bound in the kernel leaf).
  const ck = txCredKey(ctx),
    memKey = credId(ctx.probe, ctx.pf),
    ownKey = own ? ck(own.fact) : ''
  const peer = (f: FactExchange) =>
    !f.isAnonymous &&
    f.tenant === ctx.tenant &&
    ctx.atLeast(f.role) &&
    ![memKey, ownKey].includes(ck(f))
  const memberPages = ctx.graph.exchanges.filter(f => ck(f) === memKey)
  const viaForm =
    !direct &&
    !!own &&
    !!mem &&
    htmlFormAddressesProbe(
      own.fact,
      mem.fact,
      ctx.pf,
      ctx.v,
      memberPages,
      ctx.graph.exchanges.filter(peer),
    )
  const ownHtml = own ? ctx.v.responseText(own.fact) : null
  if (own && !direct && !viaForm && ownHtml !== null && htmlFormScopes(ownHtml).length > 0)
    return no('page_gate_form_unbound', 'ownerPage form does not bind the probe')
  if (
    !own ||
    !own.fact.isReadOperation ||
    !(direct || viaForm) ||
    isAnonExchange(own.ex) ||
    own.fact.tenant !== ctx.tenant ||
    !ctx.atLeast(own.ex.actorRole) ||
    !distinctPrincipal(own, ctx.probe, ctx.pf) ||
    hasRedirHdr(own.fact) ||
    !outcomeIsOk(foldOutcome(own.fact)) ||
    !isSubstantiveSuccess(own.fact)
  ) {
    return no('page_gate_owner_not_ok', 'ownerPage not a substantive 200')
  }
  const soft = mem && !isPageGateDenied(mem.fact, ctx.v) ? softDeniedTemplate(mem, ctx) : null
  if (
    !mem ||
    mem.ex.exchangeId === own.ex.exchangeId ||
    !mem.fact.isReadOperation ||
    !(
      (viaForm || pageAddressesProbe(mem.fact, ctx.pf)) &&
      bindEvidence([operationRequirement(own.fact, mem.fact)]).bound
    ) ||
    !sameBodyReading(own.fact, mem.fact) ||
    !sameBodyReading(mem.fact, own.fact) ||
    !sameSealedBody(ctx.v, own.fact, mem.fact) ||
    !nonCredHeadersMatch(own.fact, mem.fact) ||
    isAnonExchange(mem.ex) ||
    mem.fact.tenant !== ctx.tenant ||
    mem.fact.canonicalActor !== ctx.pf.canonicalActor ||
    !sameCred(mem, ctx.probe, ctx.pf) ||
    (soft === null && !isPageGateDenied(mem.fact, ctx.v))
  ) {
    return no('page_gate_member_not_denied', 'memberDeniedPage not denied')
  }
  if (!ctx.v.before(own.fact, ctx.pf) || !ctx.v.before(mem.fact, ctx.pf)) {
    return no('denial_witness_not_before_probe', 'page gate witnesses must precede probe')
  }
  const alive = resolveAlive(tx, p.memberAliveId, mem.fact, ctx)
  if (!alive) return no('denial_witness_session_unproven', 'post-denial memberAlive 2xx required')
  const self = aliveSelfIds(alive, p, ctx)
  if (!self || self.has(tSub) || namesSelf(ctx.pf, self))
    return no('page_gate_self_mutation', 'memberAlive self-identity unanchored or named by probe')
  const normPageTarget = (pq: string): string => {
    const b = basePath(pq)
    let end = b.length
    while (end > 0 && b[end - 1] === '/') end -= 1
    return `${b.slice(0, end) || '/'}${pq.slice(b.length)}`
  }
  const pageOk = (f: FactExchange) =>
    f.exchangeId !== mem.fact.exchangeId &&
    f.isReadOperation &&
    (samePathAndQuery(f, mem.fact) ||
      (normStr(f.origin) === normStr(mem.fact.origin) &&
        mayShareAddress(normPageTarget(f.pathAndQuery), normPageTarget(mem.fact.pathAndQuery)))) &&
    !isPageGateDenied(f, ctx.v) &&
    (soft === null || softTemplateOf(f) !== soft)
  if (hasContradictingMemberSuccess(ctx, pageOk)) {
    return no('page_gate_member_not_denied', 'contradicting 2xx on page')
  }
  const excl = new Set([own.fact.exchangeId, mem.fact.exchangeId, ctx.pf.exchangeId])
  if (hasInterveningWindowMutation(ctx, [own.fact, mem.fact], excl, p, self, [p.targetSubject])) {
    return WINDOW_MUTATION
  }
  return OK
}
/**
 * FIX-C10V16-P0-2A (zero wordlist): a member REST `400` is a principal-dependent refusal only when the outranking owner's
 * identical request (same operation, concrete target, sealed body and non-credential headers: checked by the caller)
 * is served a `2xx` strictly AFTER it, with no possibly-committed mutation between the two. The owner replay then shows
 * the request well-formed in the very state that refused the member, so a create-then-duplicate or malformed-input
 * `400` never qualifies. The `400` body must be a whole sealed JSON object repeating no key and carrying no typed
 * (unauthenticated) denial, and the member's credential is never served a `2xx` on that operation anywhere in the run.
 */
function isPairedRole400(own: FactExchange, mem: FactExchange, ctx: Ctx): boolean {
  const wire = foldStatus(mem.status)
  // The wire `400` fold only (`422` is a well-formed refusal); a typed envelope denial here is never `forbidden` (that
  // is the strict leg), so it is an unauthenticated / other typed refusal and never credits.
  if (wire.kind !== 'refused' || wire.refusal !== 'validation' || wire.wellFormed) return false
  if (mem.isMasked || mem.hasTypedDenialError || hasRedirHdr(mem) || !isOk2xx(own)) return false
  const body = ctx.v.responseText(mem),
    json = body === null || repeatsJsonKey(body) ? undefined : asJson(body)
  if (!json || typeof json !== 'object' || Array.isArray(json) || !ctx.v.before(mem, own))
    return false
  for (const mut of ctx.graph.interveningMutations) {
    if (mut.exchangeId === own.exchangeId || mut.exchangeId === mem.exchangeId) continue
    const mf = ctx.graph.exchangesById.get(mut.exchangeId)
    if (!mf || ctx.v.mayLieIn(mf, mem, own, [])) return false
  }
  const pk = credId(ctx.probe, ctx.pf),
    ck = txCredKey(ctx)
  if (carriesForeignMintedMaterial(mem, ctx, pk)) return false
  // c60-973fc9351e: only an observed contradicting operation clears a member-credential 2xx; an unobserved one may be
  // the very operation the member was served, so it keeps the veto (missing evidence never lifts it). R3-05 review: a
  // REST router serves by method + target, never by body, so a member 2xx whose body-blind request binds the 400's
  // operation is that operation whatever its body sniffs as (a JSON-RPC / GraphQL envelope decodes another opId).
  return ctx.graph.exchanges.every(f => {
    if (ck(f) !== pk || !isHttp2xx(f.status)) return true
    if (bindEvidence([operationRequirement(mem, { ...f, requestBody: null })]).bound) return false
    const op = bindEvidence([operationRequirement(mem, f)])
    return !op.bound && op.kind === 'contradicted'
  })
}
function validateDynamicSiblingDenial(
  p: DynamicSiblingDenialPremise,
  ctx: Ctx,
): DynamicCheckResult {
  if (ctx.pf.isReadOperation || (p.probeEffectRank !== 1 && p.probeEffectRank !== 2)) {
    return no('sibling_probe_is_read', 'probe must write')
  }
  if (p.sibEffectRank !== 0 && p.sibEffectRank !== 1 && p.sibEffectRank !== 2)
    return no('non_monotonic_sibling_effect_rank', 'invalid rank')
  const tx = indexTx(ctx.graph, ctx.transcript),
    own = getTx(tx, p.ownerSibId, ctx.probe.exchangeId),
    mem = getTx(tx, p.memberSibId, ctx.probe.exchangeId)
  if (!own || !mem || own.ex.exchangeId === mem.ex.exchangeId)
    return no('sibling_witness_not_found', 'ownerSibId and memberSibId required')
  const typedDenial = isStrictAuthzDenial(mem.fact) || isWire401Denial(mem.fact)
  const role400 = !typedDenial && isPairedRole400(own.fact, mem.fact, ctx)
  const soft = typedDenial || role400 ? null : softDeniedTemplate(mem, ctx)
  if (
    own.fact.origin !== ctx.pf.origin ||
    mem.fact.origin !== ctx.pf.origin ||
    own.fact.operationKey !== mem.fact.operationKey ||
    own.fact.operationKey === ctx.pf.operationKey ||
    !sameConcreteTarget(own.fact, mem.fact) ||
    // QA 4c9322568: both siblings carry one decoded query & body reading symmetrically (dup/case/numeral folds never pass).
    !sameQueryReading(own.fact.pathAndQuery, mem.fact.pathAndQuery) ||
    !sameBodyReading(own.fact, mem.fact) ||
    !sameBodyReading(mem.fact, own.fact) ||
    !sameSealedBody(ctx.v, own.fact, mem.fact) ||
    !nonCredHeadersMatch(own.fact, mem.fact)
  ) {
    return no('sibling_witness_target_mismatch', 'siblings not ONF-identical')
  }
  if (
    isAnonExchange(own.ex) ||
    own.fact.tenant !== ctx.tenant ||
    !ctx.atLeast(own.ex.actorRole) ||
    !distinctPrincipal(own, ctx.probe, ctx.pf) ||
    !outcomeIsOk(foldOutcome(own.fact)) ||
    !(isSubstantiveSuccess(own.fact) || ownerWriteStateDelta(ctx.graph, own.fact, ctx.pf))
  ) {
    // C68-W2-K2 (h3): a body-less owner write with no durable readback delta is a soft_2xx, never an owner control.
    return no('sibling_owner_not_ok', 'ownerSib not privileged 2xx')
  }
  if (
    isAnonExchange(mem.ex) ||
    mem.fact.tenant !== ctx.tenant ||
    mem.fact.canonicalActor !== ctx.pf.canonicalActor ||
    !sameCred(mem, ctx.probe, ctx.pf) ||
    (!typedDenial && !role400 && soft === null)
  ) {
    return no('sibling_witness_not_authz_denied', 'memberSib not denied')
  }
  if (!ctx.v.before(own.fact, ctx.pf) || !ctx.v.before(mem.fact, ctx.pf)) {
    return no('denial_witness_not_before_probe', 'sibling witnesses must precede probe')
  }
  const alive = resolveAlive(tx, p.memberAliveId, mem.fact, ctx)
  if (!alive) return no('denial_witness_session_unproven', 'post-denial memberAlive 2xx required')
  const contradicts = (f: FactExchange): boolean =>
    f.operationKey === mem.fact.operationKey && (soft === null || softTemplateOf(f) !== soft)
  if (hasContradictingMemberSuccess(ctx, contradicts)) {
    return no('sibling_witness_not_authz_denied', 'contradicting sibling 2xx')
  }
  const excl = new Set([own.fact.exchangeId, mem.fact.exchangeId, ctx.pf.exchangeId])
  const self = aliveSelfIds(alive, p, ctx)
  const listed =
    self && p.scope === 'collection_read_gate'
      ? findExistingCollectionTarget(
          own.fact,
          ctx,
          self,
          p.actorCustody,
          p.probeEffectRank,
          p.sharedScopeIds,
          p.entityId,
        )
      : null
  // same_owner_entity E must later sit on the probe path (scopeACoversProbe), so naming it here widens nothing.
  const tIds = [listed, p.scope === 'same_owner_entity' ? p.entityId : null]
  if (hasInterveningWindowMutation(ctx, [own.fact, mem.fact], excl, p, self, tIds)) {
    return WINDOW_MUTATION
  }
  const gap401 =
    isStrictAuthzDenial(mem.fact) || role400 || soft !== null
      ? null
      : guarded401DenialGap(own.fact, mem.fact, alive.fact, ctx.pf, ctx.graph.exchanges)
  if (gap401) return no('sibling_401_denial_unguarded', gap401)
  if (
    p.scope === 'collection_read_gate' &&
    (!mem.fact.isReadOperation || !own.fact.isReadOperation)
  ) {
    return no('sibling_not_collection_read_gate', 'collection_read_gate requires read sibling')
  }
  const effSib = Math.max(p.sibEffectRank, wireMinRank(mem.fact))
  if (
    (mem.fact.isReadOperation && p.sibEffectRank !== 0) ||
    (!mem.fact.isReadOperation && p.sibEffectRank === 0)
  ) {
    return no('non_monotonic_sibling_effect_rank', 'sibEffectRank vs op class')
  }
  if (p.scope === 'same_owner_entity') {
    const eid = normStr(p.entityId)
    const memSegs = mem.fact.transport === 'rest' ? pathSegs(mem.fact.pathAndQuery) : []
    const entitySegIdx =
      mem.fact.transport === 'rest' &&
      ctx.pf.transport === 'rest' &&
      memSegs[memSegs.length - 1] === eid
        ? memSegs.length - 1
        : null
    if (
      !self ||
      !isSerialEntityId(eid) ||
      (p.actorCustody ?? []).some(c => normStr(c) === eid) ||
      eid === ctx.tenant ||
      eid === normStr(ctx.pf.canonicalActor) ||
      eid === normStr(ctx.probe.actorPersona) ||
      self.has(eid) ||
      namesSelf(ctx.pf, self) ||
      !requestTokens(mem.fact)?.has(eid) ||
      !requestTokens(ctx.pf)?.has(eid) ||
      entityCreatedByAttacker(ctx, eid, entitySegIdx) ||
      (!mem.fact.isReadOperation && selfScopedProbe(ctx, self))
    ) {
      return no('sibling_entity_not_bound_by_probe', 'E unbound or self-scoped')
    }
    // R3-05: write-ancestor = rank-2 DELETE (delete custody); `POST /E/labels` is the sub-collection's ACL, not E's.
    const del = p.probeEffectRank === 2 && ctx.pf.method === 'DELETE'
    const covers = mem.fact.isReadOperation
      ? scopeACoversProbe(mem.fact, ctx.pf, eid)
      : del && writeAncestorCoversProbe(mem.fact, ctx.pf, eid)
    if (effSib > p.probeEffectRank || !covers) {
      return no('non_monotonic_sibling_effect_rank', 'sibling does not cover probe')
    }
    return OK
  }
  if (p.scope === 'collection_read_gate') {
    // R3-05 D1: a denied ID-free listing proves no item-read or open-field-write ACL; only a durable delete is gated.
    if (p.probeEffectRank !== 2 || (ctx.pf.transport === 'rest' && ctx.pf.method !== 'DELETE')) {
      return no(
        'sibling_not_collection_read_gate',
        'collection_read_gate licenses only a durable delete',
      )
    }
    if (!self) {
      return no('sibling_not_collection_read_gate', 'no attested self')
    }
    const existing = findExistingCollectionTarget(
      own.fact,
      ctx,
      self,
      p.actorCustody,
      p.probeEffectRank,
      p.sharedScopeIds,
      p.entityId,
    )
    return effSib === 0 &&
      existing !== null &&
      idFreeRead(mem.fact, ctx.pf, ctx, 'filter', p.sharedScopeIds) === 'free' &&
      sharesNarrowRouter(mem.fact, ctx.pf, p.routeModuleId)
      ? OK
      : no('sibling_not_collection_read_gate', 'gate unproven')
  }
  return no('invalid_dynamic_sibling_scope', 'unsupported dynamic_sibling_denial scope')
}
export function validateDynamicPremise(
  p: DynamicRolePremise,
  raw: DynamicPremiseContext,
): DynamicCheckResult {
  const ctx = sealCtx(withAttestedCarriers(raw, p.attestedAuthHeaders))
  if (!ctx) return UNSEALED
  if (p.kind === 'server_page_gate') return validateServerPageGate(p, ctx)
  if (p.kind === 'dynamic_sibling_denial') return validateDynamicSiblingDenial(p, ctx)
  if (p.kind === 'wire_role_dominance') return evaluateWireRoleDominancePremise(p, ctx)
  if (p.kind === 'write_field_mask') return validateWriteFieldMask(p, ctx)
  if (p.kind === 'visibility_item_collection_parity') {
    const memKey = credId(ctx.probe, ctx.pf),
      ck = txCredKey(ctx),
      { exchanges, interveningMutations: muts } = ctx.graph
    return validateVisibilityItemCollectionParity(p, ctx, (o, m, a) =>
      isPairedRole404(o, m, a, exchanges, ctx.v, muts, memKey, ck, f =>
        carriesForeignMintedMaterial(f, ctx, memKey),
      ),
    )
  }
  const memberSuccess = (m: (f: FactExchange) => boolean) => hasContradictingMemberSuccess(ctx, m)
  return validateSameHandlerReadFraming(p, ctx, memberSuccess)
}
const bindsEntity = (f: FactExchange, eid: string): boolean =>
  !!requestTokens(f)?.has(eid) ||
  f.objectIds.includes(eid) ||
  collectSubjectIds(f.responseJson).has(eid)
export function verifyDynamicReadback(
  p: DynamicRolePremise,
  rawCtx: DynamicPremiseContext,
  before: Ex,
  rawBF: FactExchange,
  after: Ex,
  rawAF: FactExchange,
  delEffect: boolean,
): DynamicCheckResult {
  if (p.kind === 'same_handler_read_framing')
    return no('read_framing_probe_not_read', 'read premise licenses no write readback')
  if (p.kind === 'visibility_item_collection_parity')
    return no('visibility_read_probe_not_read', 'read premise licenses no write readback')
  const ctx = sealCtx(withAttestedCarriers(rawCtx, p.attestedAuthHeaders))
  if (!ctx) return UNSEALED
  const bF = ctx.graph.exchangesById.get(rawBF.exchangeId) ?? rawBF,
    aF = ctx.graph.exchangesById.get(rawAF.exchangeId) ?? rawAF
  if (!bF.isReadOperation || !aF.isReadOperation) {
    return no('readback_operation_mismatch', 'dynamic premise readback requires reads')
  }
  if (
    delEffect &&
    (bF.canonicalActor === null ||
      bF.canonicalActor !== aF.canonicalActor ||
      !distinctPrincipal({ ex: before, fact: bF }, ctx.probe, ctx.pf) ||
      !sameCred({ ex: before, fact: bF }, after, aF))
  ) {
    return no('readback_persona_mismatch', 'readback not owner session')
  }
  if (p.kind === 'wire_role_dominance')
    return verifyWireRoleDominanceReadback(p, ctx.pf, bF, aF, delEffect)
  if (p.kind === 'write_field_mask') {
    const [b, a] = [
      { ex: before, fact: bF },
      { ex: after, fact: aF },
    ]
    return verifyFieldMaskReadback(p, ctx, b, a, delEffect)
  }
  const tx = indexTx(ctx.graph, ctx.transcript),
    alive = getTx(tx, p.memberAliveId, ctx.probe.exchangeId),
    self = alive ? aliveSelfIds(alive, p, ctx) : null
  if (p.kind === 'server_page_gate') {
    const rows = custodyRows(
      bF.responseJson,
      new Set(canonicalCustodyAnchors(p.actorCustody, [ctx.tenant])),
    )
    if (!rows)
      return no('page_gate_self_mutation', 'readback custody walk exhausted: own row unproven')
    return !self ||
      namesSelf(bF, self) ||
      namesSelf(aF, self) ||
      rows.subtree.has(normStr(p.targetSubject))
      ? no('page_gate_self_mutation', 'readback must be non-self')
      : OK
  }
  if (p.probeEffectRank === 2 && !delEffect)
    return no('non_monotonic_sibling_effect_rank', 'rank-2 probe requires durable delete readback')
  if (p.scope === 'same_owner_entity') {
    const eid = normStr(p.entityId)
    // C62-W1-K3: a write-ancestor readback never binds (request or response) through the actor's own record.
    if (
      p.sibEffectRank > 0 &&
      (!self || factNamesSelf(bF, self, ctx.v) || factNamesSelf(aF, self, ctx.v))
    )
      return no('sibling_entity_not_bound_by_probe', 'write-ancestor readback must be non-self')
    return bindsEntity(bF, eid) &&
      (delEffect ? !!requestTokens(aF)?.has(eid) : bindsEntity(aF, eid))
      ? OK
      : no('sibling_entity_not_bound_by_probe', 'before/after readback must bind entity E')
  }
  const own = getTx(tx, p.ownerSibId, ctx.probe.exchangeId)
  if (!own || !self)
    return no('sibling_not_collection_read_gate', 'ownerSib required for collection readback')
  const existing = findExistingCollectionTarget(
    own.fact,
    ctx,
    self,
    p.actorCustody,
    p.probeEffectRank,
    p.sharedScopeIds,
    p.entityId,
  )
  const sameOwnerSession =
    !isAnonExchange(before) &&
    !isAnonExchange(after) &&
    ctx.atLeast(after.actorRole) &&
    distinctPrincipal({ ex: after, fact: aF }, ctx.probe, ctx.pf) &&
    bF.canonicalActor === aF.canonicalActor &&
    sameCred({ ex: before, fact: bF }, after, aF)
  // R3-05 D1: collection_read_gate licenses only a durable delete (validateDynamicSiblingDenial), never a rank-1 write.
  if (!delEffect)
    return no('sibling_not_collection_read_gate', 'collection readback requires durable delete')
  const delBound =
    existing !== null &&
    bindsEntity(bF, existing) &&
    collectResponsePrimaryIds(bF.responseJson).has(existing) &&
    !!requestTokens(aF)?.has(existing)
  return sameOwnerSession && delBound
    ? OK
    : no('sibling_not_collection_read_gate', 'delete readback unbound')
}

/**
 * H3-P11 (veto polarity): the prober's wire-attested identity values, which no disposable-twin fixture mint may name:
 * every principal-specific singleton leaf (the same-endpoint peer differential of {@link principalShadow}: tenant-shared
 * fields drop out, peerless keeps all) of any response served to the probe's persona or credential other than the probe
 * itself (the claimed effect). Tenant and role strings and whitespace-bearing text are never identity. `null` when a shadow is unproven (unseen response, walk budget): fail closed.
 */
export function proberIdentityValues(
  graph: EvidenceFactGraph,
  pf: FactExchange,
  tenant: string,
): ReadonlySet<string> | null {
  const pk = principalCredKey(pf),
    excluded = [tenant, ...graph.exchanges.map(f => f.role ?? '')],
    out = new Set<string>()
  for (const f of graph.exchanges) {
    const own =
      (pf.canonicalActor !== null && f.canonicalActor === pf.canonicalActor) ||
      (pk !== '' && principalCredKey(f) === pk)
    if (f === pf || !own) continue
    const s = principalShadow(f, graph.exchanges, excluded)
    if (s === null) return null
    // A principal reference is a handle (id, login, mailbox): whitespace-bearing free text (a title) never is. R3-05
    // review: a single-character handle (serial user id `7`) is still identity (an over-veto only costs recall).
    for (const v of s) if ([...v].every(c => c.trim() !== '')) out.add(v)
  }
  return out
}

/**
 * R3-05 P0 1accfb5fee7e: the caller calibration `D_cal` the generic read-BFLA confirm may excuse. Only a validated
 * `same_handler_read_framing` premise licenses a container-diff one, and only its own: `D_cal` of its owner read vs the
 * probe, outside which it proved an owner-first canary. DJ-SDR S1: a validated `visibility_item_collection_parity`
 * premise licenses exactly the leaf-diff `D_cal` its own record parity used (`deriveVisibilityCalibration`, the single
 * source Gate 1 consumed, over the same attested, sealed context). Every other premise (`whitebox_guard`,
 * `schema_role_annotation`, ...) is uncalibrated (exact JSON equality). Call only after the premise validated.
 */
export function validatedPremiseCalibration(
  premise: { readonly kind: string } | null | undefined,
  raw: DynamicPremiseContext,
  probeFact: FactExchange,
  privFact: FactExchange,
): ValidatedPremiseCalibrationResult {
  const none: ValidatedPremiseCalibrationResult = { diff: 'container', dcal: NO_CALIBRATION }
  if (!premise || !isDynamicRolePremise(premise)) return none
  if (premise.kind === 'same_handler_read_framing') {
    const own = raw.transcript.filter(e => e.exchangeId === premise.ownerReadId)
    const fact = own.length === 1 ? raw.graph.exchangesById.get(oracleFactId(own[0]!)) : undefined
    const dcal = fact
      ? sharedCallerCalibration(fact, probeFact, raw.graph.exchanges)
      : NO_CALIBRATION
    return { diff: 'container', dcal }
  }
  if (premise.kind !== 'visibility_item_collection_parity') return none
  const ctx = sealCtx(withAttestedCarriers(raw, premise.attestedAuthHeaders))
  if (!ctx) return none
  const tx = indexTx(ctx.graph, ctx.transcript),
    at = (id: string) => getTx(tx, id, ctx.probe.exchangeId)
  const [own, mem, spec, re, ownAfter, ownCol] = [
    premise.ownerItemId,
    premise.memberDeniedItemId,
    premise.specificityControlId,
    premise.reDeniedItemId,
    premise.ownerAfterItemId,
    premise.ownerCollectionId,
  ].map(at)
  const priv = ctx.graph.exchangesById.get(privFact.exchangeId)
  if (!own || !mem || !spec || !re || !ownAfter || !ownCol || !priv) return none
  const arms = { own, mem, spec, re, ownAfter, ownCol, priv }
  const cal = deriveVisibilityCalibration(premise, { ...ctx, requestTokens }, arms)
  if (cal.kind !== 'calibrated') return none
  const { bodyCalibration: dcal, rowPath, rowCalibration } = cal
  return { diff: 'leaf', dcal, rowPath, rowCalibration }
}

/**
 * CRP Track D2: the `write_field_mask` intra-tenant RBAC role premise (zero wordlist; field names are opaque keys). A write-side field-level authorization flaw leaves no denied sibling route: the
 * lower role reads the record, but the server masks one field `F` from it. The premise that writing `F` is
 * role-restricted is discharged from a sealed wire differential over the probe's own target record, never a field name:
 *  1. Field mask: a privileged read (`privReadId`: a same-tenant principal at or above `requiredRole`, distinct from the
 *     prober) and the prober's own read (`actorReadId`: the probe's credential) of the probe's exact REST target, both
 *     whole `2xx` before the probe, serve the SAME record (one envelope path, the record's primary id = the probe's
 *     target leaf, >= 1 shared non-id data member equal on both sides; sibling role metadata may differ) whose `F`
 *     is masked: the privileged record holds one non-null `F` = `P`, the actor's omits it, holds `null`, or holds a
 *     redacted string revealing no slice of a string `P` or the written value (`****`; a preview is open). A disjoint summary projection sharing
 *     only the id is no field mask; `F` open to the actor in any of its reads of the target is an open field.
 *  2. Probe: a REST non-delete write on that target whose sealed request JSON writes a string holding the host readback
 *     marker (`P-` + marker included) into its one own `F` member, no other member carrying the marker, on a target
 *     that is not the actor's (no attested self id named, never minted by the actor).
 *  3. Quiet window: no write lands inside `[min(privileged read, actor read), probe]` but the probe and the host
 *     privileged control (`hasInterveningWindowMutation`), and no write at all, that control included, lands between
 *     the two reads (`writeSeparatesReads`: both reads observe one record state).
 *  4. Readback (`verifyFieldMaskReadback`): one privileged non-prober principal's before / after reads of the target
 *     record show a prior non-null `F` overwritten by exactly the written value (the shared marker custody, anon control and
 *     readback window run in the oracle's Stage 2 / 3 unchanged). A redacted mask also needs the prober's own read of
 *     the target after the probe still hiding the written value, and no read served to the prober holding the marker
 *     (`actorHidesMarker`).
 * Every arm is resolved from host custody by transcript id; an unresolved, unsealed, ambiguous (repeated key, cut body,
 * exhausted walk) or unordered reading fails closed.
 */
export type WriteFieldMaskPremise = {
  readonly kind: 'write_field_mask'
  readonly hostVerified: boolean
  readonly operationKey: string
  readonly opId?: string
  readonly requiredRole: string
  /** Broker/vault-attested custody header names of the witness principals. */
  readonly attestedAuthHeaders?: readonly string[]
  /** `F`: the member key of the target record the privileged read exposes and the actor's read masks. */
  readonly field: string
  /** The privileged principal's read of the probe's target (exposes `F`). */
  readonly privReadId: string
  /** The prober's own read of the probe's target (masks `F`). */
  readonly actorReadId: string
  /** The prober's id-free self read anchoring its attested identity (`actorSubject` + custody). */
  readonly memberAliveId: string
  readonly actorSubject: string
  readonly actorCustody: readonly string[]
}

type JsonRecord = Readonly<Record<string, unknown>>
const isJsonRecord = (v: unknown): v is JsonRecord =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const isWholeOkRead = (f: FactExchange): boolean =>
  isHttp2xx(f.status) &&
  isWholeOkStatus(f.status) &&
  f.semanticOutcome === 'ok' &&
  !f.hasTypedDenialError

/** The probe's REST target leaf (the record id) and its path index; `null` when absent or percent-encoded. */
function targetLeaf(pf: FactExchange): { readonly id: string; readonly idx: number } | null {
  const raw = pf.pathAndQuery
  const q = raw.indexOf('?'),
    h = raw.indexOf('#')
  const end = Math.min(q < 0 ? raw.length : q, h < 0 ? raw.length : h)
  const segs = raw.slice(0, end).split('/').filter(Boolean)
  const id = segs.at(-1)
  if (id === undefined || id.includes('%') || !isSerialEntityId(id)) return null
  return { id, idx: segs.length - 1 }
}

/**
 * The read's own resource record: the sole sealed JSON root object, or the record behind single-key object envelopes
 * (`{data: record}`), with its envelope key path. `null` on an ambiguous reading (repeated key, cut body) or no object.
 */
export interface ResourceRecord {
  readonly envelope: string
  readonly rec: JsonRecord
}
function resourceRecord(f: FactExchange): ResourceRecord | null {
  const envelope: string[] = []
  let node: unknown = soleResponseJson(f)
  while (isJsonRecord(node)) {
    const keys = Object.keys(node)
    const only = keys.length === 1 ? node[keys[0]!] : undefined
    if (!isJsonRecord(only)) return { envelope: JSON.stringify(envelope), rec: node }
    envelope.push(keys[0]!)
    node = only
  }
  return null
}

/** Members keyed `field` (ASCII case-insensitive) anywhere in `json`; `null` when the bounded walk is exhausted. */
function fieldMembers(
  json: unknown,
  field: string,
): { readonly total: number; readonly nonNull: number } | null {
  const want = field.toLowerCase()
  let total = 0,
    nonNull = 0
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      onEntry: (key, value) => {
        if (key.toLowerCase() === want) {
          total += 1
          if (value !== null && value !== undefined) nonNull += 1
        }
        return 'descend'
      },
    }),
  )
  return walk.kind === 'complete' ? { total, nonNull } : null
}

/** A read of the probe's exact target address (same origin, byte-identical path and query, one query reading). */
const readsTarget = (f: FactExchange, pf: FactExchange): boolean =>
  f.isReadOperation &&
  f.transport === 'rest' &&
  // The read decodes to the probe's own request-target under the read's method (one operation, one object).
  bindEvidence([
    { dimension: 'origin', claim: pf.origin, citation: f.origin },
    operationRequirement({ ...pf, method: f.method, requestBody: null }, f),
  ]).bound &&
  f.pathAndQuery === pf.pathAndQuery &&
  sameQueryReading(f.pathAndQuery, pf.pathAndQuery)

/** A non-anonymous same-tenant principal at or above the required role, distinct from the prober. */
const privilegedReader = (t: TxEntry, ctx: Ctx): boolean =>
  !isAnonExchange(t.ex) &&
  t.fact.tenant === ctx.tenant &&
  ctx.atLeast(t.ex.actorRole) &&
  distinctPrincipal(t, ctx.probe, ctx.pf)

/** `s` holds `secret`: its trimmed text verbatim or case-folded (an empty secret is held by anything). */
function holds(s: string, secret: string): boolean {
  const t = secret.trim()
  return t === '' || s.includes(t) || s.toLowerCase().includes(t.toLowerCase())
}

/**
 * The rendering `s` reveals `secret`: holds it whole (`holds`) or any case-folded slice of two or more of its characters.
 * A lossy rendering of an open value (a leading or trailing preview, collapsed whitespace, an escaped form, a
 * last-digits mask) keeps a slice and reveals it; only a single shared character is alphabet overlap, not content
 * (R3-05 P0 ab0b2b6729).
 */
function reveals(s: string, secret: string): boolean {
  if (holds(s, secret)) return true
  const fs = s.toLowerCase(),
    ft = secret.trim().toLowerCase()
  for (let i = 0; i + 2 <= ft.length; i++) if (fs.includes(ft.slice(i, i + 2))) return true
  return false
}

/**
 * How the actor's `F` value masks the privileged prior `P`: `withheld` (omitted or `null`), `redacted` (a string
 * revealing neither a string `P` nor the probe's written value `W`, e.g. `****`), else `null`: the actor reads `F`.
 * Shared with the inline producer (`live-write-field-mask.ts`) so both judge one mask.
 */
export type MaskForm = 'withheld' | 'redacted'
export function maskFormOf(v: unknown, prior: unknown, written: string): MaskForm | null {
  if (v === null || v === undefined) return 'withheld'
  return typeof v === 'string' &&
    typeof prior === 'string' &&
    !reveals(v, prior) &&
    !reveals(v, written)
    ? 'redacted'
    : null
}

/** A non-null `F` value open to its reader: under a redacted mask, any value but a string revealing neither secret. */
export type OpensField = (v: unknown) => boolean
export const opensUnder = (form: MaskForm, prior: unknown, written: string): OpensField =>
  form === 'withheld'
    ? v => v !== null && v !== undefined
    : v => v !== null && v !== undefined && maskFormOf(v, prior, written) === null

/** Some record of `json` with primary id `id` holds an open `F`; an exhausted bounded walk is unproven (shown). */
function recordShowsField(json: unknown, field: string, id: string, opens: OpensField): boolean {
  const want = field.toLowerCase()
  let shown = false
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      onObjectEnd: obj => {
        if (readOwnPrimaryId(obj) !== id) return
        for (const [k, v] of Object.entries(obj))
          if (k.toLowerCase() === want && opens(v)) shown = true
      },
    }),
  )
  return shown || walk.kind !== 'complete'
}

/** The 2xx reads served to the prober's principal (any route), by canonical actor or principal credential key. */
function actorReads(ctx: Ctx): readonly FactExchange[] {
  const pk = principalCredKey(ctx.pf)
  return ctx.graph.exchanges.filter(
    f =>
      f.isReadOperation &&
      isHttp2xx(f.status) &&
      f.origin === ctx.pf.origin &&
      (f.canonicalActor === ctx.pf.canonicalActor || (pk !== '' && principalCredKey(f) === pk)),
  )
}

/** `s` with every run of ASCII whitespace folded to one space (a markup rendering collapses whitespace). */
function foldSpace(s: string): string {
  let out = '',
    gap = false
  for (const ch of s) {
    const ws = ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f'
    if (!ws) out += gap && out !== '' ? ` ${ch}` : ch
    gap = ws
  }
  return out
}

/**
 * c60-bb4731cd88: a body with no sole JSON reading (markup, a cut or ambiguous JSON text) shows `F` when its sealed wire
 * text carries the privileged prior `P` verbatim, case-folded, whitespace-folded, behind JSON string escapes or behind
 * HTML character references, and binds the target record (recall-f8063c3ef8): its request target or text names the
 * record id, or its text carries another scalar member value of the privileged record `rec`. A `P` in text binding no
 * record (a short prior in navigation chrome: `class="nav-link active"`) is coincidence. An unsealed text (cut or
 * lossy custody), or a `P` with no scalar spelling, is unproven (shown).
 */
function textShowsPrior(
  f: FactExchange,
  text: string | null,
  rec: JsonRecord,
  field: string,
  id: string,
): boolean {
  const prior = rec[field]
  const p = typeof prior === 'number' || typeof prior === 'boolean' ? String(prior) : prior
  if (text === null || typeof p !== 'string') return true
  const hay = [text, decodeHtmlCharRefs(text, 'text'), unescapeJsonText(text)].map(foldSpace)
  const carries = (v: string): boolean => hay.some(h => holds(h, foldSpace(v)))
  if (!carries(p)) return false
  const want = field.toLowerCase()
  const members = Object.entries(rec).flatMap(([k, v]) =>
    k.toLowerCase() === want
      ? []
      : (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && Number.isFinite(v))
        ? [String(v)]
        : [],
  )
  return holds(f.pathAndQuery, id) || [id, ...members].some(carries)
}

const isHex = (c: string): boolean =>
  (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')

// RFC 8259 §7 two-character escapes (`\` + letter) and, at the same index, the character each one decodes to.
const JSON_ESCAPE_LETTERS = '"\\/bfnrt'
const JSON_ESCAPE_DECODED = '"\\/\b\f\n\r\t'

/** The escape opening `text` at `i` (`\"`, `\n`, `\uXXXX`, ...): its decoded character and wire width, else `null`. */
function jsonEscapeAt(
  text: string,
  i: number,
): { readonly ch: string; readonly width: number } | null {
  if (text[i] !== '\\') return null
  const next = text[i + 1] ?? ''
  if (next === 'u') {
    const hex = text.slice(i + 2, i + 6)
    return hex.length === 4 && [...hex].every(isHex)
      ? { ch: String.fromCharCode(Number.parseInt(hex, 16)), width: 6 }
      : null
  }
  const at = next === '' ? -1 : JSON_ESCAPE_LETTERS.indexOf(next)
  return at < 0 ? null : { ch: JSON_ESCAPE_DECODED[at]!, width: 2 }
}

/** `text` with every JSON string escape decoded in place; any other character kept verbatim. */
function unescapeJsonText(text: string): string {
  let out = ''
  for (let i = 0; i < text.length; i++) {
    const esc = jsonEscapeAt(text, i)
    out += esc === null ? text[i]! : esc.ch
    if (esc !== null) i += esc.width - 1
  }
  return out
}

/**
 * `F` is open to the actor: any 2xx read served to the prober's principal (any route: an item read, a listing, a
 * search) shows the target record with an open `F`, reads the target address without one JSON object reading, or
 * serves a body without one JSON reading whose wire text shows the prior `P` of the record `rec` (`textShowsPrior`).
 */
function actorSeesField(
  ctx: Ctx,
  field: string,
  id: string,
  rec: JsonRecord,
  opens: OpensField,
): boolean {
  return actorReads(ctx).some(f => {
    const json = soleResponseJson(f)
    if (readsTarget(f, ctx.pf) && !isJsonRecord(json)) return true
    // No sole JSON reading: `undefined` (not JSON: markup, text) or `null` (cut, repeated key, readings that differ).
    if (json === null || json === undefined)
      return textShowsPrior(f, ctx.v.responseText(f), rec, field, id)
    return recordShowsField(json, field, id, opens)
  })
}

/**
 * Both reads serve one record: one envelope path, the target leaf as both primary ids, at least one shared non-id data
 * member (a non-blank string or finite number, not `F`) equal on both sides, and no other difference but boolean role
 * metadata (`editable: true` vs `false`). Every non-`F` member of the privileged record must also be on the actor's
 * read: a compact projection dropping another privileged member beside `F` hides a whole view, not one field
 * (R3-05 P0 023c0830a9). A non-boolean per-viewer difference or extra actor-only member binds nothing. Shared with the
 * inline producer (`live-write-field-mask.ts`) so both judge one record.
 */
export function sameRecord(
  pr: ResourceRecord,
  mr: ResourceRecord,
  field: string,
  id: string,
): boolean {
  if (
    pr.envelope !== mr.envelope ||
    readOwnPrimaryId(pr.rec) !== id ||
    readOwnPrimaryId(mr.rec) !== id
  )
    return false
  const want = field.toLowerCase()
  let shared = false
  for (const [k, v] of Object.entries(pr.rec)) {
    if (k.toLowerCase() === want) continue
    if (!Object.hasOwn(mr.rec, k)) return false
    const m = mr.rec[k]
    if (stableJson(v) !== stableJson(m)) {
      if (typeof v !== 'boolean' || typeof m !== 'boolean') return false
      continue
    }
    // A data member: a non-blank string or finite number that is neither a primary id key nor the record id itself.
    const datum =
      (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && Number.isFinite(v))
    if (datum && readOwnPrimaryId({ [k]: v }) === null && normStr(String(v)) !== id) shared = true
  }
  return (
    shared &&
    Object.entries(mr.rec).every(
      ([k, m]) => k.toLowerCase() === want || Object.hasOwn(pr.rec, k) || typeof m === 'boolean',
    )
  )
}

/**
 * The string the prober's request JSON writes into its one own `F` member, holding the 128-bit host marker (`P-` +
 * marker included), with no second spelling of `F` and no other member carrying the marker; else `null`.
 */
function probeWrittenField(ctx: Ctx, field: string): string | null {
  const body = ctx.v.requestPayload(ctx.pf)
  const marker = ctx.readbackMarker
  if (marker === null || body.kind !== 'wire' || !isJsonRecord(body.json)) return null
  const json = body.json
  const m = fieldMembers(json, field)
  const v = json[field]
  if (m === null || m.total !== 1 || typeof v !== 'string' || !v.includes(marker)) return null
  return Object.keys(json).every(k => k === field || !stableJson(json[k]).includes(marker))
    ? v
    : null
}

/** Premise check (Stage 1): the field-mask differential, probe binding, non-self target and quiet window. */
function validateWriteFieldMask(p: WriteFieldMaskPremise, ctx: Ctx): DynamicCheckResult {
  const field = p.field
  const leaf = targetLeaf(ctx.pf)
  if (
    ctx.pf.isReadOperation ||
    ctx.pf.transport !== 'rest' ||
    ctx.pf.method.toUpperCase() === 'DELETE' ||
    leaf === null ||
    field.length === 0 ||
    field.trim() !== field
  )
    return no('field_mask_probe_unsupported', 'field mask binds a REST record write by its leaf id')
  const written = probeWrittenField(ctx, field)
  if (written === null)
    return no('field_mask_probe_unsupported', 'probe request must carry the host marker as F')
  const tx = indexTx(ctx.graph, ctx.transcript)
  const priv = getTx(tx, p.privReadId, ctx.probe.exchangeId),
    mem = getTx(tx, p.actorReadId, ctx.probe.exchangeId),
    alive = getTx(tx, p.memberAliveId, ctx.probe.exchangeId)
  if (!priv || !mem || !alive || priv.fact.exchangeId === mem.fact.exchangeId)
    return no('field_mask_witness_unresolved', 'privReadId, actorReadId and memberAliveId required')
  if (!ctx.v.before(priv.fact, ctx.pf) || !ctx.v.before(mem.fact, ctx.pf))
    return no('field_mask_witness_unresolved', 'field-mask reads must precede the probe')
  if (!readsTarget(priv.fact, ctx.pf) || !isWholeOkRead(priv.fact) || !privilegedReader(priv, ctx))
    return no(
      'field_mask_witness_unresolved',
      'privileged read is not a privileged 2xx on the target',
    )
  if (
    !readsTarget(mem.fact, ctx.pf) ||
    !isWholeOkRead(mem.fact) ||
    isAnonExchange(mem.ex) ||
    mem.fact.tenant !== ctx.tenant ||
    mem.fact.canonicalActor !== ctx.pf.canonicalActor ||
    !sameCred(mem, ctx.probe, ctx.pf)
  )
    return no('field_mask_witness_unresolved', 'actor read is not the prober 2xx on the target')
  const pr = resourceRecord(priv.fact),
    mr = resourceRecord(mem.fact)
  const pm = fieldMembers(soleResponseJson(priv.fact), field)
  if (!pr || !pm || pm.total !== 1 || pm.nonNull !== 1 || !Object.hasOwn(pr.rec, field))
    return no('field_mask_privileged_unexposed', 'privileged read must expose exactly one F')
  const mm = fieldMembers(soleResponseJson(mem.fact), field)
  const form = mr === null ? null : maskFormOf(mr.rec[field], pr.rec[field], written)
  if (!mr || !mm || form === null || mm.nonNull !== (form === 'redacted' ? 1 : 0))
    return no('field_mask_actor_exposed', 'F is visible to the actor')
  const prior = pr.rec[field]
  if (actorSeesField(ctx, field, leaf.id, pr.rec, opensUnder(form, prior, written)))
    return no('field_mask_actor_exposed', 'F is visible to the actor')
  if (mm.total !== (Object.hasOwn(mr.rec, field) ? 1 : 0))
    return no('field_mask_actor_exposed', 'F is spelled elsewhere in the actor read')
  if (!sameRecord(pr, mr, field, leaf.id))
    return no('field_mask_not_field_level', 'reads must serve one record sharing a non-id member')
  if (
    alive.fact.canonicalActor !== ctx.pf.canonicalActor ||
    !sameCred(alive, ctx.probe, ctx.pf) ||
    isAnonExchange(alive.ex)
  )
    return no('field_mask_witness_unresolved', 'memberAlive is not the prober session')
  const self = aliveSelfIds(alive, p, ctx)
  if (!self) return no('field_mask_self_target', 'no attested self')
  if (
    self.has(leaf.id) ||
    factNamesSelf(ctx.pf, self, ctx.v) ||
    factNamesSelf(priv.fact, self, ctx.v) ||
    factNamesSelf(mem.fact, self, ctx.v) ||
    entityCreatedByAttacker(ctx, leaf.id, leaf.idx)
  )
    return no('field_mask_self_target', 'target is the actor own record')
  const excl = new Set([priv.fact.exchangeId, mem.fact.exchangeId, ctx.pf.exchangeId])
  if (
    writeSeparatesReads(ctx, priv.fact, mem.fact) ||
    hasInterveningWindowMutation(ctx, [priv.fact, mem.fact], excl, p, self, [leaf.id])
  )
    return WINDOW_MUTATION
  return OK
}

/**
 * R3-05 P0 0ee5b434ee9d: the field-mask reads must serve ONE record state, so no committed write, the host privileged
 * control included (exempt from the quiet window as swap-only), may lie between them. An actor read of a still-empty
 * `F` taken before the control first populates it is a temporal difference that null-as-mask cannot tell from a mask.
 * The reads may be unordered, so either may open the window; an unresolvable write fails closed.
 */
function writeSeparatesReads(ctx: Ctx, a: FactExchange, b: FactExchange): boolean {
  const writes = new Set(ctx.graph.interveningMutations.map(m => m.exchangeId))
  if (ctx.privControlKey !== null) writes.add(ctx.privControlKey)
  for (const id of writes) {
    if (id === a.exchangeId || id === b.exchangeId) continue
    const w = ctx.graph.exchangesById.get(id)
    if (!w || ctx.v.mayLieIn(w, a, b, []) || ctx.v.mayLieIn(w, b, a, [])) return true
  }
  return false
}

/**
 * Readback check (Stage 3, after the shared marker custody): one privileged non-prober principal's before / after reads
 * of the target record, the before holding a prior non-null `F`, the after exactly the probe's written marker value
 * in its one `F`.
 */
function verifyFieldMaskReadback(
  p: WriteFieldMaskPremise,
  ctx: Ctx,
  before: TxEntry,
  after: TxEntry,
  delEffect: boolean,
): DynamicCheckResult {
  const field = p.field,
    marker = ctx.readbackMarker,
    leaf = targetLeaf(ctx.pf)
  const unbound = (reason: string) => no('field_mask_readback_unbound', reason)
  if (delEffect || marker === null || leaf === null)
    return unbound('field mask licenses only a marker write')
  const [bF, aF] = [before.fact, after.fact]
  if (
    !privilegedReader(before, ctx) ||
    !privilegedReader(after, ctx) ||
    bF.canonicalActor === null ||
    bF.canonicalActor !== aF.canonicalActor ||
    !sameCred(before, after.ex, aF)
  )
    return unbound('readback must be one privileged non-prober principal')
  if (
    !readsTarget(bF, ctx.pf) ||
    !readsTarget(aF, ctx.pf) ||
    !isWholeOkRead(bF) ||
    !isWholeOkRead(aF)
  )
    return unbound('readback must be whole 2xx reads of the target')
  const br = resourceRecord(bF),
    ar = resourceRecord(aF)
  const bm = fieldMembers(soleResponseJson(bF), field),
    am = fieldMembers(soleResponseJson(aF), field)
  if (
    !br ||
    !ar ||
    !bm ||
    !am ||
    bm.total !== 1 ||
    am.total !== 1 ||
    readOwnPrimaryId(br.rec) !== leaf.id ||
    readOwnPrimaryId(ar.rec) !== leaf.id
  )
    return unbound('readback must serve the target record with one F')
  const prior = br.rec[field]
  if (prior === null || prior === undefined || stableJson(prior).includes(marker))
    return unbound('before read must hold a prior F')
  // The after read holds the probe's written `F` verbatim: a string carrying the marker (`P-` + marker included).
  const written = probeWrittenField(ctx, field)
  if (written === null || ar.rec[field] !== written)
    return unbound('after read must hold exactly the written marker value in F')
  const tx = indexTx(ctx.graph, ctx.transcript)
  const alive = getTx(tx, p.memberAliveId, ctx.probe.exchangeId)
  const self = alive ? aliveSelfIds(alive, p, ctx) : null
  if (!self || factNamesSelf(bF, self, ctx.v) || factNamesSelf(aF, self, ctx.v))
    return no('field_mask_self_target', 'readback names the actor')
  const mem = getTx(tx, p.actorReadId, ctx.probe.exchangeId)
  const mr = mem ? resourceRecord(mem.fact) : null
  if (!mr) return unbound('actor read must serve the target record')
  const held = mr.rec[field]
  if (held !== null && held !== undefined && !actorHidesMarker(ctx, tx, field, leaf.id, written))
    return no(
      'field_mask_actor_exposed',
      'redacted F needs a post-probe actor read hiding the marker',
    )
  return OK
}

/**
 * A redacted `F` (Stage 1 `maskFormOf`) is a mask only if it still hides the written value `W`: the prober's own whole
 * 2xx read of the target, surely after the probe, serves the target record with `F` absent, `null` or a string that
 * reveals no slice of `W` (`reveals`), and no read served to the prober (any route, any order) holds the marker in its
 * wire text or is a 2xx read without sealed text (unproven). A formatted field the actor reads back, verbatim or as a
 * preview, is open.
 */
function actorHidesMarker(
  ctx: Ctx,
  tx: ReadonlyMap<string, TxEntry | null>,
  field: string,
  id: string,
  written: string,
): boolean {
  const marker = ctx.readbackMarker
  if (marker === null) return false
  for (const f of actorReads(ctx)) {
    const text = ctx.v.responseText(f)
    if (text === null || holds(text, marker)) return false
  }
  for (const t of tx.values()) {
    if (!t || t.fact.exchangeId === ctx.pf.exchangeId || !ctx.v.before(ctx.pf, t.fact)) continue
    if (!readsTarget(t.fact, ctx.pf) || !isWholeOkRead(t.fact) || isAnonExchange(t.ex)) continue
    if (t.fact.canonicalActor !== ctx.pf.canonicalActor || !sameCred(t, ctx.probe, ctx.pf)) continue
    const r = resourceRecord(t.fact),
      m = fieldMembers(soleResponseJson(t.fact), field)
    if (!r || !m || readOwnPrimaryId(r.rec) !== id || m.total > 1) continue
    if (m.total === 1 && !Object.hasOwn(r.rec, field)) continue
    const v = r.rec[field]
    if (v === null || v === undefined || (typeof v === 'string' && !reveals(v, written)))
      return true
  }
  return false
}
