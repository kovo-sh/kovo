/**
 * C32-W0-K1 dynamic intra-tenant RBAC premise validators: pure, sync, deterministic,
 * zero-regex, zero-wordlist, fail-closed directly over the host EvidenceFactGraph.
 */
import { classifyNextActionResponse, decodeNextFlightPayload } from '../../core/http/next-flight.ts'
import {
  hasPublicAccessVeto,
  isHttp2xx,
  isObjectIdKey,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsClientRejection,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../support/typed-outcome.ts'
import {
  collectSubjectIds,
  credKey,
  markerSwapLeaves,
  requestTokens,
  samePathAndQuery,
} from './intra-tenant-rbac-helpers.ts'
import {
  canonicalCustodyAnchors,
  guarded401DenialGap,
  isWire401Denial,
  principalSelfIdentity,
  principalShadow,
  selfIdNorm,
  withAttestedCarriers,
} from './intra-tenant-rbac-principal.ts'
import { assessFactSoftDenial, softTemplateOf } from './intra-tenant-rbac-soft-denial.ts'
import type { IntraTenantRbacExchange as Ex } from './intra-tenant-rbac.ts'
import {
  canonicalBodyText,
  isAnonExchange,
  normStr,
  oracleFactId,
  sameConcreteTarget,
} from './tenancy-visibility.ts'

export type DynamicEffectRank = 0 | 1 | 2
export type DynamicSiblingScope = 'same_owner_entity' | 'collection_read_gate'
type DynamicBase = {
  readonly hostVerified: boolean
  readonly operationKey: string
  readonly opId?: string
  readonly requiredRole: string
  /** C49 Move 1: broker/vault-attested custody header names of the witness principals (shaping names dropped). */
  readonly attestedAuthHeaders?: readonly string[]
}
export type ServerPageGatePremise = DynamicBase & {
  readonly kind: 'server_page_gate'
  readonly ownerPageId: string
  readonly memberDeniedPageId: string
  readonly memberAliveId: string
  readonly routeExclusiveVerified: boolean
  readonly routeModuleId?: string
  readonly probeEffectRank?: 1 | 2
  readonly targetSubject?: string
  readonly actorSubject?: string
  /** C50: the actor's vault / provisioning custody identifiers (absent => no self-identity, fail closed). */
  readonly actorCustody?: readonly string[]
}
export type DynamicSiblingDenialPremise = DynamicBase & {
  readonly kind: 'dynamic_sibling_denial'
  readonly scope: DynamicSiblingScope
  readonly ownerSibId: string
  readonly memberSibId: string
  readonly memberAliveId: string
  readonly sibEffectRank: DynamicEffectRank
  readonly probeEffectRank: DynamicEffectRank
  readonly entityId?: string
  readonly actorSubject?: string
  readonly actorCustody?: readonly string[]
  readonly routeModuleId?: string
  readonly sharedScopeIds?: readonly string[]
}
export type DynamicRolePremise = ServerPageGatePremise | DynamicSiblingDenialPremise
export const isDynamicRolePremise = (p: { readonly kind: string }): p is DynamicRolePremise =>
  p.kind === 'server_page_gate' || p.kind === 'dynamic_sibling_denial'
export interface DynamicPremiseContext {
  readonly graph: EvidenceFactGraph
  readonly transcript: readonly Ex[]
  readonly probe: Ex
  readonly pf: FactExchange
  readonly tenant: string
  readonly atLeast: (role: string | null) => boolean
  readonly privControlKey: string | null
  /** Host readback marker (validated host shape) or `null`; the privileged-control window exemption binds to it. */
  readonly readbackMarker: string | null
}
export type DynamicCheckResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: string; readonly reason: string }
interface TxEntry {
  readonly ex: Ex
  readonly fact: FactExchange
}

const OK: DynamicCheckResult = Object.freeze({ ok: true })
const no = (code: string, reason: string): DynamicCheckResult => ({ ok: false, code, reason })
const BASE_URL = 'http://kernel.invalid'
const PRIMARY_ID_KEYS: readonly string[] = Object.freeze(['id', '_id', 'uuid'])
const isOk2xx = (f: FactExchange): boolean =>
  isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError
const readHdr = (f: FactExchange, name: string): string => (f.responseHeaders[name] ?? '').trim()
const hasRedirHdr = (f: FactExchange): boolean =>
  Boolean(
    readHdr(f, 'location') || readHdr(f, 'x-nextjs-redirect') || readHdr(f, 'x-action-redirect'),
  )
const credId = (ex: Ex, f: FactExchange): string =>
  credKey(f) || (normStr(ex.credentialFingerprint) ? `fp:${normStr(ex.credentialFingerprint)}` : '')
const sameCred = (a: TxEntry, bEx: Ex, bF: FactExchange): boolean => {
  const ka = credId(a.ex, a.fact),
    kb = credId(bEx, bF)
  return Boolean(ka && ka === kb)
}
function distinctPrincipal(a: TxEntry, bEx: Ex, bF: FactExchange): boolean {
  if (a.fact.canonicalActor === null || a.fact.canonicalActor === bF.canonicalActor) return false
  const ka = credId(a.ex, a.fact),
    kb = credId(bEx, bF),
    fa = normStr(a.ex.credentialFingerprint),
    fb = normStr(bEx.credentialFingerprint)
  return Boolean(ka && kb && ka !== kb && !(fa && fb && fa === fb))
}
function indexTx(graph: EvidenceFactGraph, transcript: readonly Ex[]): Map<string, TxEntry | null> {
  const out = new Map<string, TxEntry | null>()
  for (const ex of transcript) {
    if (!ex.exchangeId) continue
    if (out.has(ex.exchangeId)) {
      out.set(ex.exchangeId, null)
      continue
    }
    const fact = graph.exchangesById.get(oracleFactId(ex))
    out.set(ex.exchangeId, fact ? { ex, fact } : null)
  }
  return out
}
const getTx = (
  tx: ReadonlyMap<string, TxEntry | null>,
  id: string | undefined,
  probeId: string,
): TxEntry | null =>
  typeof id === 'string' && id.trim() && id !== probeId ? (tx.get(id) ?? null) : null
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
function isAsciiAlpha(ch: string): boolean {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
}
function isAsciiUpper(ch: string): boolean {
  return ch >= 'A' && ch <= 'Z'
}
function isAsciiLower(ch: string): boolean {
  return ch >= 'a' && ch <= 'z'
}
function isAsciiAlnum(ch: string): boolean {
  return isAsciiAlpha(ch) || (ch >= '0' && ch <= '9')
}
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
function isPageGateDenied(f: FactExchange): boolean {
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
  const cls = classifyNextActionResponse({
    status: f.status,
    headers: f.responseHeaders,
    body: f.responseBody,
    json: f.responseJson,
    requestHeaders: f.requestHeaders,
    requestOrigin: f.origin,
  })
  if (
    (cls === 'rsc_auth_denial' || cls === 'auth_redirect') &&
    decodeNextFlightPayload(f.responseBody ?? '', readHdr(f, 'content-type'), f.origin) ===
      undefined
  )
    return true
  return !f.isSubstantive && f.hasTypedDenialError && f.semanticOutcome === 'denied'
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
  ctx: DynamicPremiseContext,
  minSeq: number,
  excluded: ReadonlySet<string>,
  actor: { readonly actorSubject?: string; readonly actorCustody?: readonly string[] },
  aliveSelf: ReadonlySet<string> | null,
  targetIds: readonly (string | null | undefined)[],
): boolean {
  const ids = new Set(canonicalCustodyAnchors([actor.actorSubject, ...(actor.actorCustody ?? [])]))
  for (const id of aliveSelf ?? []) ids.add(id)
  const target = new Set(
    [...pathSegs(ctx.pf.pathAndQuery), ...targetIds]
      .map(t => normStr(t))
      .filter(t => t.length >= 2 && !ids.has(t)),
  )
  for (const mut of ctx.graph.interveningMutations) {
    if (mut.seq <= minSeq || mut.seq >= ctx.pf.seq || excluded.has(mut.exchangeId)) continue
    const cf =
      mut.exchangeId === ctx.privControlKey
        ? ctx.graph.exchangesById.get(mut.exchangeId)
        : undefined
    if (!cf || ids.size === 0 || namesSelf(cf, ids) || !swapOnly(cf, ctx, target)) return true
  }
  return false
}
function buildTxCredMap(ctx: DynamicPremiseContext): Map<string, string> {
  const txCred = new Map<string, string>()
  for (const ex of ctx.transcript) {
    const f = ctx.graph.exchangesById.get(oracleFactId(ex))
    if (f) txCred.set(f.exchangeId, credId(ex, f))
  }
  return txCred
}
function hasContradictingMemberSuccess(
  ctx: DynamicPremiseContext,
  match: (f: FactExchange) => boolean,
): boolean {
  const pk = credId(ctx.probe, ctx.pf),
    txCred = buildTxCredMap(ctx)
  for (const f of ctx.graph.exchanges) {
    const fk = txCred.get(f.exchangeId) ?? credKey(f)
    if (!pk || fk !== pk || !match(f) || hasRedirHdr(f)) continue
    if (outcomeIsOk(foldOutcome(f)) && isSubstantiveSuccess(f)) return true
  }
  return false
}
/** P0-1: the witness's differentially derived soft-200 refusal template (`null` = no soft denial). */
function softDeniedTemplate(mem: TxEntry, ctx: DynamicPremiseContext): string | null {
  const txCred = buildTxCredMap(ctx)
  const v = assessFactSoftDenial(
    mem.fact,
    ctx.graph.exchanges,
    f => txCred.get(f.exchangeId) ?? credKey(f),
    f => f.tenant === ctx.tenant && ctx.atLeast(f.role) && !ctx.atLeast(ctx.probe.actorRole),
  )
  return v.ok ? v.skeleton : null
}
function resolveAlive(
  tx: ReadonlyMap<string, TxEntry | null>,
  id: string,
  denied: FactExchange,
  ctx: DynamicPremiseContext,
): TxEntry | null {
  const a = getTx(tx, id, ctx.probe.exchangeId)
  if (!a || a.fact.exchangeId === denied.exchangeId || a.fact.seq <= denied.seq) return null
  if (!a.fact.isReadOperation || idFreeRead(a.fact, a.fact, ctx.tenant, 'filter') !== 'free')
    return null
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
  ctx: DynamicPremiseContext,
): ReadonlySet<string> | null {
  const aSub = normStr(p.actorSubject),
    custody = p.actorCustody ?? [],
    excluded = [ctx.tenant, ...ctx.transcript.map(e => normStr(e.actorRole))]
  if (
    aSub.length < 2 ||
    !alive.fact.isReadOperation ||
    idFreeRead(alive.fact, alive.fact, ctx.tenant, 'filter') !== 'free' ||
    requestTokens(alive.fact)?.has(aSub) !== false
  )
    return null
  const own = principalSelfIdentity(alive.fact, ctx.graph.exchanges, custody, excluded)
  if (own.kind !== 'anchored' || !own.ids.has(aSub)) return null
  // R3-05 (C50): an id-less anchored read (`{user:{email}}`) cannot exclude the actor's own object id; fail closed.
  if (!anchorRecordId(alive.fact.responseJson, own.anchors, own.ids, 0)) return null
  const pk = credId(ctx.probe, ctx.pf),
    txCred = buildTxCredMap(ctx),
    anchorSet = new Set(canonicalCustodyAnchors(custody, excluded)),
    all = new Set<string>([...own.ids, ...anchorSet])
  for (const f of ctx.graph.exchanges) {
    const fk = txCred.get(f.exchangeId) ?? credKey(f)
    if (!pk || fk !== pk || f.origin !== ctx.pf.origin || hasRedirHdr(f)) continue
    if (!f.isReadOperation || !outcomeIsOk(foldOutcome(f)) || !isOk2xx(f)) continue
    // R3-05 (C50): a same-credential read's record directly holding a custody anchor is the actor's own row, even when
    // the read names that id (`GET /users/<own id>`); request echo is irrelevant (widening self only fails closed). An
    // exhausted walk could hide such a row, so the self set is unproven: fail closed.
    const rows = custodyRows(f.responseJson, anchorSet)
    if (!rows) return null
    for (const id of rows.direct) all.add(id)
    // BH66: an exhausted id walk could hide a self-read; the self set is unproven, fail closed. `literal`: an
    // operator-filtered self-read still widens self (R3-05 review).
    const idScan = idFreeRead(f, f, ctx.tenant, 'literal')
    if (idScan === 'unknown') return null
    if (idScan === 'bound') continue
    // Anchored reads add their differential ids; an unanchored one adds its principal-specific singleton fields (shadow).
    const sid = principalSelfIdentity(f, ctx.graph.exchanges, custody, excluded),
      extra = sid.kind === 'anchored' ? sid.ids : principalShadow(f, ctx.graph.exchanges, excluded)
    if (!extra) return null
    const fToks = requestTokens(f)
    for (const id of extra) if (!fToks?.has(id)) all.add(id)
  }
  return all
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
 */
const swapOnly = (
  cf: FactExchange,
  ctx: DynamicPremiseContext,
  target: ReadonlySet<string>,
): boolean => {
  const [p, c] = [ctx.pf, cf].map(f => f.requestJson ?? f.requestBody ?? null)
  const mk = ctx.readbackMarker
  const swapped = mk ? markerSwapLeaves(p, c, mk, 0) : -1
  if (mk ? swapped < 0 : canonicalBodyText(p) !== canonicalBodyText(c)) return false
  const bound = (v: unknown, d: number): boolean =>
    v === null || v === undefined
      ? true
      : typeof v !== 'object'
        ? (!!mk && typeof v === 'string' && v.includes(mk)) || target.has(normStr(String(v)))
        : d < 32 && Object.values(v).every(x => bound(x, d + 1))
  // Codec `args` carry form fields and every GraphQL variable / inline literal (the document itself is the operation).
  const args = ctx.pf.args,
    q = ctx.pf.pathAndQuery.split('#', 1)[0]!.split('?')[1] ?? ''
  return (
    !(typeof p === 'string' && p.trim() && Object.keys(args).length === 0) &&
    bound(args, 0) &&
    (ctx.pf.transport === 'graphql' || typeof p === 'string' || bound(p, 0)) &&
    [...new URLSearchParams(q).values()].every(v => bound(v, 0))
  )
}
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
  tenant: string,
  mode: IdBinding,
  shared?: readonly string[],
): IdScan {
  const pfToks = requestTokens(pf),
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
  const body = scanEntityIds(sib.requestJson, tenant, mode)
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
  if (sib.transport === 'next-action' && !samePathAndQuery(sib, pf)) return false
  const modToks = splitOpTokens(mod),
    sibToks = splitOpTokens(sib.opId),
    pfToks = splitOpTokens(pf.opId)
  return modToks.size > 0 && [...modToks].every(t => sibToks.has(t) && pfToks.has(t))
}
function readOwnPrimaryId(rec: Record<string, unknown>): string | null {
  for (const k of PRIMARY_ID_KEYS) {
    const v = rec[k]
    if (typeof v === 'string' || typeof v === 'number') {
      const s = normStr(String(v))
      if (s.length >= 2 && s.length <= 128) return s
    }
  }
  return null
}
function collectCollectionItemPrimaryIds(
  node: unknown,
  out = new Set<string>(),
  d = 0,
): Set<string> {
  if (d > 3 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    for (const el of node) {
      if (!el || typeof el !== 'object' || Array.isArray(el)) continue
      const rec = el as Record<string, unknown>
      const direct = readOwnPrimaryId(rec)
      if (direct) {
        out.add(direct)
        continue
      }
      const inner = rec.node
      if (inner && typeof inner === 'object' && !Array.isArray(inner)) {
        const nid = readOwnPrimaryId(inner as Record<string, unknown>)
        if (nid) out.add(nid)
      }
    }
    return out
  }
  for (const v of Object.values(node as Record<string, unknown>)) {
    if (v && typeof v === 'object') collectCollectionItemPrimaryIds(v, out, d + 1)
  }
  return out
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
 * R3-05: a pre-existence read must address E's own REST resource in the probe's origin: the probe's collection
 * listing, or the item E in it. A bare primary-id match elsewhere (another resource type reusing id E) proves nothing.
 */
function readAddressesProbeEntity(r: FactExchange, pf: FactExchange, eid: string): boolean {
  if (r.transport !== 'rest' || pf.transport !== 'rest' || r.origin !== pf.origin) return false
  const rc = pathSegs(r.pathAndQuery),
    pc = pathSegs(pf.pathAndQuery),
    i = pc.indexOf(eid)
  if (i < 1 || (rc.length !== i && !(rc.length === i + 1 && rc[i] === eid))) return false
  return pc.slice(0, i).every((seg, k) => rc[k] === seg)
}
/**
 * The first event establishing E decides: a non-read 2xx naming E attributes creation to its actor; an earlier
 * outranking same-tenant substantive 2xx read of E's own resource carrying E as a record primary id proves E
 * pre-existed, but only before ANY non-4xx write of the probe principal (an opaque earlier create could have minted E).
 */
function entityCreatedByAttacker(ctx: DynamicPremiseContext, entityId: string): boolean {
  const pk = credId(ctx.probe, ctx.pf)
  const byProbe = (f: FactExchange): boolean =>
    f.canonicalActor === ctx.pf.canonicalActor || Boolean(pk && credKey(f) === pk)
  let probeWrote = false
  for (const f of ctx.graph.exchanges) {
    if (f.isReadOperation) {
      const ck = credKey(f)
      if (
        !probeWrote &&
        f.seq < ctx.pf.seq &&
        isOk2xx(f) &&
        isSubstantiveSuccess(f) &&
        !f.isAnonymous &&
        f.tenant === ctx.tenant &&
        ctx.atLeast(f.role) &&
        f.canonicalActor !== null &&
        !byProbe(f) &&
        Boolean(ck && ck !== pk) &&
        readAddressesProbeEntity(f, ctx.pf, entityId) &&
        collectResponsePrimaryIds(f.responseJson).has(entityId)
      )
        return false
      continue
    }
    if (
      isOk2xx(f) &&
      (f.objectIds.includes(entityId) || collectSubjectIds(f.responseJson).has(entityId))
    )
      return byProbe(f)
    if (byProbe(f) && !outcomeIsClientRejection(foldStatus(f.status))) probeWrote = true
  }
  return false
}
function findExistingCollectionTarget(
  ownSib: FactExchange,
  ctx: DynamicPremiseContext,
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
    (ctx.pf.responseBody ?? '').trim() === ''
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
    if (id.length < 2 || excluded.has(id) || (want && id !== want)) continue
    if (respIds.size > 0 && !respIds.has(id)) continue
    const bound = restItemSeg !== null ? restItemSeg === id : !!pfToks?.has(id)
    if (bound && !entityCreatedByAttacker(ctx, id)) return id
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
 * BH86: a server page gate is a path-addressed page (a REST read) whose exact path and query the probe itself targets
 * (a form or Next action posted to that page), in the probe's origin. On a multiplexed endpoint (GraphQL, JSON-RPC,
 * tRPC, Socket.IO, WebSocket) the path names no page, so a denial there never gates another operation.
 */
const pageAddressesProbe = (page: FactExchange, pf: FactExchange): boolean =>
  page.transport === 'rest' &&
  (pf.transport === 'rest' || pf.transport === 'next-action') &&
  samePathAndQuery(page, pf) &&
  bindEvidence([{ dimension: 'origin', claim: pf.origin, citation: page.origin }]).bound
function validateServerPageGate(
  p: ServerPageGatePremise,
  ctx: DynamicPremiseContext,
): DynamicCheckResult {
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
    own = getTx(tx, p.ownerPageId, ctx.probe.exchangeId)
  if (
    !own ||
    !own.fact.isReadOperation ||
    !pageAddressesProbe(own.fact, ctx.pf) ||
    isAnonExchange(own.ex) ||
    own.fact.tenant !== ctx.tenant ||
    !ctx.atLeast(own.ex.actorRole) ||
    !distinctPrincipal(own, ctx.probe, ctx.pf) ||
    hasRedirHdr(own.fact) ||
    !outcomeIsOk(foldOutcome(own.fact)) ||
    !isSubstantiveSuccess(own.fact)
  ) {
    return no(
      'page_gate_owner_not_ok',
      'ownerPage must be substantive non-redirect 200 on probe route',
    )
  }
  const mem = getTx(tx, p.memberDeniedPageId, ctx.probe.exchangeId)
  const soft = mem && !isPageGateDenied(mem.fact) ? softDeniedTemplate(mem, ctx) : null
  if (
    !mem ||
    mem.ex.exchangeId === own.ex.exchangeId ||
    !mem.fact.isReadOperation ||
    !(
      pageAddressesProbe(mem.fact, ctx.pf) &&
      bindEvidence([operationRequirement(own.fact, mem.fact)]).bound
    ) ||
    !nonCredHeadersMatch(own.fact, mem.fact) ||
    isAnonExchange(mem.ex) ||
    mem.fact.tenant !== ctx.tenant ||
    mem.fact.canonicalActor !== ctx.pf.canonicalActor ||
    !sameCred(mem, ctx.probe, ctx.pf) ||
    (soft === null && !isPageGateDenied(mem.fact))
  ) {
    return no(
      'page_gate_member_not_denied',
      'memberDeniedPage must be server-denied on probe route',
    )
  }
  if (own.fact.seq >= ctx.pf.seq || mem.fact.seq >= ctx.pf.seq) {
    return no('denial_witness_not_before_probe', 'page gate witnesses must precede probe')
  }
  const alive = resolveAlive(tx, p.memberAliveId, mem.fact, ctx)
  if (!alive) return no('denial_witness_session_unproven', 'post-denial memberAlive 2xx required')
  const self = aliveSelfIds(alive, p, ctx)
  if (!self || self.has(tSub) || namesSelf(ctx.pf, self))
    return no('page_gate_self_mutation', 'memberAlive self-identity unanchored or named by probe')
  const pageOk = (f: FactExchange) =>
    f.exchangeId !== mem.fact.exchangeId &&
    f.isReadOperation &&
    samePathAndQuery(f, mem.fact) &&
    !isPageGateDenied(f) &&
    (soft === null || softTemplateOf(f) !== soft)
  if (hasContradictingMemberSuccess(ctx, pageOk)) {
    return no(
      'page_gate_member_not_denied',
      'transcript contains contradicting substantive 2xx on denied page',
    )
  }
  const excl = new Set([own.fact.exchangeId, mem.fact.exchangeId, ctx.pf.exchangeId])
  if (
    hasInterveningWindowMutation(ctx, Math.min(own.fact.seq, mem.fact.seq), excl, p, self, [
      p.targetSubject,
    ])
  ) {
    return no(
      'intervening_role_mutation',
      'intervening mutation (or actor-bound control) between denial witness and probe',
    )
  }
  return OK
}
function validateDynamicSiblingDenial(
  p: DynamicSiblingDenialPremise,
  ctx: DynamicPremiseContext,
): DynamicCheckResult {
  if (ctx.pf.isReadOperation || (p.probeEffectRank !== 1 && p.probeEffectRank !== 2)) {
    return no(
      'sibling_probe_is_read',
      'dynamic_sibling_denial requires non-read probe with rank >= 1',
    )
  }
  if (p.sibEffectRank !== 0 && p.sibEffectRank !== 1 && p.sibEffectRank !== 2)
    return no('non_monotonic_sibling_effect_rank', 'invalid rank')
  const tx = indexTx(ctx.graph, ctx.transcript),
    own = getTx(tx, p.ownerSibId, ctx.probe.exchangeId),
    mem = getTx(tx, p.memberSibId, ctx.probe.exchangeId)
  if (!own || !mem || own.ex.exchangeId === mem.ex.exchangeId)
    return no('sibling_witness_not_found', 'ownerSibId and memberSibId required')
  const typedDenial = isStrictAuthzDenial(mem.fact) || isWire401Denial(mem.fact)
  const soft = typedDenial ? null : softDeniedTemplate(mem, ctx)
  if (
    own.fact.origin !== ctx.pf.origin ||
    mem.fact.origin !== ctx.pf.origin ||
    own.fact.operationKey !== mem.fact.operationKey ||
    own.fact.operationKey === ctx.pf.operationKey ||
    !sameConcreteTarget(own.fact, mem.fact) ||
    canonicalBodyText(own.ex.requestBody) !== canonicalBodyText(mem.ex.requestBody) ||
    !nonCredHeadersMatch(own.fact, mem.fact)
  ) {
    return no(
      'sibling_witness_target_mismatch',
      'ownerSib and memberSib must be ONF-identical with matching headers',
    )
  }
  if (
    isAnonExchange(own.ex) ||
    own.fact.tenant !== ctx.tenant ||
    !ctx.atLeast(own.ex.actorRole) ||
    !distinctPrincipal(own, ctx.probe, ctx.pf) ||
    !outcomeIsOk(foldOutcome(own.fact)) ||
    !isSubstantiveSuccess(own.fact)
  ) {
    return no(
      'sibling_owner_not_ok',
      'ownerSib must be substantive 2xx by privileged same-tenant actor',
    )
  }
  if (
    isAnonExchange(mem.ex) ||
    mem.fact.tenant !== ctx.tenant ||
    mem.fact.canonicalActor !== ctx.pf.canonicalActor ||
    !sameCred(mem, ctx.probe, ctx.pf) ||
    (!typedDenial && soft === null)
  ) {
    return no(
      'sibling_witness_not_authz_denied',
      'memberSib must be strict 403, 200 typed FORBIDDEN, a guarded wire 401, or a soft-200 denial',
    )
  }
  if (own.fact.seq >= ctx.pf.seq || mem.fact.seq >= ctx.pf.seq) {
    return no('denial_witness_not_before_probe', 'sibling witnesses must precede probe')
  }
  const alive = resolveAlive(tx, p.memberAliveId, mem.fact, ctx)
  if (!alive) return no('denial_witness_session_unproven', 'post-denial memberAlive 2xx required')
  const contradicts = (f: FactExchange): boolean =>
    f.operationKey === mem.fact.operationKey && (soft === null || softTemplateOf(f) !== soft)
  if (hasContradictingMemberSuccess(ctx, contradicts)) {
    return no(
      'sibling_witness_not_authz_denied',
      'transcript contains contradicting substantive 2xx on sibling operation',
    )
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
  if (
    hasInterveningWindowMutation(ctx, Math.min(own.fact.seq, mem.fact.seq), excl, p, self, tIds)
  ) {
    return no(
      'intervening_role_mutation',
      'intervening mutation (or actor-bound control) between sibling witness and probe',
    )
  }
  const gap401 =
    isStrictAuthzDenial(mem.fact) || soft !== null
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
    return no(
      'non_monotonic_sibling_effect_rank',
      'sibEffectRank contradicts sibling operation class',
    )
  }
  if (p.scope === 'same_owner_entity') {
    const eid = normStr(p.entityId)
    if (
      !self ||
      eid.length < 2 ||
      eid.length > 128 ||
      eid === ctx.tenant ||
      eid === normStr(ctx.pf.canonicalActor) ||
      eid === normStr(ctx.probe.actorPersona) ||
      self.has(eid) ||
      namesSelf(ctx.pf, self) ||
      !requestTokens(mem.fact)?.has(eid) ||
      !requestTokens(ctx.pf)?.has(eid) ||
      entityCreatedByAttacker(ctx, eid)
    ) {
      return no(
        'sibling_entity_not_bound_by_probe',
        'owner entity E and non-self actorSubject must bind sibling and probe',
      )
    }
    if (effSib > p.probeEffectRank || !scopeACoversProbe(mem.fact, ctx.pf, eid)) {
      return no(
        'non_monotonic_sibling_effect_rank',
        'sibling denial must be canonical REST read covering probe on entity E',
      )
    }
    return OK
  }
  if (p.scope === 'collection_read_gate') {
    if (!self) {
      return no(
        'sibling_not_collection_read_gate',
        'collection_read_gate requires attested non-self actorSubject',
      )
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
      idFreeRead(mem.fact, ctx.pf, ctx.tenant, 'filter', p.sharedScopeIds) === 'free' &&
      sharesNarrowRouter(mem.fact, ctx.pf, p.routeModuleId)
      ? OK
      : no(
          'sibling_not_collection_read_gate',
          'collection_read_gate requires ID-free read, narrow router, and pre-existing item id',
        )
  }
  return no('invalid_dynamic_sibling_scope', 'unsupported dynamic_sibling_denial scope')
}
export const isDynamicDeleteProbe = (
  p: { readonly kind: string; readonly probeEffectRank?: number },
  pf: FactExchange,
): boolean =>
  p.kind === 'dynamic_sibling_denial'
    ? p.probeEffectRank === 2
    : p.kind === 'server_page_gate' && (p.probeEffectRank === 2 || pf.method === 'DELETE')
export const validateDynamicPremise = (
  p: DynamicRolePremise,
  ctx: DynamicPremiseContext,
): DynamicCheckResult =>
  p.kind === 'server_page_gate'
    ? validateServerPageGate(p, withAttestedCarriers(ctx, p.attestedAuthHeaders))
    : validateDynamicSiblingDenial(p, withAttestedCarriers(ctx, p.attestedAuthHeaders))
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
  const ctx = withAttestedCarriers(rawCtx, p.attestedAuthHeaders),
    bF = ctx.graph.exchangesById.get(rawBF.exchangeId) ?? rawBF,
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
    return no(
      'readback_persona_mismatch',
      'delete custody requires one non-attacker readback session',
    )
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
  if (delEffect) {
    const delBound =
      existing !== null &&
      bindsEntity(bF, existing) &&
      collectResponsePrimaryIds(bF.responseJson).has(existing) &&
      !!requestTokens(aF)?.has(existing)
    return sameOwnerSession && delBound
      ? OK
      : no(
          'sibling_not_collection_read_gate',
          'delete readback must be same owner session binding deleted item primary id',
        )
  }
  const sameCol =
    bF.operationKey === own.fact.operationKey &&
    sameConcreteTarget(bF, own.fact) &&
    aF.operationKey === own.fact.operationKey &&
    sameConcreteTarget(aF, own.fact)
  const itemBound =
    existing !== null &&
    collectCollectionItemPrimaryIds(bF.responseJson).has(existing) &&
    collectCollectionItemPrimaryIds(aF.responseJson).has(existing)
  return sameOwnerSession && sameCol && itemBound
    ? OK
    : no(
        'sibling_not_collection_read_gate',
        'before/after readback must be same owner session on gated collection binding item primary id',
      )
}
