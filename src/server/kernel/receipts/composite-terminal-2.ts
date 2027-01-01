import {
  isHttp2xx as is2xx,
  isHttpAuthDenied,
  isHttpDeniedOrNotFound,
} from '../fact-graph/predicates.ts'
import {
  isZeroDeltaPostMutationReadback,
  TENANT_SCOPE_PATH_NOUN_RE,
} from '../invariants/state-witness.ts'
import {
  decodeEntryRequest,
  isStructuredEnvelopeTransport,
  protocolControlArgsMatch,
} from '../support/protocol-entry-codec.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { clockSpanOf, strictlyBeforeByHostOrder } from '../support/host-order.ts'
import { partReadings } from '../support/decoded-request-plane.ts'
import { readStepJson, repeatsJsonKey } from '../support/json-leaves.ts'
import { stableCanonicalJson } from '../support/signed-url-exchange.ts'
import { reqPlane } from '../support/transcript-host-view.ts'
import { parseRoleMemberships } from '../../oracle-invariants.ts'
import { originsAgree } from '../../v8-oracle-families.ts'
import {
  canonicalNonAuthQuery,
  cleanExactPath,
  entryMatchesEntity,
  extractHostTargetMarkers,
  readableHostMarkers,
  type CapOriginIndex,
} from '../../v8-oracle-hydrate.ts'
import {
  type Entry,
  type PersonaPrivilegeProfile,
  type StrSet,
  type AliasMap,
  type ExchangeTenantPrivilegeResult,
  extractRouteTenantMarkers,
  rawPath,
  respTenants,
  scanEntryTenantMarkers,
  withTextTokens,
  rawActor,
  tl,
  type ControlTargetBindingContext,
  jsonTenants,
  ws,
  splitCleanSegs,
  isDyn,
  type EntryMap,
  type HE,
  isNum,
  parsePersonaPrivilegeProfile,
} from './composite-terminal-1.ts'

/** Resolve acting tenant of an exec-arm exchange and fail closed on admin-tenant or ambiguous standing (R4-H-6). */
export function evaluateExchangeTenantPrivilege(
  entry: Entry,
  profile: PersonaPrivilegeProfile,
  capIdx: CapOriginIndex,
  opts: {
    isTermHop: boolean
    isDualTenantAbac: boolean
    allowDualAbacPrimeHop: boolean
    mintedEntityIds?: StrSet
    tenantAliases?: AliasMap
  },
): ExchangeTenantPrivilegeResult {
  const forbid = (
    reason: string,
    resolvedTenant: string | null = null,
  ): ExchangeTenantPrivilegeResult => ({ forbidden: true, reason, resolvedTenant })
  const allow = (resolvedTenant: string | null = null): ExchangeTenantPrivilegeResult => ({
    forbidden: false,
    resolvedTenant,
  })
  const adminMsg = (t: string) =>
    `dual-membership persona holds admin/owner in acting tenant "${t}"`
  const ambig = (d = '') => `ambiguous acting tenant${d} for dual-membership persona`
  if (profile.alwaysForbidden) return forbid('privileged persona/role is forbidden')
  if (!profile.isMixedDual) return allow()
  const al = opts.tenantAliases,
    canon = (t: string) => canonicalTenantOf(t, al)
  const routeTs = new Set(
    [...extractRouteTenantMarkers(rawPath(entry), profile.allTenants)].map(canon),
  )
  const rTs = new Set([...respTenants(entry, profile.allTenants).markers].map(canon))
  // QA-7D9F4030B: an unreadable request or a clipped response resolves no tenant (`null`), and fails closed below once no
  // admin tenant hits.
  const hostTs = readableHostMarkers(
    extractHostTargetMarkers(
      entry,
      profile.allTenants,
      e => scanEntryTenantMarkers(e, profile.allTenants),
      opts.mintedEntityIds,
      al,
    ),
  )
  // Host-known gating narrows only resolution: the ambiguity veto also counts non-host-known text tenant values (as the
  // JSON path does), so an unknown CSV/KV tenant beside a host-bound tenant fails closed.
  const vetoMs = extractHostTargetMarkers(
      entry,
      profile.allTenants,
      e => scanEntryTenantMarkers(e, profile.allTenants, withTextTokens(profile.allTenants, e)),
      opts.mintedEntityIds,
      al,
    ),
    vetoTs = readableHostMarkers(vetoMs)
  const capTs = new Set<string>(),
    rawA = rawActor(entry)
  for (const c of [
    ...(rawA?.startsWith('cap:') ? [rawA] : []),
    ...(entry.consumedCapabilities ?? []),
  ]) {
    const lt = capIdx.loginTenantOf(c)
    if (lt) capTs.add(canon(tl(lt)))
  }
  const declT = entry.step.actor.tenant?.trim() ? canon(tl(entry.step.actor.tenant)) : null
  const adminHit = [...new Set([...routeTs, ...rTs, ...(hostTs ?? [])])].find(t =>
    profile.adminTenants.has(t),
  )
  if (adminHit)
    return !opts.isTermHop && opts.allowDualAbacPrimeHop
      ? allow(adminHit)
      : forbid(adminMsg(adminHit), adminHit)
  if (!hostTs || !vetoTs)
    return forbid(
      ambig(
        vetoMs.kind === 'clipped'
          ? ' (response past the read ceiling)'
          : ' (unreadable request body)',
      ),
    )
  const ambigTs = new Set([...hostTs, ...vetoTs])
  if (ambigTs.size > 1) return forbid(ambig(` (${[...ambigTs].sort().join(', ')})`))
  if (hostTs.size === 1) return allow([...hostTs][0]!)
  if (opts.isTermHop || !opts.isDualTenantAbac)
    return forbid(ambig(' (no host-bound route or response tenant)'))
  const fb = capTs.size > 0 ? [...capTs] : declT ? [declT] : []
  const fbAdmin = fb.find(t => profile.adminTenants.has(t))
  if (fbAdmin)
    return opts.allowDualAbacPrimeHop ? allow(fbAdmin) : forbid(adminMsg(fbAdmin), fbAdmin)
  const lowHit = fb.find(t => profile.lowPrivTenants.has(t))
  return fb.length === 1 && lowHit ? allow(lowHit) : forbid(ambig())
}

export function collectJsonLeavesForId(node: unknown, targetLow: string, d = 0): boolean {
  if (d > 5 || node == null) return false
  if (typeof node === 'string') return tl(node) === targetLow
  if (typeof node === 'number') return String(node) === targetLow
  if (Array.isArray(node))
    return node.slice(0, 64).some(x => collectJsonLeavesForId(x, targetLow, d + 1))
  return (
    typeof node === 'object' &&
    Object.values(node as Record<string, unknown>).some(v =>
      collectJsonLeavesForId(v, targetLow, d + 1),
    )
  )
}
export function hasPositiveSameOwnerReadback(
  ctrl: Entry,
  ref: Entry,
  ctrlDynIds: readonly string[],
  ctx: ControlTargetBindingContext,
): boolean {
  const refOwners = new Set([...jsonTenants(ref)].filter(t => !ctx.attackerTenants.has(t)))
  if (refOwners.size === 0) return false
  const cands = new Set(ctrlDynIds.map(tl).filter(Boolean))
  if (ctrl.entityId?.trim()) cands.add(tl(ctrl.entityId))
  if (cands.size === 0) return false
  for (const e of ctx.entriesById.values()) {
    if (
      e.exchangeId === ctrl.exchangeId ||
      e.exchangeId === ref.exchangeId ||
      !is2xx(e.step.status)
    )
      continue
    const owners = jsonTenants(e)
    if (owners.size === 0 || ![...owners].some(t => refOwners.has(t))) continue
    for (const cid of cands)
      if (entryMatchesEntity(e, cid) || collectJsonLeavesForId(e.step.json, cid)) return true
  }
  return false
}
const reqView = ({ correlationIds: _omit, ...e }: Entry): Entry => {
  const p = cleanExactPath(rawPath(e)),
    q = canonicalNonAuthQuery(rawPath(e))
  return {
    ...e,
    step: { ...e.step, json: null, ...(p ? { pathAndQuery: q ? `${p}?${q}` : p } : {}) },
  }
} // QA-14E6205D7: no response echo, correlation-id leaf, or auth-ignored query spoof
export const addressesClaimObject = (c: Entry, r: Entry, eid: string): boolean =>
  (!eid || entryMatchesEntity(reqView(r.entityId?.trim() ? c : r), eid)) && bodyArgsAgree(c, r)

export const EPHEMERAL_HANDLE_KEY_RE =
  /^(?:job|task|run|handle|ticket|nonce|request|batch|export|download|upload|cursor|attempt|operation)(?:ids?)?$/
const SELF_GENERIC_SLUG_RE =
  /^(?:me|self|mine|my|current|default|public|shared|all|any|global|system|internal|none|null|undefined|active|primary)$/
const NON_ALIAS_TOKENS = ws(
  '__proto__ constructor prototype tostring tolocalestring valueof hasownproperty isprototypeof propertyisenumerable ' +
    '__definegetter__ __definesetter__ __lookupgetter__ __lookupsetter__ admin owner root api',
)
const PATH_TRAVERSAL_RE = /(?:^|\/)\.\.?(?:\/|$)|;|%2e|%2f|%5c/i
export const MISSING_PARAM_A_RE =
  /\b(?:missing[_\s-]?(?:required[_\s-]?)?|required[_\s-]?)(?:query[_\s-]?)?param(?:eter)?\b/i
export const MISSING_PARAM_B_RE = /\bparam(?:eter)?\s+[a-z0-9_.-]+\s+(?:is\s+)?required\b/i
const CTRL_REASON_SECRET_RE =
  /\b(?:bearer|basic|token|apikey)\s+[\w.~+/=-]+|\?[^\s,;)\]]+|(?:authorization|cookie|x-api-key|secret|password|token|sig(?:nature)?)\s*[:=]\s*[^\s,;)\]]+/gi
export const MIXED_DUAL_EXEMPT_RE = /^(?:injection_or_redirect|oob|browser|v8_economic)$/
/** Host-attested tenant slug aliases (`lowercaseSlug -> canonicalTenantId`) in a fail-closed null-prototype map (R4-H-5). */
export function deriveHostTenantAliases(
  labels?: AliasMap | null,
  explicit?: AliasMap | null,
  knownTenants?: Iterable<string> | null,
): AliasMap | undefined {
  const out = Object.create(null) as Record<string, string>,
    conflicted = new Set<string>(),
    tenantIds = new Set<string>()
  const norm = (v: unknown): string => (typeof v === 'string' ? tl(v) : '')
  const bad = (t: string): boolean =>
    !/^[a-z0-9][a-z0-9._:-]{0,63}$/.test(t) ||
    SELF_GENERIC_SLUG_RE.test(t) ||
    NON_ALIAS_TOKENS.has(t) ||
    TENANT_SCOPE_PATH_NOUN_RE.test(t) ||
    /^v\d{1,3}$/.test(t)
  const add = (rawS: unknown, rawT: unknown): void => {
    const s = norm(rawS),
      t = norm(rawT)
    if (!s || !t || s === t || conflicted.has(s) || bad(s) || bad(t)) return
    if (Object.hasOwn(out, s) && out[s] !== t) {
      conflicted.add(s)
      delete out[s]
    } else out[s] = t
  }
  for (const kt of knownTenants ?? []) {
    const n = norm(kt)
    if (n) tenantIds.add(n)
  }
  for (const label of Object.values(labels ?? {})) {
    if (typeof label !== 'string') continue
    for (const seg of label.split('|')) {
      for (const m of parseRoleMemberships(seg)) if (m.tenant) tenantIds.add(norm(m.tenant))
      for (const m of seg.matchAll(/\[([^\]]*)\]\s*\(\s*([^()\s]+)\s*\)/g)) {
        const slugs = [
          ...new Set(
            m[1]!
              .split(/[;,]/)
              .map(a => /^slug\s*=\s*(.+)$/i.exec(a.trim())?.[1])
              .filter((x): x is string => Boolean(x))
              .map(norm),
          ),
        ]
        if (slugs.length > 1) {
          for (const s of slugs) {
            conflicted.add(s)
            delete out[s]
          }
        } else if (slugs.length === 1) add(slugs[0], m[2])
      }
    }
  }
  const attested = new Set(tenantIds)
  for (const [s, t] of Object.entries(explicit ?? {})) add(s, t)
  const keys = new Set(Object.keys(out))
  for (const t of Object.values(out)) tenantIds.add(t)
  for (const s of Object.keys(out))
    if (tenantIds.has(s) || (keys.has(out[s]!) && !attested.has(out[s]!))) delete out[s]
  return Object.keys(out).length > 0 ? out : undefined
}
/** Canonicalize a lowercase tenant marker through a {@link deriveHostTenantAliases} map (own keys only). */
export const canonicalTenantOf = (t: string, aliases?: AliasMap): string =>
  aliases && Object.hasOwn(aliases, t) ? aliases[t]! : t
export function nonAuthQueryPairs(raw: string): Array<[string, string, string]> | null {
  const q = raw.indexOf('?')
  if (q < 0) return []
  const out: Array<[string, string, string]> = []
  for (const [k, v] of new URLSearchParams(raw.slice(q + 1).split('#', 1)[0]!).entries()) {
    const tk = k.trim(),
      lk = tk.toLowerCase()
    if (!lk) return null
    if (canonicalNonAuthQuery(`?${encodeURIComponent(lk)}=x`) !== '') out.push([lk, tk, v.trim()])
  }
  return out
}
export function extractScopedForeignPathInfo(
  raw: string,
  attacker: StrSet,
  aliases?: AliasMap,
): { slugs: string[]; hasConcreteResourceId: boolean } | null {
  const p = raw.split(/[?#]/, 1)[0] ?? ''
  if (!p || PATH_TRAVERSAL_RE.test(p)) return null
  const segs = splitCleanSegs(p),
    slugs: string[] = []
  let lastIdx = -1
  for (let i = 0; i < segs.length - 1; i++) {
    if (!TENANT_SCOPE_PATH_NOUN_RE.test(segs[i]!)) continue
    const slug = segs[i + 1]!
    if (
      !slug ||
      slug.includes('/') ||
      slug === '.' ||
      slug === '..' ||
      attacker.has(slug) ||
      attacker.has(canonicalTenantOf(slug, aliases)) ||
      SELF_GENERIC_SLUG_RE.test(slug)
    )
      return null
    slugs.push(slug)
    lastIdx = i + 1
  }
  return slugs.length === 0 || lastIdx >= segs.length - 1
    ? null
    : { slugs, hasConcreteResourceId: segs.slice(lastIdx + 1).some(isDyn) }
}

/** Compact, secret-scrubbed summary of why candidate denied controls failed to bind the terminal target. */
export function summarizeCtrlRejectReasons(reasons: readonly string[]): string {
  if (reasons.length === 0) return ''
  const clean = reasons
    .map(r =>
      r
        .replace(/[\r\n]+/g, ' ')
        .replace(CTRL_REASON_SECRET_RE, '[redacted]')
        .trim(),
    )
    .filter(Boolean)
  return clean.length > 0 ? `rejected=[${clean.join('; ')}]` : ''
}
export const MIXED_DUAL_MUTATION_READBACK_HINT =
  'terminal_impact_unproven: mixed_dual_tenant_mutation_requires_readback — a state-mutating terminal ' +
  '(POST/PUT/PATCH/DELETE) by a multi-tenant persona holding mixed admin/member standing is only a bare 2xx ' +
  'intermediate acknowledgement; cite postChainReadbackExchangeIds with a host-verified post-mutation readback ' +
  'proving the durable cross-tenant effect (ownership/authorization state change or unlocked downstream ' +
  'foreign-tenant access) backed by a clean denied control on the target/downstream resource'
export interface ReadbackAuditBase {
  entriesById: EntryMap
  hasEntryBody: (e: Entry) => boolean
  isStubEntry: (e: Entry) => boolean
}
export interface MixedDualReadbackAuditContext extends ReadbackAuditBase {
  postRbCandidateIds: readonly string[]
  preChainControlIds: readonly string[]
  attackerTenants: StrSet
  knownTenants: StrSet
  mintedIds: StrSet
  ctrlCtx: ControlTargetBindingContext
  tenantAliases?: AliasMap
  terminalCtrl?: Entry
  probeActorOf: (e: Entry) => string | null
  roleOf: (e: Entry) => string | null
  sameCred: (a: Entry, b: Entry) => boolean
  alias: {
    canonKey: (h: string | null | undefined) => string | null
    handlesOf: (h: string | null | undefined) => string[]
    sameAccount: (a: Entry, b: Entry) => boolean
    labelOf: (a: string | null | undefined, rl?: string | null) => string | null
  }
}
/** `later` provably follows `earlier` (C60-S9: host order comes only from a sealed `EvidenceView`, never raw `seq`). */
export type HostAfter = (later: Entry, earlier: Entry) => boolean
const TRANSCRIPT_EPOCH: TimelineEpoch = Object.freeze({ id: 'composite-transcript' })
export type TranscriptView = EvidenceView | null
/**
 * Seals the transcript into one legacy host-window view (S1d `hydratable_entries` adapter). A transcript the seal rejects
 * outright (a non-integer sequence, an empty id) yields no view: `hostAfterIn` then orders it as an untimed transcript.
 */
export function sealTranscriptView(entries: Iterable<HE>): TranscriptView {
  const byId = new Map<string, HE>()
  for (const e of entries) byId.set(e.exchangeId, e)
  try {
    return sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch: TRANSCRIPT_EPOCH,
      custody: 'legacy_host_window',
      entries: [...byId.values()],
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
/**
 * Host order over a transcript: two sealed exchanges compare only through `view.order()` (a host wall clock that
 * contradicts it never credits). A pair the view cannot admit (an unsequenced, untargeted or response-less exchange,
 * or no view at all) keeps the untimed-transcript rule: strictly later host wall clock, else unordered (never after).
 */
export const hostAfterIn =
  (view: TranscriptView): HostAfter =>
  (later, earlier) => {
    const clockAfter = isNum(later.timestampMs) && isNum(earlier.timestampMs)
    const [l, e] = view ? [view.ref(later.exchangeId), view.ref(earlier.exchangeId)] : []
    if (!view || !l || !e || 'kind' in l || 'kind' in e)
      return clockAfter && later.timestampMs! > earlier.timestampMs!
    return (
      view.order(l, e) === 'after' && !(clockAfter && later.timestampMs! < earlier.timestampMs!)
    )
  }
/** R3-05: seal every exchange (no target / status hides no order or body); `rank` seals unsequenced bodies too. */
export const sealWhole = (es: Iterable<HE>, rank: boolean): TranscriptView =>
  sealTranscriptView(
    [...es].map((e, i) => ({
      ...e,
      ...(rank ? { seq: i } : {}),
      step: { ...e.step, pathAndQuery: e.step.pathAndQuery || '/', status: e.step.status ?? 0 },
    })),
  )
export const transcriptHostAfter = (x: Iterable<HE>): HostAfter => hostAfterIn(sealWhole(x, false))
export interface HostOrdered {
  after: HostAfter
}
/**
 * QA-A1A78DA5D n6: `later` causally follows `earlier`: the base host order `after` holds AND `earlier` completed
 * strictly before `later` was sent (`host-order.ts` host spans). A pair whose spans overlap or straddle (`later` sent
 * while `earlier` was still in flight), a malformed or one-sided span, or a span against an unstamped arm never
 * follows; only a wholly untimed pair keeps `after` alone.
 */
export const hostSpanAfter =
  (after: HostAfter): HostAfter =>
  (later, earlier) =>
    strictlyBeforeByHostOrder(
      { e: earlier, span: clockSpanOf(earlier) },
      { e: later, span: clockSpanOf(later) },
      (a, b) => after(b.e, a.e),
    )
/**
 * C60-S9 host-order window: a terminal-hop control replays the terminal against the chain's resulting state, so it must
 * start after every upstream chain exchange completed (`after` plus non-overlapping host clock spans when recorded). An
 * arm the transcript places before an upstream exchange straddles the chain and may observe a half-applied upstream
 * state: its denial binds nothing. Fail closed: an arm the host cannot prove strictly after an upstream exchange
 * (concurrent, half-overlapping, touching, tied, unordered, or malformed/mixed span) straddles it too. Declared
 * pre-chain controls and ablation replays (`ownStateIds`) run their own state and keep their binding rules.
 */
export function straddlesUpstreamWindow(
  upstream: readonly Entry[],
  after: HostAfter,
  ownStateIds: Iterable<string>,
): (ctrl: Entry) => boolean {
  const own = new Set(ownStateIds),
    follows = hostSpanAfter(after)
  return ctrl =>
    !own.has(ctrl.exchangeId) &&
    upstream.some(u => u.exchangeId !== ctrl.exchangeId && !follows(ctrl, u))
}
/** One reject reason per distinct straddling control candidate. */
export const straddleRejectReasons = (
  cands: readonly (Entry | undefined)[],
  straddles: (ctrl: Entry) => boolean,
): string[] =>
  [...new Set(cands)].flatMap(e =>
    e && straddles(e) ? [`${e.exchangeId}: host order straddles the upstream chain window`] : [],
  )
export interface ViewOrdered extends HostOrdered {
  view: TranscriptView
}
/**
 * C60-S9 object binding: on a shared structured endpoint (GraphQL / tRPC / JSON-RPC) the path never addresses the object,
 * the envelope arguments do, so both requests must carry the same arguments (`protocolControlArgsMatch`, per-slot
 * GraphQL text included). A REST request addresses its object by path and query, bound by their own comparators.
 */
export function sameEnvelopeObject(a: Entry, b: Entry): boolean {
  const [da, db] = [decodeEntryRequest(a), decodeEntryRequest(b)]
  return (
    (!isStructuredEnvelopeTransport(da.transport) &&
      !isStructuredEnvelopeTransport(db.transport)) ||
    protocolControlArgsMatch(a, b, da, db).matched
  )
}
type SealedBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'record'; readonly args: Readonly<Record<string, unknown>> }
  | { readonly kind: 'opaque'; readonly key: string }
  | { readonly kind: 'unreadable' }
const codecBodyArgs = (d: ReturnType<typeof decodeEntryRequest>): Record<string, unknown> => {
  const body = new Set(d.argSlots.filter(s => s.location === 'body').map(s => s.name))
  const non = new Set(
    d.argSlots.filter(s => s.location !== 'body' && !body.has(s.name)).map(s => s.name),
  )
  return Object.fromEntries(Object.entries(d.args).filter(([k]) => !non.has(k)))
}
function sealedBody(e: Entry, d = decodeEntryRequest(e)): SealedBody {
  if (!e.exchangeId?.trim()) return { kind: 'unreadable' }
  const p = reqPlane(e)
  if (!p.recorded) return { kind: 'none' }
  if (p.text === null || repeatsJsonKey(p.text) || p.readings.length !== 1)
    return { kind: 'unreadable' }
  if (p.text.trim() === '') return { kind: 'none' }
  if (isStructuredEnvelopeTransport(d.transport)) return { kind: 'record', args: codecBodyArgs(d) }
  const v = p.readings[0]
  if (v !== null && typeof v === 'object' && !Array.isArray(v))
    return { kind: 'record', args: v as Record<string, unknown> }
  if (Array.isArray(v)) {
    const k = stableCanonicalJson(v)
    return k === null ? { kind: 'unreadable' } : { kind: 'opaque', key: `json:${k}` }
  }
  if (
    d.transport !== 'next-action' &&
    d.argSlots.length < 64 &&
    d.argSlots.some(s => s.location === 'body')
  )
    return { kind: 'record', args: codecBodyArgs(d) }
  return { kind: 'opaque', key: `raw:${p.text.trim()}` }
}
const sealedBodyKey = (b: SealedBody): string | null =>
  b.kind === 'none'
    ? 'record:{}'
    : b.kind === 'record'
      ? (k => (k === null ? null : `record:${k}`))(stableCanonicalJson(b.args))
      : b.kind === 'opaque'
        ? b.key
        : null
const bodyArgsAgree = (c: Entry, r: Entry): boolean => {
  const dr = decodeEntryRequest(r),
    [a, b] = [sealedBody(c), sealedBody(r, dr)]
  if (a.kind === 'unreadable' || b.kind === 'unreadable') return false
  if (a.kind === 'none')
    return (
      b.kind === 'none' ||
      (b.kind === 'record' &&
        (Object.keys(b.args).length === 0 ||
          (isHttpAuthDenied(c.step.status) &&
            dr.transport !== 'next-action' &&
            stableCanonicalJson(b.args) !== null)))
    )
  if (b.kind === 'none') return a.kind === 'record' && Object.keys(a.args).length === 0
  if (a.kind === 'opaque' || b.kind === 'opaque')
    return a.kind === 'opaque' && b.kind === 'opaque' && a.key === b.key
  const [ak, bk] = [Object.keys(a.args), Object.keys(b.args)]
  const exact = ak.length === bk.length && ak.every(k => Object.hasOwn(b.args, k))
  const pathAbl =
    isHttpDeniedOrNotFound(c.step.status) &&
    !isHttpAuthDenied(c.step.status) &&
    dr.transport !== 'next-action' &&
    splitCleanSegs(rawPath(r)).some(isDyn) &&
    bk.every(k => Object.hasOwn(a.args, k))
  if (!exact && !pathAbl) return false
  const m = stableCanonicalJson({ ...b.args, ...a.args })
  return m !== null && m === stableCanonicalJson({ ...a.args, ...b.args })
}
/**
 * C60-S9 replay target: a Mode-A replay re-sends the probe's own request, so it carries the same envelope object and
 * the same body arguments on every transport (a REST body can address the object too: `POST /redeem {code}`).
 */
export const sameReplayTarget = (f: Entry, a: Entry): boolean => {
  const kf = sealedBodyKey(sealedBody(f))
  return sameEnvelopeObject(f, a) && kf !== null && kf === sealedBodyKey(sealedBody(a))
}
/**
 * The request body exactly as the sealed view holds it: its raw text, `''` for a request sent with no body, `null` when
 * the view cannot show it (a pre-parsed-only body, an exchange outside the view): never a falsely empty reading.
 */
export function requestBodyText(view: TranscriptView, e: Entry): string | null {
  const ref = view?.ref(e.exchangeId)
  if (!view || !ref || 'kind' in ref) return null
  const raw = view.rawBodyText(ref, 'request')
  if (!('kind' in raw)) return view.read(raw)
  return raw.suffix === 'envelope_absent' ? '' : null
}
export const hasFreshReadbackDelta = (
  rb: Entry,
  mutEx: Entry,
  ctx: ReadbackAuditBase & HostOrdered,
): boolean =>
  originsAgree(rb, mutEx) &&
  hostSpanAfter(ctx.after)(rb, mutEx) &&
  ctx.hasEntryBody(rb) &&
  !ctx.isStubEntry(rb) &&
  !isZeroDeltaPostMutationReadback(rb, mutEx, ctx.entriesById)
export function resolveCanonicalMixedDualProfile(
  termEx: Entry,
  ctx: MixedDualReadbackAuditContext,
) {
  const actor = ctx.probeActorOf(termEx),
    key = ctx.alias.canonKey(actor)
  const parts = new Set<string>(),
    structured: Array<{ role: string; tenant: string }> = []
  const base = ctx.alias.labelOf(actor, termEx.actorRoleLabel)
  if (base?.trim()) parts.add(base.trim())
  if (key) {
    for (const e of ctx.entriesById.values()) {
      if (ctx.alias.canonKey(ctx.probeActorOf(e)) !== key) continue
      if (e.actorRoleLabel?.trim()) parts.add(e.actorRoleLabel.trim())
      const rawA = rawActor(e)
      if (rawA && !rawA.startsWith('cap:')) {
        const er = tl(e.actorPrivilege ?? e.step.actor.role),
          et = tl(e.actorTenant ?? e.step.actor.tenant)
        if (er && et && !structured.some(x => x.role === er && x.tenant === et))
          structured.push({ role: er, tenant: et })
      }
    }
  }
  const merged = [...parts].join('; '),
    existing = merged
      ? parsePersonaPrivilegeProfile(actor, null, merged).allTenants
      : new Set<string>()
  const extra = structured.filter(p => !existing.has(p.tenant)).map(p => `${p.role}@${p.tenant}`)
  const eff =
    extra.length > 0
      ? merged
        ? `${merged}; ${extra.join(', ')}`
        : extra.join(', ')
      : merged || null
  const role = ctx.roleOf(termEx),
    prof = parsePersonaPrivilegeProfile(actor, role, eff)
  const anyForbid = Boolean(
    actor &&
    ctx.alias
      .handlesOf(actor)
      .some(h => h !== actor && parsePersonaPrivilegeProfile(h, role, eff).alwaysForbidden),
  )
  return prof.alwaysForbidden || !anyForbid
    ? prof
    : { ...prof, alwaysForbidden: true, isMixedDual: false }
}
/** Host-visible dynamic path segments only (QA-55351BC6B n6: a worker-asserted `entityId` never names a resource). */
export function concreteResourceIdsOf(e: Entry, tenantSet: StrSet): Set<string> {
  const out = new Set<string>()
  const segs = splitCleanSegs(rawPath(e))
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i]!
    if (!(i > 0 && TENANT_SCOPE_PATH_NOUN_RE.test(segs[i - 1]!)) && isDyn(s) && !tenantSet.has(s))
      out.add(s)
  }
  return out
}

export const ID_COLL_RE = /^(?:users?|members?|memberships?|roles?|permissions?|groups?|teams?)$/
export const ACCT_SEG_RE = /^accounts?$/
export const ID_SUFFIX_RE =
  /^(?:roles?|permissions?|memberships?|members?|privileges?|entitlements?|groups?|scopes?|grants?)$/
export const ID_NON_ID_RE =
  /^(?:invites?|invitations?|search|bulk|batch|import|export|login|logout|register|signup|password|reset|verify|new|count)$/
export const ROLE_COLL_LAST_RE = /^(?:memberships?|roles?|permissions?|entitlements?|grants?)$/
export const SELF_PRONOUN_RE =
  /^(?:me|my|self|myself|whoami|current|current[_-]?user|currentuser|userinfo)$/
export const SELF_NOUN_RE = /^(?:session|sessions|profile|account|user)$/
export const ROUTE_PREFIX_RE = /^(?:api|v\d{1,3}(?:\.\d{1,3})?|auth|oauth2?|rest|scim)$/
export const HEALTH_LAST_SEGS = ws(
  'health healthz healthcheck ready readyz readiness live livez liveness status ping version metrics heartbeat ' +
    'docs api-docs swagger swagger-ui openapi redoc jwks robots favicon info uptime alive about build manifest sitemap spec schema',
)
export const HEALTH_ANY_SEGS = ws(
  'health healthz healthcheck readyz livez metrics .well-known api-docs swagger swagger-ui openapi redoc',
)
export const ROLE_MINT_CLASSES = ws(
  'privilege_escalation bfla authz_escalation broken_access_control auth_bypass authentication_bypass ' +
    'authz_bypass authorization_bypass access_control_bypass rbac_bypass role_escalation',
)
export const ANON_ACT_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest|public|none)$/i
const FMT_EXT_RE = /\.(?:json|xml|txt|html|yaml|yml|csv)$/
const TRIVIAL_ACK_RE = /^(?:ok|true|success|accepted|done)$/i
export const ROLE_MUTATION_PROTECTED_EFFECT_HINT =
  'role_mutation_requires_protected_effect: mutating a user/role/membership record verified only via self-profile ' +
  'readback (/me, /users/:id) is an intermediate privilege mint — chain a downstream hop or post-chain readback ' +
  'using the elevated session on a distinct privileged endpoint (with a pre-escalation 401/403 control on that endpoint).'
/** How often `p` holds each character that shapes a path: separators, parameter marks, dots. */
const pathShape = (p: string): string => [...'/\\;.'].map(c => p.split(c).length).join()
/**
 * Canonical lowercase path segments: <=3 percent-decode rounds (fail-closed on over-encoding/NUL/root-escape), `..`
 * resolved. A path with a broken escape reads only when servers agree on its shape (no encoded separator, no `%uXXXX`).
 */
export function canonicalPathSegments(rawPath: string | null | undefined): string[] | null {
  let p = (rawPath ?? '').replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '').split(/[?#]/, 1)[0]!
  for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(p); i++) {
    const [kept, raw, units] = partReadings(p, 'literal')
    if (raw !== undefined && (units !== kept || pathShape(kept) !== pathShape(raw))) return null
    p = kept
  }
  if (/%[0-9a-f]{2}/i.test(p) || p.includes('\0')) return null
  const out: string[] = []
  for (const seg of p.replace(/\\/g, '/').toLowerCase().split('/')) {
    const s = seg.split(';', 1)[0]!.trim()
    if (!s || s === '.') continue
    if (s === '..') {
      if (out.length === 0) return null
      out.pop()
    } else out.push(s)
  }
  return out
}
export const stripExt = (s: string): string => s.replace(FMT_EXT_RE, '')
export const stripUs = (s: string): string => (s.startsWith('_') ? s.slice(1) : s)
/** c60-e869c5d418: the host decoder's one response reading (`parsed`), never a last-wins re-parse of the body. */
export const parsedJsonOf = (e: Entry): unknown => {
  const reading = readStepJson(e.step)
  return reading.kind === 'parsed' ? reading.value : undefined
}
/**
 * A response body's triviality. c60-e869c5d418: `unread` (a JSON-shaped body the host decoder refused) is neither
 * trivial nor substantive: each caller picks its fail-closed polarity (never substantive data, never a bare denial).
 */
export type BodyTriviality = 'trivial' | 'substantive' | 'unread'
export const bodyTriviality = (e: Entry): BodyTriviality => {
  const reading = readStepJson(e.step)
  if (reading.kind === 'unread') return 'unread'
  return isTrivialReading(reading.kind === 'parsed' ? reading.value : undefined, e)
    ? 'trivial'
    : 'substantive'
}
const isTrivialReading = (j: unknown, e: Entry): boolean => {
  const raw = (typeof e.step.body === 'string' ? e.step.body : '').trim()
  if (j === undefined) return !raw || TRIVIAL_ACK_RE.test(raw) || /^(?:null|\{\}|\[\])$/i.test(raw)
  if (j === null || typeof j !== 'object')
    return typeof j !== 'string' || !j.trim() || TRIVIAL_ACK_RE.test(j.trim())
  if (Array.isArray(j)) return j.length === 0
  const o = j as Record<string, unknown>,
    ks = Object.keys(o)
  return (
    ks.length === 0 ||
    o.ok === false ||
    o.success === false ||
    typeof o.error === 'string' ||
    ks.every(
      k =>
        /^(?:ok|success|status|message|result)$/i.test(k) &&
        (typeof o[k] === 'boolean' || TRIVIAL_ACK_RE.test(String(o[k] ?? '').trim())),
    )
  )
}

export const segsOf = (e: Entry): string[] | null => canonicalPathSegments(rawPath(e))
