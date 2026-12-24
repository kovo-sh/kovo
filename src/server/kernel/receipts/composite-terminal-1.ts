import type { CompositeProofReceipt, HostTranscriptEntry } from '../../composite-receipt.ts'
import { isHttp2xx as is2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { isOwnerTenantKey } from '../support/tenant-nouns.ts'
import {
  parseRoleMemberships,
  ROLE_RANK,
  routeFamily,
  stepMayMutate,
  stepMutatesState,
  stepReadsState,
  type RoleName,
} from '../../oracle-invariants.ts'
import {
  DUAL_TENANT_ABAC_MODES,
  DUAL_TENANT_CACHE_BLEED_MODE,
  deriveRecordAuthzDimension,
  extractTenantMarkers,
  isJobOrHandleStub,
  normalizeGuardPath,
  originsAgree,
  type V8OracleFamily,
} from '../../v8-oracle-families.ts'
import {
  buildCapOriginIndex,
  cleanExactPath,
  entryMatchesEntity,
  isPrivilegedActorOrRole,
  resolveEntryIdentity,
  tenantRouteOwnerSegRe,
  type EconomicAutoHydrateContext,
  type HydratableEntry,
  type HydratableTranscriptIndex,
} from '../../v8-oracle-hydrate.ts'

export type Entry = HostTranscriptEntry
export type HE = HydratableEntry
export type StrSet = ReadonlySet<string>
export type AliasMap = Readonly<Record<string, string>>
export type EntryMap = ReadonlyMap<string, Entry>
export const ws = (s: string): StrSet => new Set(s.split(' '))
const exSet = (bases: string, extras: string, sfx = 'exchangeid'): StrSet =>
  new Set([...bases.split(' ').flatMap(b => [b, b + sfx]), ...extras.split(' ')])
export const tl = (v: string | null | undefined): string => (v ?? '').trim().toLowerCase()
export const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const isPos = (v: unknown): v is number => isNum(v) && v > 0
export const decSeg = (s: string): string => {
  if (!s.includes('%')) return s
  try {
    return decodeURIComponent(s)
  } catch {
    return s
  }
}
const pathOnly = (raw: string | null | undefined): string =>
  (raw ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '')
export const rawPath = (e: HE): string => e.step.pathAndQuery ?? e.step.route ?? ''
export const rawActor = (e: HE): string | null =>
  e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)
export const isReadEx = (e: Entry): boolean => stepReadsState(e.step)
export const isCtrlArm = (e: Entry): boolean =>
  e.step.arm === 'control' || e.replayAttempt === 'ablation_control'
const isStubEx = (e: HE): boolean =>
  isJobOrHandleStub(
    e.step.json,
    e.step.body,
    e.step.status,
    e.step.method,
    e.step.route ?? e.step.pathAndQuery,
  )
/** The recorded response text: the raw body, else the serialized JSON record (`''` when neither serializes). */
export const serializeBodyText = (e: Entry): string => {
  try {
    return typeof e.step.body === 'string' && e.step.body.length > 0
      ? e.step.body
      : e.step.json !== undefined
        ? JSON.stringify(e.step.json)
        : ''
  } catch {
    return ''
  }
}
export const jsonTenants = (e: HE): Set<string> => extractTenantMarkers(e.step.json, e.step.body)
export const lookupEx = (ids: Iterable<string>, byId: EntryMap): Entry[] => {
  const out: Entry[] = []
  for (const id of new Set(ids)) {
    const e = byId.get(id)
    if (e) out.push(e)
  }
  return out
}
const ANON_FACT_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
const CAP_HANDLE_RE = /^cap:[A-Za-z0-9._:-]{1,180}$/
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}|$)/
const STATIC_VER_RE = /^(?:v\d+|api|oauth\d*|http\d*|sha\d+|aes\d+|cwe|cve|rfc|iso|utf\d+)$/i
const UUID_SEG_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const HEX_ID_SEG_RE = /^(?:(?=[0-9a-f]*\d)[0-9a-f]{8,}|[0-9a-f]{16,})$/i
const OPAQUE_ALNUM_RE = /^(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{8,}$/i
const SEG_EXT_RE = /^([^./]+)(\.[a-z0-9]{1,8})$/i
export const SKIP_HDR_NAMES: StrSet = ws(
  'date server content-type content-length cache-control vary connection keep-alive accept accept-encoding ' +
    'accept-language user-agent host origin referer pragma expires transfer-encoding strict-transport-security ' +
    'content-security-policy x-powered-by x-frame-options x-content-type-options access-control-allow-origin ' +
    'access-control-allow-methods access-control-allow-headers access-control-allow-credentials',
)
export interface CompositeTerminalReceiptShape {
  hops: readonly { hopId: string; exchangeIds: readonly string[] }[]
  terminalImpact?: { terminalHopId?: string; terminalExchangeId?: string | undefined }
}
export interface CompositeTerminalExchangeCandidate {
  exchangeId: string
  origin?: string | null
  sessionRole?: string | null
  status?: number | null
  step?: { arm?: string | null; status?: number | null }
}
const candArm = (e: CompositeTerminalExchangeCandidate): string | null =>
  e.step?.arm ?? e.sessionRole ?? null
const candStatus = (e: CompositeTerminalExchangeCandidate): number | null =>
  typeof e.step?.status === 'number'
    ? e.step.status
    : typeof e.status === 'number'
      ? e.status
      : null
/** Deterministic terminal-exchange resolver shared by composite-receipt and exec-verify (R2-11). */
export function resolveCompositeTerminalExchange<T extends CompositeTerminalExchangeCandidate>(
  receipt: CompositeTerminalReceiptShape,
  entries: readonly T[] | ReadonlyMap<string, T>,
): T | undefined {
  const byId: ReadonlyMap<string, T> =
    'get' in entries ? entries : new Map(entries.map(e => [e.exchangeId, e]))
  const expId = receipt.terminalImpact?.terminalExchangeId
  if (expId && byId.has(expId)) return byId.get(expId)
  const hop =
    receipt.hops.find(h => h.hopId === receipt.terminalImpact?.terminalHopId) ??
    receipt.hops[receipt.hops.length - 1]
  if (!hop) return undefined
  const rev = [...hop.exchangeIds]
    .reverse()
    .map(id => byId.get(id))
    .filter((e): e is T => Boolean(e))
  return (
    rev.find(e => candArm(e) === 'probe' && is2xx(candStatus(e))) ??
    rev.find(e => candArm(e) === 'probe') ??
    rev.find(e => Boolean(e.origin?.trim())) ??
    rev[0]
  )
}
/** True when a decoded URL path segment is a dynamic resource/job/export ID, not a static route noun. */
export function isDynamicResourceIdSegment(rawSegment: string): boolean {
  const seg = decSeg(rawSegment.trim())
  if (!seg) return false
  const low = seg.toLowerCase()
  if (/^\d+$/.test(low) || UUID_SEG_RE.test(low) || HEX_ID_SEG_RE.test(low)) return true
  if (CAP_HANDLE_RE.test(seg) || /^\[redacted(?::[^\]]+)?\]$/i.test(seg)) return true
  if (OPAQUE_ALNUM_RE.test(low) && !STATIC_VER_RE.test(low)) return true
  if ((low.includes('-') || low.includes('_')) && /\d/.test(low)) {
    const parts = low.split(/[-_]/).filter(Boolean)
    if (parts.length >= 2 && !STATIC_VER_RE.test(parts[0]!)) return true
  }
  return false
}
export const isDyn = isDynamicResourceIdSegment
/** Normalize a composite terminal endpoint into a canonical route family for Mode-A dual-run agreement. */
export function normalizeCompositeTerminalEndpoint(
  endpoint: string | null | undefined,
  entityId?: string | null,
): string {
  const p = pathOnly((endpoint ?? '').trim())
  if (!p) return ''
  const eid = tl(entityId)
  return routeFamily(
    p
      .split('/')
      .map(s => {
        if (!s) return ''
        const d = decSeg(s)
        return (eid && d.toLowerCase() === eid) || /^\d+$/.test(d) || isDyn(d) ? ':id' : d
      })
      .join('/'),
  )
}
const DUAL_ABAC_MODES: ReadonlySet<string> = new Set(DUAL_TENANT_ABAC_MODES)
const PROTO_KEYS = ws('__proto__ constructor prototype')
function findOwnerTenantField(val: unknown, d = 0): string {
  if (d > 4 || !val || typeof val !== 'object') return ''
  if (Array.isArray(val)) {
    for (const x of val.slice(0, 32)) {
      const h = findOwnerTenantField(x, d + 1)
      if (h) return h
    }
    return ''
  }
  const obj = val as Record<string, unknown>
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === 'string' && v.trim() && isOwnerTenantKey(k)) return v.trim().toLowerCase()
  }
  for (const v of Object.values(obj)) {
    if (v && typeof v === 'object') {
      const h = findOwnerTenantField(v, d + 1)
      if (h) return h
    }
  }
  return ''
}
/** Derive a host-observed `dual_tenant_abac` raw reference input strictly from host transcript records. */
export function deriveHostDualTenantRawInput(
  idx: HydratableTranscriptIndex,
  econCtx: EconomicAutoHydrateContext | undefined,
): Record<string, unknown> | null {
  if (!econCtx) return null
  const capIdx = buildCapOriginIndex(idx.entriesById.values(), ANON_FACT_ACTOR_RE)
  const actorOf = (e: HE | undefined): string => {
    const a = e ? (rawActor(e)?.trim() ?? '') : ''
    if (!a || ANON_FACT_ACTOR_RE.test(a)) return ''
    return a.startsWith('cap:')
      ? (capIdx.emitterActorOf(a)?.actor?.trim() ?? capIdx.actorOf(a)?.trim() ?? '')
      : a
  }
  const termSet = new Set(econCtx.termHopExchangeIds),
    getIds = (ids: readonly string[]) => ids.map(id => idx.entriesById.get(id))
  const okTimed = (e: HE | undefined): e is HE =>
    Boolean(e && is2xx(e.step.status) && isPos(e.timestampMs))
  const termEx = getIds([...econCtx.termHopExchangeIds].reverse()).find(
    (e): e is HE => okTimed(e) && e.step.arm === 'probe',
  )
  const upExecs = getIds((econCtx.citedExchangeIds ?? []).filter(id => !termSet.has(id)))
    .filter((e): e is HE => okTimed(e) && (e.step.arm === 'probe' || e.step.arm === 'setup'))
    .sort((a, b) => a.timestampMs! - b.timestampMs!)
  const actorId = actorOf(termEx) || upExecs.map(actorOf).find(Boolean) || ''
  if (!actorId) return null
  const actorLow = actorId.toLowerCase(),
    isSameAct = (e: HE) => actorOf(e).toLowerCase() === actorLow
  const roles = Object.create(null) as Record<string, RoleName>
  const recRole = (tenant: string | null | undefined, role: RoleName | null | undefined): void => {
    const t = tl(tenant)
    if (!t || !role || PROTO_KEYS.has(t)) return
    const prev = Object.hasOwn(roles, t) ? roles[t] : undefined
    if (!prev || ROLE_RANK[role] > ROLE_RANK[prev]) roles[t] = role
  }
  const recLbl = (l: string | null | undefined): void => {
    if (l) for (const m of parseRoleMemberships(l)) recRole(m.tenant, m.role)
  }
  for (const e of idx.entriesById.values()) {
    if (!isSameAct(e)) continue
    const idn = resolveEntryIdentity(e)
    recRole(idn.tenant, idn.role)
    recLbl(e.actorRoleLabel)
  }
  for (const reg of [idx.personaRoleLabels, econCtx.personaRoleLabels]) {
    if (reg) for (const [k, l] of Object.entries(reg)) if (tl(k) === actorLow) recLbl(l)
  }
  const adminTs = new Set<string>(),
    lowTs = new Set<string>()
  for (const [t, r] of Object.entries(roles))
    (ROLE_RANK[r] >= ROLE_RANK.admin ? adminTs : lowTs).add(t)
  if (adminTs.size === 0) return null
  const dimOf = (e: HE | undefined, stripUrlTokens = false) => {
    const pt = tl(e ? resolveEntryIdentity(e).tenant : null)
    return deriveRecordAuthzDimension(e ? { ...e.step, tenantId: pt || null } : undefined, {
      personaTenant: pt,
      stripUrlTokens,
    })
  }
  const onOtherHop = upExecs.some(isSameAct)
  const preCtrls = getIds(econCtx.preChainControlExchangeIds).filter((e): e is HE =>
    Boolean(
      e &&
      isPos(e.timestampMs) &&
      isHttpAuthDenied(e.step.status) &&
      isSameAct(e) &&
      (e.step.status === 403 || onOtherHop),
    ),
  )
  const postRbs = getIds(econCtx.postChainReadbackExchangeIds).filter(
    (e): e is HE => okTimed(e) && !isStubEx(e),
  )
  const xfer =
    termEx && stepMutatesState(termEx.step) // credit: an `unknown` effect is never the transfer write
      ? termEx
      : [...upExecs].reverse().find(u => stepMutatesState(u.step))
  const rb =
    postRbs.find(
      r => !xfer || (r.exchangeId !== xfer.exchangeId && r.timestampMs! >= xfer.timestampMs!),
    ) ??
    (termEx &&
    xfer &&
    termEx.exchangeId !== xfer.exchangeId &&
    stepReadsState(termEx.step) &&
    termEx.timestampMs! >= xfer.timestampMs!
      ? termEx
      : undefined)
  const srcCtrl = xfer
    ? preCtrls.find(c => {
        const t = dimOf(c).personaTenant
        return Boolean(
          t && lowTs.has(t) && c.timestampMs! <= xfer.timestampMs! && originsAgree(c, xfer),
        )
      })
    : undefined
  if (xfer && rb && srcCtrl) {
    const ownerT = findOwnerTenantField(rb.step.json),
      srcT = dimOf(srcCtrl).personaTenant
    const eid = xfer.entityId?.trim() || rb.entityId?.trim() || srcCtrl.entityId?.trim() || ''
    if (
      ownerT &&
      adminTs.has(ownerT) &&
      ownerT !== srcT &&
      eid &&
      [rb, xfer, srcCtrl].every(e => entryMatchesEntity(e, eid))
    ) {
      return {
        mode: 'cross_org_transfer',
        sourceControlDenied: srcCtrl.exchangeId,
        transferRecord: xfer.exchangeId,
        postTransferReadback: rb.exchangeId,
        entityId: eid,
      }
    }
  }
  if (termEx && !isStubEx(termEx)) {
    const foreign = [...dimOf(termEx, true).responseTenants].find(t => !adminTs.has(t))
    const normRt = (e: HE): string => cleanExactPath(e.step.route ?? e.step.pathAndQuery),
      br = normRt(termEx)
    const ctrl = br ? preCtrls.find(c => normRt(c) === br && originsAgree(c, termEx)) : undefined
    const prime = foreign
      ? upExecs.find(u => {
          if (u.timestampMs! > termEx.timestampMs!) return false
          const d = dimOf(u),
            pt =
              [...d.responseTenants].find(t => adminTs.has(t)) ??
              (adminTs.has(d.personaTenant) ? d.personaTenant : '')
          return Boolean(pt && pt !== foreign)
        })
      : undefined
    if (foreign && ctrl && prime && prime.timestampMs! >= ctrl.timestampMs!) {
      return {
        mode: DUAL_TENANT_CACHE_BLEED_MODE,
        baselineDeniedControl: ctrl.exchangeId,
        primeAction: prime.exchangeId,
        bledAccess: termEx.exchangeId,
      }
    }
  }
  return null
}
const ORACLE_FAMILY_KEYS: ReadonlyArray<readonly [V8OracleFamily, readonly string[]]> = [
  [
    'dual_tenant_abac',
    (
      'transferRecord transferExchangeId postTransferReadback bledAccess primeAction baselineDeniedControl ' +
      'baselineControlExchangeId batchRequest singleForeignControlDenied singleForeignControlExchangeId'
    ).split(' '),
  ],
  [
    'temporal_revocation',
    'revocationEvent preRevocationBaseline primaryDeniedCheck secondarySuccess credentialKind'.split(
      ' ',
    ),
  ],
  [
    'economic_conservation',
    'equation beforeBalance afterBalance initialBalance finalReadback finalBalance raceRequests authorizedCap deltaObserved'.split(
      ' ',
    ),
  ],
  [
    'cryptographic_scope_replay',
    (
      'tamperedSignatureControl tamperedControlExchangeId sourceValidIssuance sourceIssuanceExchangeId ' +
      'replayedAcceptance replayedExchangeId'
    ).split(' '),
  ],
  [
    'parser_cache_differential',
    'canonicalRequest variantRequest cachePrimeRequest victimReadback smuggledRequest parserDiff cacheBleed'.split(
      ' ',
    ),
  ],
]
/** Deterministically infer a v8 oracle family from `oracleInput` when `oracleFamily` was omitted. */
export function inferV8OracleFamilyFromInput(
  rawInput: Record<string, unknown>,
): V8OracleFamily | null {
  if (typeof rawInput.mode === 'string' && DUAL_ABAC_MODES.has(tl(rawInput.mode)))
    return 'dual_tenant_abac'
  for (const [fam, keys] of ORACLE_FAMILY_KEYS)
    if (keys.some(k => Object.hasOwn(rawInput, k) && rawInput[k] !== undefined)) return fam
  return Object.hasOwn(rawInput, 'preChainControlDenied') &&
    rawInput.preChainControlDenied !== undefined &&
    Array.isArray(rawInput.hops)
    ? 'cross_surface_pivot'
    : null
}
export function isHighEntropyBindingToken(raw: string): boolean {
  const t = raw.trim()
  if (
    t.length < 8 ||
    t.length > 2048 ||
    /\s/.test(t) ||
    /\[redacted/i.test(t) ||
    ISO_DATE_RE.test(t)
  )
    return false
  if (t.startsWith('/') || /^https?:\/\//i.test(t)) {
    const p =
      (t.startsWith('/') ? t : t.replace(/^https?:\/\/[^/]*/i, '')).split(/[?#]/, 1)[0] ?? ''
    if (!t.includes('?') && !p.split('/').filter(Boolean).some(isDyn)) return false
  }
  const counts = new Map<string, number>()
  for (const ch of t) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let h = 0
  for (const c of counts.values()) {
    const p = c / t.length
    h -= p * Math.log2(p)
  }
  return (
    (/\d/.test(t) && /[a-z]/i.test(t) && counts.size >= 4 && h >= 2.0) ||
    (t.length >= 16 && counts.size >= 8 && h >= 3.0)
  )
}
export interface CitedProvenanceTarget {
  exchangeId: string
  label: string
  forceCheck: boolean
}
const ORACLE_ATTACKER_ACTION_KEYS = exSet(
  'replayedacceptance primeaction bledaccess batchrequest differentialprobe attackerprobe secondarysuccess prerevocationbaseline',
  'sourcevalidissuance sourceissuanceexchangeid issuanceexchangeid replayedexchangeid transferrecord transferexchangeid ' +
    'actions actionexchangeids actionsexchangeids actionexchangeid record exchangeid',
)
const ORACLE_READBACK_KEYS = exSet(
  'posttransferreadback postmutationreadback postimpactreadback baselinereadback finalreadback',
  'baselineexchangeid finalexchangeid',
)
const ORACLE_CONTROL_OR_VICTIM_KEYS: ReadonlySet<string> = new Set([
  ...exSet(
    'revocationevent primarydeniedcheck cleancontrol',
    'tamperedsignaturecontrol tamperedcontrolexchangeid ' +
      'tamperedsigdenialexchangeid baselinedeniedcontrol baselinecontrolexchangeid victimorprimerequest ' +
      'victimprimeexchangeid ablationcontroldenied ablationexchangeid',
  ),
  ...'sourcecontrol singleforeigncontrol prechaincontrol'
    .split(' ')
    .flatMap(b => [`${b}denied`, `${b}exchangeid`]),
])
/** Shared cited-records collector across hops, edges, embedded proofReceipts, readbacks, and `oracleInput` (R4-C-5). */
export function collectCitedReceiptExchanges(
  receipt: CompositeProofReceipt,
  v8OracleInput: Record<string, unknown> | undefined,
  entriesById: EntryMap,
): { allIds: Set<string>; extraProvenanceTargets: CitedProvenanceTarget[] } {
  const allIds = new Set<string>(),
    targets = new Map<string, CitedProvenanceTarget>(),
    NON_CTRL = 'cited non-control exchange'
  const addT = (id: string, label: string, forceCheck: boolean): void => {
    const t = id.trim()
    if (!t) return
    allIds.add(t)
    const prev = targets.get(t)
    if (!prev || (forceCheck && !prev.forceCheck))
      targets.set(t, { exchangeId: t, label, forceCheck })
  }
  for (const h of receipt.hops) {
    for (const id of h.exchangeIds) allIds.add(id)
    for (const id of h.proofReceipt?.exchangeIds ?? [])
      addT(id, `hop "${h.hopId}" proofReceipt`, false)
  }
  for (const e of receipt.causalEdges) {
    if (e.kind === 'value_binding') {
      if (e.sourceExchangeId) allIds.add(e.sourceExchangeId)
      if (e.targetExchangeId) allIds.add(e.targetExchangeId)
    } else if (e.kind === 'state_transition_binding')
      for (const id of e.ablationExchangeIds) allIds.add(id)
  }
  const ti = receipt.terminalImpact
  if (ti.terminalExchangeId) allIds.add(ti.terminalExchangeId)
  for (const id of ti.preChainControlExchangeIds) allIds.add(id)
  for (const id of ti.postChainReadbackExchangeIds) {
    allIds.add(id)
    const e = entriesById.get(id)
    if (e && stepMayMutate(e.step)) addT(id, NON_CTRL, false)
  }
  if (ti.modeAFailureExchangeId) addT(ti.modeAFailureExchangeId, NON_CTRL, false)
  for (const id of ti.proofReceipt?.exchangeIds ?? []) addT(id, NON_CTRL, false)
  const recRef = (k: string, rawId: string): void => {
    const id = rawId.trim(),
      e = id ? entriesById.get(id) : undefined
    if (!e) return
    const lk = k.toLowerCase(),
      lbl = `oracleInput "${k}"`
    if (ORACLE_ATTACKER_ACTION_KEYS.has(lk)) addT(id, lbl, true)
    else if (ORACLE_READBACK_KEYS.has(lk)) {
      allIds.add(id)
      if (stepMayMutate(e.step)) addT(id, lbl, false)
    } else if (ORACLE_CONTROL_OR_VICTIM_KEYS.has(lk)) {
      allIds.add(id)
      if (e.step.arm !== 'control') addT(id, lbl, false)
    } else addT(id, lbl, false)
  }
  const walk = (n: unknown, k: string, d: number): void => {
    if (d > 5 || n == null) return
    if (typeof n === 'string') {
      recRef(k, n)
      return
    }
    if (Array.isArray(n)) {
      for (const x of n) walk(x, k, d + 1)
      return
    }
    if (typeof n === 'object') {
      const o = n as Record<string, unknown>
      const oid =
        typeof o.exchangeId === 'string'
          ? o.exchangeId.trim()
          : typeof o.id === 'string'
            ? o.id.trim()
            : ''
      if (oid && entriesById.has(oid) && k) recRef(k, oid)
      for (const [ck, cv] of Object.entries(o)) walk(cv, ck, d + 1)
    }
  }
  if (ti.oracleInput) walk(ti.oracleInput, '', 0)
  if (v8OracleInput && v8OracleInput !== ti.oracleInput) walk(v8OracleInput, '', 0)
  return { allIds, extraProvenanceTargets: [...targets.values()] }
}
const QUERY_TENANT_KEYS = ws(
  'tenant tenantid tenant_id org orgid org_id organization organizationid organization_id workspace workspaceid workspace_id',
)
export interface PersonaPrivilegeProfile {
  alwaysForbidden: boolean
  isMixedDual: boolean
  adminTenants: StrSet
  lowPrivTenants: StrSet
  allTenants: StrSet
}
/** Classify a persona's privilege profile from handle, role, and full roleLabel (R4-H-6). */
export function parsePersonaPrivilegeProfile(
  actor: string | null,
  role: string | null,
  roleLabel?: string | null,
): PersonaPrivilegeProfile {
  const ms = roleLabel ? parseRoleMemberships(roleLabel) : []
  const adminTenants = new Set(
    ms
      .filter(m => (m.role === 'admin' || m.role === 'owner') && m.tenant)
      .map(m => m.tenant!.toLowerCase()),
  )
  const lowPrivTenants = new Set(
    ms
      .filter(
        m =>
          (m.role === 'member' || m.role === 'viewer') &&
          m.tenant &&
          !adminTenants.has(m.tenant.toLowerCase()),
      )
      .map(m => m.tenant!.toLowerCase()),
  )
  const alwaysForbidden = isPrivilegedActorOrRole(actor, role, roleLabel)
  return {
    alwaysForbidden,
    isMixedDual: !alwaysForbidden && adminTenants.size >= 1 && lowPrivTenants.size >= 1,
    adminTenants,
    lowPrivTenants,
    allTenants: new Set([...adminTenants, ...lowPrivTenants]),
  }
}
const normMatrixSeg = (raw: string): string => tl(decSeg(raw).split(';', 1)[0])
export function extractRouteTenantMarkers(
  rawPathOrRoute: string | null | undefined,
  known?: StrSet,
): Set<string> {
  const out = new Set<string>(),
    raw = (rawPathOrRoute ?? '').trim()
  if (!raw) return out
  const [pPart = '', qPart = ''] = raw.split('?', 2),
    cleanP = pPart.split('#', 1)[0] ?? '',
    normP = normalizeGuardPath(raw)
  for (const m of normP.matchAll(tenantRouteOwnerSegRe())) {
    const n = normMatrixSeg(m[1]!)
    if (n && (!isDyn(n) || known?.has(n))) out.add(n)
  }
  if (known && known.size > 0) {
    for (const s of [...normP.split('/'), ...cleanP.split('/')]) {
      if (s) {
        const n = normMatrixSeg(s)
        if (known.has(n)) out.add(n)
      }
    }
  }
  if (qPart) {
    for (const [k, v] of new URLSearchParams(qPart.split('#', 1)[0]!).entries())
      if (QUERY_TENANT_KEYS.has(tl(k)) && v.trim()) out.add(tl(v))
  }
  return out
}
/** Response JSON markers plus host-known CSV/TSV/KV text markers (text fallback is inert without `known`). */
export const respTenants = (e: Entry, known?: StrSet): Set<string> =>
  extractTenantMarkers(e.step.json, e.step.body, false, known)
/** Veto-scope known set: every CSV/TSV/KV body token counts, so a non-host-known text tenant value stays a marker. */
export const withTextTokens = (known: StrSet, e: Entry): StrSet =>
  e.step.json === undefined && typeof e.step.body === 'string'
    ? new Set([...known, ...e.step.body.toLowerCase().split(/[^\w.@-]+/)])
    : known
/** Extract host-attested tenant markers from response JSON/CSV/KV, falling back to route/query markers. */
export function extractEntryTenantMarkers(entry: Entry, knownTenants?: StrSet): Set<string> {
  const resp = respTenants(entry, knownTenants)
  return resp.size > 0 ? resp : extractRouteTenantMarkers(rawPath(entry), knownTenants)
}
export interface ExchangeTenantPrivilegeResult {
  forbidden: boolean
  reason?: string
  resolvedTenant: string | null
}

export const splitCleanSegs = (raw: string | null | undefined): string[] =>
  pathOnly(raw)
    .split('/')
    .filter(Boolean)
    .map(s => decSeg(s).toLowerCase())
export function compareNormalizedCtrlPaths(
  cRaw: string | null | undefined,
  rRaw: string | null | undefined,
): { matched: boolean; differingIds: string[] } {
  const cSegs = splitCleanSegs(cRaw),
    rSegs = splitCleanSegs(rRaw),
    miss = { matched: false, differingIds: [] as string[] }
  if (cSegs.length === 0 || cSegs.length !== rSegs.length) return miss
  let stat = 0,
    dyn = 0
  const ids: string[] = []
  for (let i = 0; i < cSegs.length; i++) {
    const cs = cSegs[i]!,
      rs = rSegs[i]!
    if (cs === rs) {
      if (!isDyn(cs)) stat += 1
      continue
    }
    const ce = SEG_EXT_RE.exec(cs),
      re = SEG_EXT_RE.exec(rs)
    if (ce && re) {
      if (ce[2]!.toLowerCase() !== re[2]!.toLowerCase() || !isDyn(ce[1]!) || !isDyn(re[1]!))
        return miss
      dyn += 1
      ids.push(ce[1]!)
      continue
    }
    if (isDyn(cs) && isDyn(rs)) {
      dyn += 1
      ids.push(cs)
      continue
    }
    return miss
  }
  return { matched: stat >= 1 && dyn >= 1, differingIds: ids }
}
/** Match two request paths under strict canonical dynamic-ID normalization. */
export const matchesNormalizedCtrlPath = (
  cRaw: string | null | undefined,
  rRaw: string | null | undefined,
): boolean => compareNormalizedCtrlPaths(cRaw, rRaw).matched
export interface ControlTargetBindingContext {
  hasExplicitVerifiedTermEdge: boolean
  entriesById: EntryMap
  attackerTenants: StrSet
  tenantAliases?: AliasMap
}
