import type { CompositeProofReceipt, HostTranscriptEntry } from './composite-receipt.ts'
import {
  isHttp2xx as is2xx,
  isHttpAuthDenied,
  isHttpDeniedOrNotFound,
} from './kernel/fact-graph/predicates.ts'
import {
  isZeroDeltaPostMutationReadback,
  TENANT_SCOPE_PATH_NOUN_RE,
} from './kernel/invariants/state-witness.ts'
import {
  decodeEntryRequest,
  isStructuredEnvelopeTransport,
  protocolControlArgsMatch,
  protocolOperationsAgree,
} from './kernel/invariants/victim-setup-idor.ts'
import {
  bindsSignedDownloadEphemeralControl,
  collectDeniedResourceControlTargets,
  isCredentialIssuanceSegments,
  resolveRoleMutationAnchor,
  withDeniedControlRetryHint,
} from './kernel/support/conversion-guards.ts'
import { sealLiveEvidenceView } from './kernel/evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from './kernel/evidence-view/types.ts'
import { isVolatileStateKey } from './kernel/oracles/effect-typing.ts'
import { isVolatileTransportHeader } from './kernel/support/request-credentials.ts'
import { stableCanonicalJson } from './kernel/support/signed-url-exchange.ts'
import { isOwnerTenantKey } from './kernel/support/tenant-nouns.ts'
import { isCleanDeniedExactTextTerminalControl } from './kernel/support/text-export-evidence.ts'
import {
  parseRoleMemberships,
  ROLE_RANK,
  routeFamily,
  stepReadsState,
  type RoleName,
} from './oracle-invariants.ts'
import {
  DUAL_TENANT_ABAC_MODES,
  DUAL_TENANT_CACHE_BLEED_MODE,
  deriveRecordAuthzDimension,
  extractTenantMarkers,
  isJobOrHandleStub,
  isPreCreationNonexistenceControl,
  normalizeGuardPath,
  originsAgree,
  readbackStateFingerprint,
  type V8OracleFamily,
} from './v8-oracle-families.ts'
import {
  buildCapOriginIndex,
  canonicalNonAuthQuery,
  cleanExactPath,
  collectServerMintedEntityIds,
  entryMatchesEntity,
  extractHostTargetMarkers,
  isPrivilegedActorOrRole,
  resolveEntryIdentity,
  TENANT_SCOPE_KEY_RE,
  tenantRouteOwnerSegRe,
  type CapOriginIndex,
  type EconomicAutoHydrateContext,
  type HydratableEntry,
  type HydratableTranscriptIndex,
} from './v8-oracle-hydrate.ts'

export { isCleanDeniedExactTextTerminalControl }

type Entry = HostTranscriptEntry
type HE = HydratableEntry
type StrSet = ReadonlySet<string>
type AliasMap = Readonly<Record<string, string>>
type EntryMap = ReadonlyMap<string, Entry>

const ws = (s: string): StrSet => new Set(s.split(' '))
const exSet = (bases: string, extras: string, sfx = 'exchangeid'): StrSet =>
  new Set([...bases.split(' ').flatMap(b => [b, b + sfx]), ...extras.split(' ')])
const tl = (v: string | null | undefined): string => (v ?? '').trim().toLowerCase()
const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const isPos = (v: unknown): v is number => isNum(v) && v > 0
const decSeg = (s: string): string => {
  if (!s.includes('%')) return s
  try {
    return decodeURIComponent(s)
  } catch {
    return s
  }
}
const pathOnly = (raw: string | null | undefined): string =>
  (raw ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '')
const rawPath = (e: HE): string => e.step.pathAndQuery ?? e.step.route ?? ''
const rawActor = (e: HE): string | null =>
  e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)
const isReadEx = (e: Entry): boolean => stepReadsState(e.step)
const isCtrlArm = (e: Entry): boolean =>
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
const jsonTenants = (e: HE): Set<string> => extractTenantMarkers(e.step.json, e.step.body)
const lookupEx = (ids: Iterable<string>, byId: EntryMap): Entry[] => {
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
const isDyn = isDynamicResourceIdSegment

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
    termEx && !stepReadsState(termEx.step)
      ? termEx
      : [...upExecs].reverse().find(u => !stepReadsState(u.step))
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
    if (e && !stepReadsState(e.step)) addT(id, NON_CTRL, false)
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
      if (!stepReadsState(e.step)) addT(id, lbl, false)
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

function extractRouteTenantMarkers(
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
const respTenants = (e: Entry, known?: StrSet): Set<string> =>
  extractTenantMarkers(e.step.json, e.step.body, false, known)

/** Veto-scope known set: every CSV/TSV/KV body token counts, so a non-host-known text tenant value stays a marker. */
const withTextTokens = (known: StrSet, e: Entry): StrSet =>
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
  const rTs = new Set([...respTenants(entry, profile.allTenants)].map(canon))
  const hostTs = extractHostTargetMarkers(
    entry,
    profile.allTenants,
    e => extractEntryTenantMarkers(e, profile.allTenants),
    opts.mintedEntityIds,
    al,
  )
  // Host-known gating narrows only resolution: the ambiguity veto also counts non-host-known text tenant values (as the
  // JSON path does), so an unknown CSV/KV tenant beside a host-bound tenant fails closed.
  const vetoTs = extractHostTargetMarkers(
    entry,
    profile.allTenants,
    e => {
      const r = respTenants(e, withTextTokens(profile.allTenants, e))
      return r.size > 0 ? r : extractRouteTenantMarkers(rawPath(e), profile.allTenants)
    },
    opts.mintedEntityIds,
    al,
  )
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

  const adminHit = [...new Set([...routeTs, ...rTs, ...hostTs])].find(t =>
    profile.adminTenants.has(t),
  )
  if (adminHit)
    return !opts.isTermHop && opts.allowDualAbacPrimeHop
      ? allow(adminHit)
      : forbid(adminMsg(adminHit), adminHit)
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

const splitCleanSegs = (raw: string | null | undefined): string[] =>
  pathOnly(raw)
    .split('/')
    .filter(Boolean)
    .map(s => decSeg(s).toLowerCase())

function compareNormalizedCtrlPaths(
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

function collectJsonLeavesForId(node: unknown, targetLow: string, d = 0): boolean {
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

function hasPositiveSameOwnerReadback(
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

/** Authoritative terminal control-target binding primitive (R4-H-5). */
export function matchesBoundTerminalControl(
  control: Entry,
  ref: Entry,
  ctx: ControlTargetBindingContext,
): boolean {
  const cRaw = rawPath(control),
    rRaw = rawPath(ref)
  if (
    !originsAgree(control, ref) ||
    control.step.method.toUpperCase() !== ref.step.method.toUpperCase()
  )
    return false
  // BH37: on a shared endpoint (GraphQL/RPC) the control must be the same decoded operation.
  if (!protocolOperationsAgree(decodeEntryRequest(control), decodeEntryRequest(ref), control, ref))
    return false
  // C60-S9: and the same envelope-addressed object (a control on another GraphQL / RPC id binds nothing).
  if (!sameEnvelopeObject(control, ref)) return false
  if (
    canonicalNonAuthQuery(cRaw) !== canonicalNonAuthQuery(rRaw) &&
    !bindsAcrossEphemeralQuery(control, ref, cRaw, rRaw, ctx)
  )
    return false

  const hostEid = ref.entityId?.trim() ?? '',
    ctrlEid = control.entityId?.trim() ?? ''
  if (Boolean(cleanExactPath(cRaw) && cleanExactPath(cRaw) === cleanExactPath(rRaw))) {
    if (hostEid && ctrlEid && ctrlEid.toLowerCase() !== hostEid.toLowerCase()) return false
    if (control.step.status === 404 && hostEid && !entryMatchesEntity(control, hostEid))
      return false
    return !isPreCreationNonexistenceControl(control, hostEid || ctrlEid, ctx.entriesById.values())
  }
  if (control.step.status === 404) return false
  const cmp = compareNormalizedCtrlPaths(cRaw, rRaw)
  if (!cmp.matched) return false
  if (hostEid && ctrlEid && ctrlEid.toLowerCase() === hostEid.toLowerCase()) return true
  return (
    ctx.hasExplicitVerifiedTermEdge &&
    hasPositiveSameOwnerReadback(control, ref, cmp.differingIds, ctx)
  )
}

const SCOPE_KEY_B_RE =
  /user|member|principal|role|perm|scope|acl|project|namespace|env|admin|priv|subject|actor|grant|entitlement/i
const SCOPE_KEY_C_RE = /file|path|resource|entity|object|record|doc|target|bucket|repo|folder/i
const isScopeQueryKey = (k: string): boolean =>
  TENANT_SCOPE_KEY_RE.test(k) || SCOPE_KEY_B_RE.test(k) || SCOPE_KEY_C_RE.test(k)
const EPHEMERAL_HANDLE_KEY_RE =
  /^(?:job|task|run|handle|ticket|nonce|request|batch|export|download|upload|cursor|attempt|operation)(?:ids?)?$/
const SELF_GENERIC_SLUG_RE =
  /^(?:me|self|mine|my|current|default|public|shared|all|any|global|system|internal|none|null|undefined|active|primary)$/
const NON_ALIAS_TOKENS = ws(
  '__proto__ constructor prototype tostring tolocalestring valueof hasownproperty isprototypeof propertyisenumerable ' +
    '__definegetter__ __definesetter__ __lookupgetter__ __lookupsetter__ admin owner root api',
)
const PATH_TRAVERSAL_RE = /(?:^|\/)\.\.?(?:\/|$)|;|%2e|%2f|%5c/i
const MISSING_PARAM_A_RE =
  /\b(?:missing[_\s-]?(?:required[_\s-]?)?|required[_\s-]?)(?:query[_\s-]?)?param(?:eter)?\b/i
const MISSING_PARAM_B_RE = /\bparam(?:eter)?\s+[a-z0-9_.-]+\s+(?:is\s+)?required\b/i
const CTRL_REASON_SECRET_RE =
  /\b(?:bearer|basic|token|apikey)\s+[\w.~+/=-]+|\?[^\s,;)\]]+|(?:authorization|cookie|x-api-key|secret|password|token|sig(?:nature)?)\s*[:=]\s*[^\s,;)\]]+/gi
const MIXED_DUAL_EXEMPT_RE = /^(?:injection_or_redirect|oob|browser|v8_economic)$/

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

function nonAuthQueryPairs(raw: string): Array<[string, string, string]> | null {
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

function extractScopedForeignPathInfo(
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

/** Ephemeral query-param control binding for path-scoped handles and signed downloads (R4-H-5, R3-05 #31). */
export function bindsAcrossEphemeralQuery(
  control: Entry,
  ref: Entry,
  cRaw: string,
  rRaw: string,
  ctx: ControlTargetBindingContext,
): boolean {
  if (!isHttpAuthDenied(control.step.status) || isMissingParamDenial(control)) return false
  const cp = cleanExactPath(cRaw)
  if (!cp || cp !== cleanExactPath(rRaw) || ctx.attackerTenants.size === 0) return false
  const canon = (t: string) => canonicalTenantOf(t, ctx.tenantAliases)
  const attacker = new Set([...ctx.attackerTenants].map(t => canon(tl(t))).filter(Boolean))
  const scoped = extractScopedForeignPathInfo(cRaw, attacker, ctx.tenantAliases),
    cPairs = nonAuthQueryPairs(cRaw),
    rPairs = nonAuthQueryPairs(rRaw)
  if (!cPairs || !rPairs) return false

  const entries = [...ctx.entriesById.values()]
  const minted = collectServerMintedEntityIds(
    entries.filter(e => e.exchangeId !== ref.exchangeId && e.exchangeId !== control.exchangeId),
  )
  const known = new Set<string>([
    ...attacker,
    ...(scoped?.slugs ?? []),
    ...Object.keys(ctx.tenantAliases ?? {}),
    ...Object.values(ctx.tenantAliases ?? {}),
  ])
  for (const e of entries) {
    for (const t of [e.actorTenant, e.step.actor.tenant]) if (t?.trim()) known.add(tl(t))
    if (e.actorRoleLabel)
      for (const m of parseRoleMemberships(e.actorRoleLabel))
        if (m.tenant) known.add(m.tenant.toLowerCase())
    for (const t of jsonTenants(e)) known.add(tl(t))
    const segs = splitCleanSegs(rawPath(e))
    for (let i = 0; i < segs.length - 1; i++)
      if (TENANT_SCOPE_PATH_NOUN_RE.test(segs[i]!) && segs[i + 1]) known.add(segs[i + 1]!)
  }
  const bindsHandles = (): boolean => {
    const valsOf = (ps: Array<[string, string, string]>, lk: string) =>
      ps
        .filter(([pk]) => pk === lk)
        .map(([, tk, v]) => [tk, v] as const)
        .sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]))
    const cKeys = new Set(cPairs.map(([pk]) => pk))
    for (const lk of cKeys) {
      const cv = valsOf(cPairs, lk),
        rv = valsOf(rPairs, lk)
      if (cv.length !== rv.length || cv.some(([ck, v], i) => ck !== rv[i]![0] || v !== rv[i]![1]))
        return false
    }
    const extra = rPairs.filter(([lk]) => !cKeys.has(lk))
    if (extra.length === 0 || new Set(extra.map(([lk]) => lk)).size !== extra.length) return false
    return extra.every(([lk, , v]) => {
      const nk = lk.replace(/[^a-z0-9]/g, ''),
        nv = v.toLowerCase()
      return (
        Boolean(nv) &&
        !isScopeQueryKey(nk) &&
        !known.has(nv) &&
        !known.has(canon(nv)) &&
        EPHEMERAL_HANDLE_KEY_RE.test(nk) &&
        (minted.has(nv) || (nv.length >= 6 && isDyn(nv)))
      )
    })
  }
  return (
    (Boolean(scoped?.hasConcreteResourceId) && bindsHandles()) ||
    bindsSignedDownloadEphemeralControl({
      cRaw,
      rRaw,
      attackerTenants: attacker,
      canonTenant: canon,
      knownTenants: known,
      mintedIds: minted,
      pathScopesForeignTenant: Boolean(scoped),
      isOpaqueId: isDyn,
    })
  )
}

/** Compact, secret-scrubbed summary of why candidate denied controls failed to bind the terminal target. */
export function summarizeCtrlRejectReasons(reasons: readonly string[]): string {
  if (reasons.length === 0) return ''
  const clean = reasons
    .slice(0, 3)
    .map(r =>
      r
        .replace(/[\r\n]+/g, ' ')
        .replace(CTRL_REASON_SECRET_RE, '[redacted]')
        .trim()
        .slice(0, 120),
    )
    .filter(Boolean)
  return clean.length > 0 ? `rejected=[${clean.join('; ')}]` : ''
}

export const MIXED_DUAL_MUTATION_READBACK_HINT =
  'terminal_impact_unproven: mixed_dual_tenant_mutation_requires_readback — a state-mutating terminal ' +
  '(POST/PUT/PATCH/DELETE) by a multi-tenant persona holding mixed admin/member standing is only a bare 2xx ' +
  'intermediate acknowledgement; cite postChainReadbackExchangeIds with a host-verified post-mutation readback ' +
  'proving the durable cross-tenant effect (ownership/authorization state change or unlocked downstream ' +
  'foreign-tenant access) backed by a clean denied control on the target/downstream resource, or settle with ' +
  "record_coverage(status='ruled_out', proofGapReason='invariant_enforced_hardened') if blocked"

interface ReadbackAuditBase {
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
const sealWhole = (es: Iterable<HE>, rank: boolean): TranscriptView =>
  sealTranscriptView(
    [...es].map((e, i) => ({
      ...e,
      ...(rank ? { seq: i } : {}),
      step: { ...e.step, pathAndQuery: e.step.pathAndQuery || '/', status: e.step.status ?? 0 },
    })),
  )
export const transcriptHostAfter = (x: Iterable<HE>): HostAfter => hostAfterIn(sealWhole(x, false))
interface HostOrdered {
  after: HostAfter
}
/**
 * C60-S9 host-order window: a terminal-hop control replays the terminal against the chain's resulting state, so it must
 * start after every upstream chain exchange completed (`after`). An arm the transcript places before an upstream
 * exchange straddles the chain and may observe a half-applied upstream state: its denial binds nothing. Declared
 * pre-chain controls and ablation replays (`ownStateIds`) run their own state and keep their binding rules.
 */
export function straddlesUpstreamWindow(
  upstream: readonly Entry[],
  after: HostAfter,
  ownStateIds: Iterable<string>,
): (ctrl: Entry) => boolean {
  const own = new Set(ownStateIds)
  return ctrl =>
    !own.has(ctrl.exchangeId) &&
    upstream.some(u => u.exchangeId !== ctrl.exchangeId && after(u, ctrl))
}
/** One reject reason per distinct straddling control candidate. */
export const straddleRejectReasons = (
  cands: readonly (Entry | undefined)[],
  straddles: (ctrl: Entry) => boolean,
): string[] =>
  [...new Set(cands)].flatMap(e =>
    e && straddles(e) ? [`${e.exchangeId}: host order straddles the upstream chain window`] : [],
  )
interface ViewOrdered extends HostOrdered {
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
/** Canonical body-slot arguments of a request (`null` = they do not serialize: never equal to anything). */
const bodyArgsKey = (e: Entry): string | null => {
  const d = decodeEntryRequest(e),
    elsewhere = new Set(d.argSlots.filter(s => s.location !== 'body').map(s => s.name))
  return stableCanonicalJson(
    Object.fromEntries(Object.entries(d.args).filter(([k]) => !elsewhere.has(k))),
  )
}
/**
 * C60-S9 replay target: a Mode-A replay re-sends the probe's own request, so it carries the same envelope object and
 * the same body arguments on every transport (a REST body can address the object too: `POST /redeem {code}`).
 */
const sameReplayTarget = (f: Entry, a: Entry): boolean => {
  const k = bodyArgsKey(f)
  return sameEnvelopeObject(f, a) && k !== null && k === bodyArgsKey(a)
}
/**
 * The request body exactly as the sealed view holds it: its raw text, `''` for a request sent with no body, `null` when
 * the view cannot show it (a pre-parsed-only body, an exchange outside the view): never a falsely empty reading.
 */
function requestBodyText(view: TranscriptView, e: Entry): string | null {
  const ref = view?.ref(e.exchangeId)
  if (!view || !ref || 'kind' in ref) return null
  const raw = view.rawBodyText(ref, 'request')
  if (!('kind' in raw)) return view.read(raw)
  return raw.suffix === 'envelope_absent' ? '' : null
}
const hasFreshReadbackDelta = (
  rb: Entry,
  mutEx: Entry,
  ctx: ReadbackAuditBase & HostOrdered,
): boolean =>
  originsAgree(rb, mutEx) &&
  ctx.after(rb, mutEx) &&
  ctx.hasEntryBody(rb) &&
  !ctx.isStubEntry(rb) &&
  !isZeroDeltaPostMutationReadback(rb, mutEx, ctx.entriesById)

function resolveCanonicalMixedDualProfile(termEx: Entry, ctx: MixedDualReadbackAuditContext) {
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

function concreteResourceIdsOf(e: Entry, tenantSet: StrSet): Set<string> {
  const out = new Set<string>(),
    eid = tl(e.entityId)
  if (eid && !tenantSet.has(eid)) out.add(eid)
  const segs = splitCleanSegs(rawPath(e))
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i]!
    if (!(i > 0 && TENANT_SCOPE_PATH_NOUN_RE.test(segs[i - 1]!)) && isDyn(s) && !tenantSet.has(s))
      out.add(s)
  }
  return out
}

function hasHostVerifiedMixedDualReadback(
  termEx: Entry,
  adminTs: StrSet,
  allActorTs: StrSet,
  isCrossTenantCls: boolean,
  ctx: MixedDualReadbackAuditContext & HostOrdered,
): boolean {
  const known = new Set([...ctx.knownTenants, ...ctx.attackerTenants, ...allActorTs])
  const idTenants = new Set([...known, ...Object.keys(ctx.tenantAliases ?? {})])
  const markersOf = (e: Entry) =>
    extractHostTargetMarkers(
      e,
      known,
      x => extractEntryTenantMarkers(x, known),
      ctx.mintedIds,
      ctx.tenantAliases,
    )
  const termForeign = new Set([...markersOf(termEx)].filter(t => !adminTs.has(t)))
  const termIds = concreteResourceIdsOf(termEx, idTenants),
    termPath = cleanExactPath(rawPath(termEx)),
    preSet = new Set(ctx.preChainControlIds)
  const ctrlPool = lookupEx(
    [...ctx.preChainControlIds, ...(ctx.terminalCtrl ? [ctx.terminalCtrl.exchangeId] : [])],
    ctx.entriesById,
  )

  for (const id of ctx.postRbCandidateIds) {
    if (preSet.has(id) || id === termEx.exchangeId) continue
    const rb = ctx.entriesById.get(id)
    if (!rb || !is2xx(rb.step.status) || !isReadEx(rb) || !hasFreshReadbackDelta(rb, termEx, ctx))
      continue
    const rbMs = markersOf(rb),
      rbNonAdmin = [...rbMs].filter(t => !adminTs.has(t))
    if (
      rbNonAdmin.length === 0 ||
      (isCrossTenantCls &&
        ctx.attackerTenants.size > 0 &&
        [...rbMs].every(t => ctx.attackerTenants.has(t)))
    )
      continue
    const sameTenant = termForeign.size === 0 || rbNonAdmin.some(t => termForeign.has(t)),
      rbPath = cleanExactPath(rawPath(rb))
    const sharesTree = Boolean(
      termPath &&
      rbPath &&
      (termPath === rbPath ||
        termPath.startsWith(`${rbPath}/`) ||
        rbPath.startsWith(`${termPath}/`)) &&
      rbPath.split('/').filter(Boolean).length >= 2,
    )
    const rbIds = concreteResourceIdsOf(rb, known)
    const sharesRes =
      termIds.size > 0
        ? [...termIds].some(tid => rbIds.has(tid) || collectJsonLeavesForId(rb.step.json, tid))
        : sharesTree
    if (sameTenant && sharesRes) return true
    if (
      (ctx.sameCred(rb, termEx) || ctx.alias.sameAccount(rb, termEx)) &&
      ctrlPool.some(
        c =>
          c.exchangeId !== rb.exchangeId &&
          c.exchangeId !== termEx.exchangeId &&
          isCtrlArm(c) &&
          isHttpDeniedOrNotFound(c.step.status) &&
          ctx.after(rb, c) &&
          (c.exchangeId === ctx.terminalCtrl?.exchangeId ||
            ctx.sameCred(c, rb) ||
            ctx.sameCred(c, termEx)) &&
          matchesBoundTerminalControl(c, rb, ctx.ctrlCtx),
      )
    )
      return true
  }
  return false
}

/** Universal persisted-readback invariant for mixed dual-tenant state-mutating terminals (R4-H-5/R4-H-6). */
export function evaluateMixedDualMutationReadbackGuard(p: {
  termEx: Entry | undefined
  isMixedDualActor: boolean
  isCrossTenantCls: boolean
  contract: string | null
  hasPostMutation: boolean
  readbackCheck?: MixedDualReadbackAuditContext
}): string | null {
  if (!p.termEx || isReadEx(p.termEx)) return null
  if (!p.isCrossTenantCls && (p.contract === null || MIXED_DUAL_EXEMPT_RE.test(p.contract)))
    return null
  if (p.readbackCheck) {
    const prof = resolveCanonicalMixedDualProfile(p.termEx, p.readbackCheck)
    if (!p.isMixedDualActor && !prof.isMixedDual) return null
    return hasHostVerifiedMixedDualReadback(
      p.termEx,
      prof.adminTenants,
      prof.allTenants,
      p.isCrossTenantCls,
      { ...p.readbackCheck, after: transcriptHostAfter(p.readbackCheck.entriesById.values()) },
    )
      ? null
      : MIXED_DUAL_MUTATION_READBACK_HINT
  }
  return p.isMixedDualActor && !p.hasPostMutation ? MIXED_DUAL_MUTATION_READBACK_HINT : null
}

const ID_COLL_RE = /^(?:users?|members?|memberships?|roles?|permissions?|groups?|teams?)$/
const ACCT_SEG_RE = /^accounts?$/
const ID_SUFFIX_RE =
  /^(?:roles?|permissions?|memberships?|members?|privileges?|entitlements?|groups?|scopes?|grants?)$/
const ID_NON_ID_RE =
  /^(?:invites?|invitations?|search|bulk|batch|import|export|login|logout|register|signup|password|reset|verify|new|count)$/
const ROLE_COLL_LAST_RE = /^(?:memberships?|roles?|permissions?|entitlements?|grants?)$/
const SELF_PRONOUN_RE =
  /^(?:me|my|self|myself|whoami|current|current[_-]?user|currentuser|userinfo)$/
const SELF_NOUN_RE = /^(?:session|sessions|profile|account|user)$/
const ROUTE_PREFIX_RE = /^(?:api|v\d{1,3}(?:\.\d{1,3})?|auth|oauth2?|rest|scim)$/
const HEALTH_LAST_SEGS = ws(
  'health healthz healthcheck ready readyz readiness live livez liveness status ping version metrics heartbeat ' +
    'docs api-docs swagger swagger-ui openapi redoc jwks robots favicon info uptime alive about build manifest sitemap spec schema',
)
const HEALTH_ANY_SEGS = ws(
  'health healthz healthcheck readyz livez metrics .well-known api-docs swagger swagger-ui openapi redoc',
)
const ROLE_MINT_CLASSES = ws(
  'privilege_escalation bfla authz_escalation broken_access_control auth_bypass authentication_bypass ' +
    'authz_bypass authorization_bypass access_control_bypass rbac_bypass role_escalation',
)
const ANON_ACT_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest|public|none)$/i
const FMT_EXT_RE = /\.(?:json|xml|txt|html|yaml|yml|csv)$/
const TRIVIAL_ACK_RE = /^(?:ok|true|success|accepted|done)$/i

export const ROLE_MUTATION_PROTECTED_EFFECT_HINT =
  'role_mutation_requires_protected_effect: mutating a user/role/membership record verified only via self-profile ' +
  'readback (/me, /users/:id) is an intermediate privilege mint — chain a downstream hop or post-chain readback ' +
  'using the elevated session on a distinct privileged endpoint (with a pre-escalation 401/403 control on that endpoint).'

/** Canonical lowercase path segments: <=3 percent-decode rounds (fail-closed on over-encoding/NUL/root-escape), `..` resolved. */
export function canonicalPathSegments(rawPath: string | null | undefined): string[] | null {
  let p = (rawPath ?? '').replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '').split(/[?#]/, 1)[0]!
  for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(p); i++) {
    try {
      p = decodeURIComponent(p)
    } catch {
      return null
    }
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

const stripExt = (s: string): string => s.replace(FMT_EXT_RE, '')
const stripUs = (s: string): string => (s.startsWith('_') ? s.slice(1) : s)
const parsedJsonOf = (e: Entry): unknown => {
  if (e.step.json !== undefined) return e.step.json
  const t = typeof e.step.body === 'string' ? e.step.body.trim() : ''
  if (t && /^[\[{]/.test(t)) {
    try {
      return JSON.parse(t)
    } catch {
      return undefined
    }
  }
  return undefined
}
const isTrivialBody = (e: Entry): boolean => {
  const j = parsedJsonOf(e),
    raw = (typeof e.step.body === 'string' ? e.step.body : '').trim()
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
const isAuthEx = (e: Entry, p: RoleMutationProtectedEffectContext): boolean => {
  if (p.isAuthenticated) return p.isAuthenticated(e)
  const raw = rawActor(e)?.trim() ?? ''
  return (
    Boolean(raw) &&
    !ANON_ACT_RE.test(raw) &&
    ((e.step.actor.auth as string | undefined) !== 'none' || raw.startsWith('cap:'))
  )
}
const segsOf = (e: Entry): string[] | null => canonicalPathSegments(rawPath(e))
const isSelfIdentityPath = (segs: readonly string[]): boolean => {
  const ns = segs.map(stripExt),
    core = ns.filter(s => !ROUTE_PREFIX_RE.test(s))
  return (
    core.length === 0 ||
    ns.some(s => SELF_PRONOUN_RE.test(s)) ||
    core.every(s => SELF_NOUN_RE.test(s))
  )
}
const isSelfOrHealthPath = (segs: readonly string[]): boolean => {
  const ns = segs.map(stripExt)
  return (
    isSelfIdentityPath(segs) ||
    ns.some(s => HEALTH_ANY_SEGS.has(stripUs(s))) ||
    HEALTH_LAST_SEGS.has(stripUs(ns[ns.length - 1] ?? ''))
  )
}
const targetsSameIdentityRecord = (
  segs: readonly string[],
  rec: { base: string; id: string },
): boolean => {
  const joined = segs.join('/')
  if (joined === rec.base || joined.startsWith(`${rec.base}/`)) return true
  if (!rec.id)
    return (
      identityRecordOf(segs) !== null ||
      ROLE_COLL_LAST_RE.test(stripExt(segs[segs.length - 1] ?? ''))
    )
  return (
    identityRecordOf(segs)?.id === rec.id ||
    segs.some(
      (s, i) =>
        i + 1 < segs.length &&
        (ID_COLL_RE.test(s) || ACCT_SEG_RE.test(s)) &&
        stripExt(segs[i + 1]!) === rec.id,
    )
  )
}
const respTextOf = (e: Entry): string =>
  e.step.json !== undefined
    ? JSON.stringify(e.step.json)
    : typeof e.step.body === 'string'
      ? e.step.body
      : ''
const isMissingParamDenial = (e: Entry): boolean => {
  const t = respTextOf(e)
  return MISSING_PARAM_A_RE.test(t) || MISSING_PARAM_B_RE.test(t)
}
const epKeyOf = (e: Entry, segs: readonly string[]): string =>
  `${e.step.method.trim().toUpperCase()} /${segs.join('/')}?${canonicalNonAuthQuery(rawPath(e))}`

/** Identity record (`base` path through record ID, plus the ID) addressed by canonical segments, or null. */
export function identityRecordOf(segs: readonly string[]): { base: string; id: string } | null {
  for (let i = 0; i + 1 < segs.length; i++) {
    const noun = segs[i]!,
      id = stripExt(segs[i + 1]!),
      rest = segs.slice(i + 2)
    const isColl = ID_COLL_RE.test(noun),
      isGrp = /^(?:groups?|teams?)$/.test(noun)
    if (
      (!isColl && !ACCT_SEG_RE.test(noun)) ||
      !id ||
      ID_COLL_RE.test(id) ||
      ID_SUFFIX_RE.test(id) ||
      ID_NON_ID_RE.test(id)
    )
      continue
    if (
      (isColl && (!isGrp || rest.length > 0) && rest.length === 0) ||
      (rest.length <= 2 && ID_SUFFIX_RE.test(stripExt(rest[0] ?? '')))
    ) {
      return { base: segs.slice(0, i + 2).join('/'), id }
    }
  }
  return null
}

type RoleMutationAudit = RoleMutationProtectedEffectContext & ViewOrdered
export interface RoleMutationProtectedEffectContext extends ReadbackAuditBase {
  termEx: Entry | undefined
  normCls: string
  contract: string | null
  postRbIds: readonly string[]
  preChainControlIds: readonly string[]
  chainExchangeIds: readonly string[]
  sameActor: (a: Entry, b: Entry) => boolean
  isAuthenticated?: (e: Entry) => boolean
}

const isSelfLinkedRecord = (
  actorEx: Entry,
  recId: string,
  all: readonly Entry[],
  p: RoleMutationProtectedEffectContext,
): boolean =>
  Boolean(recId) &&
  (SELF_PRONOUN_RE.test(recId) ||
    [actorEx.actorPersona, actorEx.step.actor.handle].some(h => tl(h) === recId) ||
    all.some(e => {
      const segs = segsOf(e)
      return (
        Boolean(segs) &&
        is2xx(e.step.status) &&
        isSelfIdentityPath(segs!) &&
        isAuthEx(e, p) &&
        p.sameActor(e, actorEx) &&
        collectJsonLeavesForId(parsedJsonOf(e), recId)
      )
    }))
const isPreMutAuthCtrl = (c: Entry, m: Entry, p: RoleMutationAudit): boolean =>
  c.exchangeId !== m.exchangeId &&
  p.after(m, c) &&
  originsAgree(c, m) &&
  !isMissingParamDenial(c) &&
  isAuthEx(c, p)
const isSubstRoleRb = (rb: Entry, t: Entry, p: RoleMutationAudit): boolean =>
  hasFreshReadbackDelta(rb, t, p) && isAuthEx(rb, p) && !isTrivialBody(rb)

function isProtectedEffectExercise(
  rb: Entry | undefined,
  t: Entry,
  rec: { base: string; id: string },
  ctrlPool: readonly Entry[],
  all: readonly Entry[],
  preSet: StrSet,
  p: RoleMutationAudit,
): boolean {
  const segs = rb ? segsOf(rb) : null
  if (
    !rb ||
    !segs ||
    rb.exchangeId === t.exchangeId ||
    preSet.has(rb.exchangeId) ||
    isCtrlArm(rb) ||
    /^(?:HEAD|OPTIONS)$/i.test(rb.step.method.trim()) ||
    !is2xx(rb.step.status) ||
    !isSubstRoleRb(rb, t, p) ||
    !(isAuthEx(t, p) ? p.sameActor(rb, t) : isSelfLinkedRecord(rb, rec.id, all, p)) ||
    isSelfOrHealthPath(segs) ||
    isCredentialIssuanceSegments(segs) ||
    targetsSameIdentityRecord(segs, rec)
  )
    return false
  const key = epKeyOf(rb, segs)
  return ctrlPool.some(c => {
    const cs = segsOf(c)
    return (
      Boolean(cs) &&
      c.exchangeId !== rb.exchangeId &&
      isPreMutAuthCtrl(c, t, p) &&
      isHttpAuthDenied(c.step.status) &&
      isCtrlArm(c) &&
      c.cleanSession !== false &&
      originsAgree(c, rb) &&
      epKeyOf(c, cs!) === key &&
      protocolOperationsAgree(decodeEntryRequest(c), decodeEntryRequest(rb), c, rb) &&
      p.sameActor(c, rb)
    )
  })
}

const capSetKey = (e: Entry): string => [...new Set(e.consumedCapabilities ?? [])].sort().join('\n')
/**
 * BH54: a Mode-B Mode-A failure is a later clean-session Mode-A replay of every terminal probe's own operation, target
 * and principal (same actor, or for a persona-less capability-derived probe the same host-tracked consumed capabilities).
 * C60-S9: "later" is `hostAfterIn` host order, and the replay must address the probe's own object (a replay of the same
 * operation on another GraphQL / RPC id or REST body object is another target: `sameReplayTarget`).
 */
export const isBoundModeAReplay = (
  f: Entry,
  anchors: readonly (Entry | undefined)[],
  sameActor: (a: Entry, b: Entry) => boolean,
  after: HostAfter,
): boolean => {
  const as = anchors.filter((a): a is Entry => Boolean(a) && a!.exchangeId !== f.exchangeId)
  return (
    f.replayAttempt === 'mode_a' &&
    f.cleanSession === true &&
    as.length > 0 &&
    as.every(
      a =>
        after(f, a) &&
        originsAgree(f, a) &&
        f.step.method.trim().toUpperCase() === a.step.method.trim().toUpperCase() &&
        protocolOperationsAgree(decodeEntryRequest(f), decodeEntryRequest(a), f, a) &&
        sameReplayTarget(f, a) &&
        cleanExactPath(rawPath(f)) === cleanExactPath(rawPath(a)) &&
        canonicalNonAuthQuery(rawPath(f)) === canonicalNonAuthQuery(rawPath(a)) &&
        (!a.entityId?.trim() || entryMatchesEntity(f, a.entityId.trim())) &&
        (sameActor(f, a) ||
          (!f.actorPersona &&
            !a.actorPersona &&
            capSetKey(a) !== '' &&
            capSetKey(f) === capSetKey(a))),
    )
  )
}

/** Stable by name only: a repeated key keeps its wire order (first-value servers read a different view). */
const sortedPairs = (
  es: Iterable<[string, string]>,
  isVolatile: (k: string) => boolean,
): string[][] =>
  [...es]
    .map(([k, v]) => [tl(k), isVolatile(tl(k)) ? '' : v.trim()])
    .sort(([a = ''], [b = '']) => (a < b ? -1 : a > b ? 1 : 0))
/** Cache-buster query key: volatile state AND dropped from the non-auth query (never a view selector like `version`). */
const isCacheBusterKey = (k: string): boolean =>
  isVolatileStateKey(k) && canonicalNonAuthQuery(`?${encodeURIComponent(k)}=1`) === ''
/**
 * BH84: a body-less read of the bare record (never a sub-resource), keyed on its exact view: origin, method, raw path
 * (case and `;` parameters kept), every query and request-header value (credentials included) in wire order per name,
 * except cache-buster query keys and volatile transport headers, so only same-view reads pair.
 */
const observedReadKey = (view: TranscriptView, e: Entry, recId: string): string | null => {
  const segs = segsOf(e),
    rec = segs && identityRecordOf(segs),
    raw = rawPath(e).split('#', 1)[0]!,
    qi = raw.includes('?') ? raw.indexOf('?') : raw.length,
    path = raw.slice(0, qi),
    q = raw.slice(qi + 1)
  return segs &&
    is2xx(e.step.status) &&
    stepReadsState(e.step) &&
    requestBodyText(view, e) === '' &&
    rec?.id === recId &&
    rec.base === segs.join('/')
    ? JSON.stringify([
        e.origin ?? '',
        e.step.method.trim().toUpperCase(),
        path,
        sortedPairs(new URLSearchParams(q).entries(), isCacheBusterKey),
        sortedPairs(Object.entries(e.step.requestHeaders ?? {}), isVolatileTransportHeader),
      ])
    : null
}

const stateFpOf = (e: Entry): string | null => readbackStateFingerprint(e.step.json, e.step.body)
/**
 * BH74: substantive (volatile-key-stripped) state differs; an unfingerprintable read never witnesses a delta.
 * R3-05: also require raw-text inequality so a json-vs-text fingerprint kind split over identical bytes never mints one.
 */
const hasStateDelta = (a: Entry, b: Entry): boolean => {
  const fa = stateFpOf(a),
    fb = stateFpOf(b)
  return fa !== null && fb !== null && fa !== fb && respTextOf(a) !== respTextOf(b)
}
type Fields = ReadonlyArray<readonly [string, string]>
/**
 * BH84: the scalar members `t`'s decoded request body wrote; null (fail closed) when none, any is non-scalar, or any
 * argument sits outside the body (query) or past the codec's slot ceiling.
 */
const writtenFieldsOf = (t: Entry): Fields | null => {
  const d = decodeEntryRequest(t),
    es = Object.entries(d.args),
    slots = d.argSlots.filter(s => s.location !== 'path')
  return es.length > 0 &&
    slots.length === es.length &&
    slots.every(s => s.location === 'body') &&
    es.every(([, v]) => v !== null && typeof v !== 'object')
    ? es.map(([k, v]) => [k, String(v)] as const)
    : null
}
const objOf = (v: unknown): Record<string, unknown> | null =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
const fieldOf = (e: Entry, k: string): string | null => {
  const r = objOf(parsedJsonOf(e)),
    v = r && Object.hasOwn(r, k) ? r[k] : null
  return v !== null && typeof v !== 'object' && v !== undefined ? String(v) : null
}
const reflectsAll = (e: Entry, f: Fields): boolean => f.every(([k, v]) => fieldOf(e, k) === v)
/** BH84: `bl` showed every written field with another value (case/space-insensitive), `rb` each at its requested one. */
const hasWrittenFieldDelta = (bl: Entry, rb: Entry, f: Fields): boolean =>
  reflectsAll(rb, f) &&
  f.every(([k, v]) => {
    const b = fieldOf(bl, k)
    return b !== null && tl(b) !== tl(v)
  })
/**
 * BH84: the request carries any written value (case-insensitive): as text in the decoded args or raw body, or as an
 * exact token of a header value (credentials included) or, when `withPath`, of the decoded path.
 */
const requestCarries = (
  view: TranscriptView,
  w: Entry,
  xs: readonly string[],
  withPath = false,
): boolean => {
  const txt = tl(JSON.stringify(decodeEntryRequest(w).args) + (requestBodyText(view, w) ?? '')),
    toks = [
      ...Object.values(w.step.requestHeaders ?? {}),
      withPath ? decSeg(rawPath(w).split('?', 1)[0]!) : '',
    ].flatMap(v => tl(v).split(/[\s/;=,&]/))
  return xs.some(x => txt.includes(tl(x)) || toks.includes(tl(x)))
}
/** BH84: `w` started at or after `rb`'s host-recorded end (no end recorded: ordering alone decides). */
const startsAfterEnd = (w: Entry, rb: Entry): boolean => {
  const { startedAt: s0, endedAt: e1, durationMs: d } = rb.step,
    end = isNum(e1) ? e1 : isNum(s0) && isNum(d) ? s0 + d : null,
    ws = w.step.startedAt
  return end === null || (isNum(ws) && ws >= end)
}
/** BH84: a trivial-bodied denial whose response text names neither the record nor any written value. */
const isBareDenial = (w: Entry, recId: string, f: Fields): boolean => {
  const txt = tl(respTextOf(w))
  return (
    isHttpDeniedOrNotFound(w.step.status) &&
    isTrivialBody(w) &&
    [recId, ...f.map(([, v]) => v)].every(x => !txt.includes(tl(x)))
  )
}
/**
 * BH84: any exchange other than `t` in (or unordered against) the bl..rb window may own the delta (a read method can
 * still write), unless it is a cited (or `t`'s actor's) bare denial or an observer re-read (`bl` and `rb` included)
 * carrying no written value and consistent with `t` causing the change (pre-`t`: still the old values; post-`t`:
 * already the requested ones). Before `bl`, any write (it may be queued and land late, in any value form) or a read
 * carrying a written value owns it too.
 */
const hasInterveningExchange = (
  t: Entry,
  bl: Entry,
  rb: Entry,
  key: string,
  recId: string,
  f: Fields,
  cited: StrSet,
  all: readonly Entry[],
  p: RoleMutationAudit,
): boolean => {
  const vals = f.map(([, v]) => v)
  return all.some(w => {
    if (w.exchangeId === t.exchangeId || (p.after(w, rb) && startsAfterEnd(w, rb))) return false
    if (isBareDenial(w, recId, f) && (cited.has(w.exchangeId) || p.sameActor(w, t))) return false
    if (p.after(bl, w)) return !stepReadsState(w.step) || requestCarries(p.view, w, vals, true)
    return !(
      observedReadKey(p.view, w, recId) === key &&
      p.sameActor(w, rb) &&
      !requestCarries(p.view, w, vals) &&
      (p.after(w, t) ? reflectsAll(w, f) : p.after(t, w) && hasWrittenFieldDelta(w, rb, f))
    )
  })
}

const isThirdPartyMutation = (
  t: Entry,
  recId: string,
  pool: readonly Entry[],
  all: readonly Entry[],
  p: RoleMutationAudit,
): boolean => {
  const f = writtenFieldsOf(t),
    cited = new Set(pool.map(e => e.exchangeId))
  return (
    Boolean(recId && f) &&
    is2xx(t.step.status) &&
    f!.every(([k, v]) => [null, v].includes(fieldOf(t, k))) &&
    !isSelfLinkedRecord(t, recId, all, p) &&
    pool.some(rb => {
      const key = observedReadKey(p.view, rb, recId)
      return (
        Boolean(key) &&
        !p.sameActor(rb, t) &&
        isSubstRoleRb(rb, t, p) &&
        pool.some(
          bl =>
            bl.exchangeId !== rb.exchangeId &&
            isCtrlArm(bl) &&
            p.after(t, bl) &&
            originsAgree(bl, rb) &&
            isAuthEx(bl, p) &&
            p.sameActor(bl, rb) &&
            observedReadKey(p.view, bl, recId) === key &&
            hasStateDelta(bl, rb) &&
            hasWrittenFieldDelta(bl, rb, f!) &&
            !hasInterveningExchange(t, bl, rb, key!, recId, f!, cited, all, p),
        )
      )
    })
  )
}

/** Universal role-mint invariant: identity/role mutations confirm only via a verified protected-effect exercise or third-party mutation. */
export function evaluateRoleMutationProtectedEffectGuard(
  ctx: RoleMutationProtectedEffectContext,
): string | null {
  const view = sealWhole(ctx.entriesById.values(), true),
    p: RoleMutationAudit = { ...ctx, view, after: transcriptHostAfter(ctx.entriesById.values()) }
  const t = p.termEx
  if (!t || (!ROLE_MINT_CLASSES.has(tl(p.normCls)) && p.contract !== 'access_control')) return null
  const classify = (e: Entry): { base: string; id: string } | null => {
    if (isReadEx(e)) return null
    const raw = rawPath(e),
      segs = canonicalPathSegments(raw) ?? splitCleanSegs(raw)
    return (
      identityRecordOf(segs) ??
      (segs.length > 0 &&
      (ROLE_COLL_LAST_RE.test(stripExt(segs[segs.length - 1]!)) ||
        isSelfIdentityPath(segs) ||
        (segs.length >= 2 &&
          /^(?:groups?|teams?)$/.test(segs[segs.length - 2]!) &&
          /^(?:users?|members?)$/.test(stripExt(segs[segs.length - 1]!))))
        ? { base: segs.join('/'), id: '' }
        : null)
    )
  }
  const anchor = resolveRoleMutationAnchor({
    termEx: t,
    chainEntries: lookupEx(p.chainExchangeIds, p.entriesById),
    segsOf,
    classifyRoleMutation: classify,
    isStrictlyAfter: p.after,
    isNonProtectedDownstream: (s, r) =>
      isCredentialIssuanceSegments(s) || isSelfOrHealthPath(s) || targetsSameIdentityRecord(s, r),
  })
  if (!anchor) return null
  const { mutEx: m, rec, includeTermInHint } = anchor,
    preSet = new Set(p.preChainControlIds)
  const ctrlPool = lookupEx([...p.chainExchangeIds, ...p.preChainControlIds], p.entriesById)
  const pool = lookupEx(
      [...p.chainExchangeIds, ...p.preChainControlIds, ...p.postRbIds],
      p.entriesById,
    ),
    all = [...p.entriesById.values()]
  if (
    isThirdPartyMutation(m, rec.id, pool, all, p) ||
    p.postRbIds.some(id =>
      isProtectedEffectExercise(p.entriesById.get(id), m, rec, ctrlPool, all, preSet, p),
    )
  )
    return null
  return withDeniedControlRetryHint(
    ROLE_MUTATION_PROTECTED_EFFECT_HINT,
    collectDeniedResourceControlTargets({
      citedReadbacks: [
        ...(includeTermInHint ? [t] : []),
        ...p.postRbIds.map(id => p.entriesById.get(id)),
      ],
      controlPool: ctrlPool,
      segsOf,
      isEligibleControl: (c, cs) =>
        c.exchangeId !== t.exchangeId &&
        isPreMutAuthCtrl(c, m, p) &&
        (!isAuthEx(m, p) || p.sameActor(c, m)) &&
        !isSelfOrHealthPath(cs) &&
        !targetsSameIdentityRecord(cs, rec),
    }),
  )
}
