import { isHttp2xx as is2xx } from '../fact-graph/predicates.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import { reqJsonOf } from './transcript-host-view.ts'
import { normalizeRole, parseRoleMemberships } from '../../oracle-invariants.ts'
import {
  isJobOrHandleStub,
  resolveEntryIdentity,
  type HostSignedRecord,
} from '../../v8-oracle-families.ts'

export type StrRec = Record<string, unknown>
export type OptStr = string | null | undefined
export type HEntry = HydratableEntry
export type HRec = HostSignedRecord
export type HIndex = HydratableTranscriptIndex
export type EntryMap = ReadonlyMap<string, HEntry>
export interface HydratableOobEvent {
  id: string
  delivered: boolean
  receivedAtMs?: number
  token?: string
  emittedCapabilities?: readonly string[]
  observedValueDigests?: readonly string[]
  hostSignature?: string
}
export interface HydratableBrowserTrace {
  id: string
  timestampMs?: number
  actorPersona?: string | null
  emittedCapabilities?: readonly string[]
  observedValueDigests?: readonly string[]
  hostSignature?: string
}
export interface HydratableTranscriptIndex {
  entriesById: EntryMap
  oobById?: ReadonlyMap<string, HydratableOobEvent>
  tracesById?: ReadonlyMap<string, HydratableBrowserTrace>
  personaRoleLabels?: Readonly<Record<string, string>>
}
export interface EconomicAutoHydrateContext {
  preChainControlExchangeIds: readonly string[]
  termHopExchangeIds: readonly string[]
  postChainReadbackExchangeIds: readonly string[]
  verifiedPostMutationReadbackId?: string | null
  citedExchangeIds?: readonly string[]
  personaRoleLabels?: Readonly<Record<string, string>>
}
export const hasOwn = Object.hasOwn,
  words = (s: string): string[] => s.split(' '),
  wordSet = (s: string): ReadonlySet<string> => new Set(words(s))
export const keyVars = (s: string): string[] =>
  words(s).flatMap(w => (w.includes('_') ? [w.replace(/_/g, ''), w] : [w]))
export const keyVarSet = (s: string): ReadonlySet<string> => new Set(keyVars(s))
const pluralSet = (s: string): ReadonlySet<string> =>
  new Set(words(s).flatMap(w => (w.endsWith('*') ? [w.slice(0, -1), `${w.slice(0, -1)}s`] : [w])))
export const roleKeys = (defs: readonly (readonly [string, string?])[]): string[] =>
  defs.flatMap(([f, a]) => [f, `${f}ExchangeId`, ...(a ? [a] : [])])
export const isFiniteTs = (ts: unknown): ts is number =>
  typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
export const isPosTs = (ts: unknown): ts is number =>
  typeof ts === 'number' && Number.isFinite(ts) && ts > 0
export const posOrOne = (ts: number | undefined): number => (isPosTs(ts) ? ts : 1)
export const normLow = (v: OptStr): string => v?.trim().toLowerCase() ?? '',
  up = (v: OptStr): string => v?.toUpperCase() ?? ''
export const tryDec = (s: string): string => {
  try {
    return decodeURIComponent(s)
  } catch {
    return s
  }
}
export const cleanPathSeg = (s: string): string => normLow(tryDec(s).split(';', 1)[0])
export const entryUrl = (e: { step: { pathAndQuery?: string; route?: string } }): string =>
  e.step.pathAndQuery ?? e.step.route ?? ''
export const entryRoute = (e: { step: { route?: string; pathAndQuery?: string } }): string =>
  e.step.route ?? e.step.pathAndQuery ?? ''
export const stripQHash = (u: string): string => u.split(/[?#]/, 1)[0]!
export const mapIds = <V>(ids: readonly string[], m: ReadonlyMap<string, V>): V[] =>
  ids.flatMap(id => {
    const v = m.get(id)
    return v ? [v] : []
  })
export const byId = <X, K>(xs: readonly X[] | undefined, k: (x: X) => K): Map<K, X> =>
  new Map((xs ?? []).map(x => [k(x), x]))
export const sumNums = (xs: readonly number[]): number => xs.reduce((a, b) => a + b, 0)
export const actorOfEntry = (e: HEntry): string | null =>
  e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)
const roleOfEntry = (e: HEntry): string | null => resolveEntryIdentity(e).role
const PRIV_HANDLE_PREFIX_RE =
  /^(?:admin|owner|super_?admin|org_?admin|tenant_?admin|root|system|manager|operator|staff|superuser)(?:[_-]|$)/i
const PRIV_HANDLE_SUFFIX_RE = /(?:^|[_-])(?:super_?admin|org_?admin|tenant_?admin|owner|root)$/i
const isPrivHandle = (s: string): boolean =>
  PRIV_HANDLE_PREFIX_RE.test(s) || PRIV_HANDLE_SUFFIX_RE.test(s)
const PRIV_ROLE_WORD_RE =
  /(?:^|[^a-z])(owner|superadmin|super|admin|administrator|manager|staff|operator|root|superuser)(?:$|[^a-z])/i
const GLOBAL_PRIV_LABEL_RE =
  /(?:^|[\s,:;_@(-])(?:super[\s_-]?admin|platform[\s_-]?admin|sys[\s_-]?admin|global[\s_-]?admin|root|superuser|owner)(?:$|[\s,:;_@)-])/i
const LOW_PRIV_ROLE_SET: ReadonlySet<string> = wordSet(
  'viewer member guest user editor customer anon anonymous unauthenticated revoked demoted readonly basic standard ' +
    'contractor external outsider analyst billing support developer contributor requester reporter subscriber client partner tenant',
)
export const MIN_TOKEN_LEN = 3
export const SIG_HEADER_NAMES: ReadonlySet<string> = wordSet(
  'x-sig x-signature x-hmac-signature x-hub-signature-256 x-webhook-signature x-kovo-derivation',
)
export const SURFACE_SET: ReadonlySet<string> = wordSet(
  'http graphql ws sse browser webhook async_job idp cdn storage',
)
export const DUAL_MODE_SET: ReadonlySet<string> = wordSet(
  'cross_org_transfer dual_org_cache_bleed batch_partial_authz',
)
export const CRED_KIND_SET: ReadonlySet<string> = wordSet(
  'token session role invite pat async_job webhook_callback',
)
export const ECON_EQ_SET: ReadonlySet<string> = wordSet(
  'over_refund balance_minting underpaid_fulfillment ineligible_discount quantity_conservation',
)
export const PARSER_MODE_SET: ReadonlySet<string> = wordSet('parser_differential cache_primed')
export const CACHE_MODE_ALIASES: ReadonlySet<string> = wordSet(
  'cache_poisoning cache_deception cache_bleed cache_priming',
)
export const DIFF_KIND_SET: ReadonlySet<string> = wordSet(
  'duplicate_json_key path_normalization header_normalization hop_by_hop_smuggling content_type_confusion',
)
export const IMPACT_KIND_SET: ReadonlySet<string> = wordSet('read mutation'),
  PIVOT_CTRL_SET: ReadonlySet<string> = wordSet('authz_denied unreachable_internal')
export const FORBIDDEN_KEYS: ReadonlySet<string> = wordSet('__proto__ constructor prototype')
const stripBrackets = (s: string): string => s.replace(/\[[^\]]*\]/g, ' ')
type AuthCls = 'owner' | 'admin' | 'low' | 'unknown'
interface TMem {
  readonly cls: AuthCls | null
  readonly role: string
  readonly tenant: string | null
}
function parseExtendedRole(raw: OptStr): AuthCls | null {
  const norm = raw
    ? stripBrackets(raw)
        .replace(/\([^)]*\)/g, ' ')
        .toLowerCase()
        .replace(/[_-]+/g, ' ')
        .trim()
    : ''
  if (!norm) return null
  if (
    /(?:^|\s)(?:owner|super\s*admin|superadmin|platform\s*admin|sys\s*admin|global\s*admin|root|superuser)(?:\s|$)/.test(
      norm,
    )
  )
    return 'owner'
  if (/(?:^|\s)(?:admin|administrator|manager|staff|operator)(?:\s|$)/.test(norm)) return 'admin'
  const nr = normalizeRole(norm)
  if (nr === 'owner' || nr === 'admin') return nr
  if (nr === 'member' || nr === 'viewer') return 'low'
  const ws = norm.split(/\s+/).filter(Boolean)
  return ws.length > 0 && ws.every(w => LOW_PRIV_ROLE_SET.has(w))
    ? 'low'
    : PRIV_ROLE_WORD_RE.test(norm)
      ? 'admin'
      : 'unknown'
}
const TM_AT_RE = /^([a-z0-9_.-]{1,40})@([a-z0-9_.:-]{1,64})$/i,
  TM_PAREN_RE = /^([^()]*?)\s*\(([^)]{1,64})\)\s*$/
const TM_PAIR_RE = /^([a-z0-9_.-]{1,40})[:@]([a-z0-9_.:-]{1,64})$/i,
  TM_EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,128}\.[a-z]{2,24}$/i
const TM_TENANT_RE = /^[a-z0-9_.:-]{1,64}$/i,
  ANON_ROLE_RE = /^(?:unauth(?:enticated)?|anon(?:ymous)?|public|none)$/i
const PAREN_PRIV_RE =
  /^(?:owner|admin|administrator|super[\s_-]?admin|root|superuser|manager|staff|operator)$/i
const normalizeTargetTenant = (raw: OptStr): string | null => {
  let s = raw?.trim() ?? ''
  if (!s) return null
  if (s.includes('%')) {
    try {
      s = decodeURIComponent(s).trim()
    } catch {
      return null
    }
  }
  const n = s.toLowerCase()
  return TM_TENANT_RE.test(n) ? n : null
}
const classifyExplicitRole = (raw: OptStr): AuthCls | null => {
  const w = raw?.trim()
  return w ? (ANON_ROLE_RE.test(w) ? 'low' : parseExtendedRole(w)) : null
}
const classifyAuthorityRole = (raw: OptStr): 'owner' | 'admin' | 'low' | null => {
  const c = classifyExplicitRole(raw)
  return c === 'unknown' ? null : c
}
function parseTenantMemberships(label: OptStr): TMem[] {
  const out: TMem[] = [],
    seen = new Set<string>()
  const push = (roleRaw: string | null, tenantRaw: string | null, keepUnknown = false): void => {
    const cls = keepUnknown ? classifyExplicitRole(roleRaw) : classifyAuthorityRole(roleRaw)
    const role = cls ? normLow(roleRaw) : '',
      tenant = normLow(tenantRaw) || null,
      key = `${cls}|${role}|${tenant}`
    if ((cls || tenant) && !seen.has(key)) {
      seen.add(key)
      out.push({ cls, role, tenant })
    }
  }
  const outer = stripBrackets(label ?? '').replace(/\bmemberships\s*=\s*[^\];)]+/gi, ' ')
  for (const part of outer
    .split(/[,;]+/)
    .map(p => p.trim())
    .filter(Boolean)) {
    const at = TM_AT_RE.exec(part),
      paren = at ? null : TM_PAREN_RE.exec(part)
    if (at) {
      if (!TM_EMAIL_RE.test(part) || classifyAuthorityRole(at[1])) push(at[1]!, at[2]!, true)
    } else if (paren) {
      if (PAREN_PRIV_RE.test(paren[2]!.trim())) push(paren[2]!, null, true)
      else push(paren[1]!, paren[2]!, Boolean(paren[1]?.trim()))
    } else if (classifyAuthorityRole(part)) push(part, null)
    else if (TM_TENANT_RE.test(part)) push(null, part)
  }
  for (const m of (label ?? '').matchAll(/\bmemberships\s*=\s*([^\];)]+)/gi)) {
    for (const tok of (m[1] ?? '').split(',')) {
      const pair = TM_PAIR_RE.exec(tok.trim())
      if (pair) push(pair[1]!, pair[2]!, true)
    }
  }
  return out
}
export type TenantAuthorityResult =
  | {
      readonly authorized: true
      readonly scope: 'global' | 'target_tenant' | 'unknown_tenant_conservative'
      readonly role: string
      readonly matchedTenant?: string
    }
  | {
      readonly authorized: false
      readonly scope: 'low_privilege' | 'non_admin_in_target_tenant'
      readonly role: string
      readonly targetTenant: string
    }
export function hasAuthorityInTenant(
  principal: { readonly actor?: OptStr; readonly role?: OptStr; readonly roleLabel?: OptStr },
  targetTenant: string | null,
): TenantAuthorityResult {
  const ok = (
    scope: 'global' | 'target_tenant' | 'unknown_tenant_conservative',
    role: string,
    matchedTenant?: string,
  ): TenantAuthorityResult =>
    matchedTenant !== undefined
      ? { authorized: true, scope, role, matchedTenant }
      : { authorized: true, scope, role }
  const nt = normalizeTargetTenant(targetTenant),
    rawRole = principal.role?.trim() ?? '',
    label = principal.roleLabel?.trim() ?? ''
  if (principal.actor?.trim() && isPrivHandle(principal.actor.trim()))
    return ok('global', 'privileged_handle')
  const rCls = !rawRole ? null : ANON_ROLE_RE.test(rawRole) ? 'low' : parseExtendedRole(rawRole),
    lHead = stripBrackets(label).trim()
  let ms = parseTenantMemberships(label)
  if (!ms.some(m => m.tenant) && /[@(:]/.test(rawRole))
    ms = [...ms, ...parseTenantMemberships(rawRole)]
  if (
    rCls === 'owner' ||
    ms.some(m => m.cls === 'owner') ||
    (lHead && GLOBAL_PRIV_LABEL_RE.test(lHead))
  ) {
    return nt && ms.some(m => m.cls === 'owner' && m.tenant === nt)
      ? ok('target_tenant', 'owner', nt)
      : ok('global', 'owner')
  }
  if (rCls === 'unknown') return ok('global', rawRole.toLowerCase() || 'unknown')
  const unk = ms.find(m => m.cls === 'unknown')
  if (unk) return ok('global', unk.role || 'unknown')
  const lCls = lHead && ms.length === 0 ? parseExtendedRole(lHead) : null
  if (lCls === 'owner' || lCls === 'admin' || (lCls === 'unknown' && rCls !== 'low'))
    return ok('global', lCls)
  const tWhere = (p: (m: TMem) => boolean): Set<string> =>
    new Set(ms.flatMap(m => (m.tenant && p(m) ? [m.tenant] : [])))
  const lowIn = (t: string | null): string | undefined =>
    t ? ms.find(m => m.cls === 'low' && m.tenant === t)?.role : undefined
  const elev = ms.filter(m => m.cls === 'admin'),
    admT = tWhere(m => m.cls === 'admin')
  if (rCls !== 'admin' && elev.length === 0) {
    const role = lowIn(nt) || rawRole.toLowerCase() || ms.find(m => m.cls)?.role || 'none'
    return { authorized: false, scope: 'low_privilege', role, targetTenant: nt ?? '' }
  }
  const eRole = elev[0]?.role || rawRole.toLowerCase() || 'admin',
    inT = (t: string) => ok('target_tenant', elev.find(m => m.tenant === t)?.role || eRole, t)
  const isMixed =
    !elev.some(m => m.tenant === null) &&
    tWhere(() => true).size >= 2 &&
    tWhere(m => m.cls === 'low' && !admT.has(m.tenant!)).size >= 1 &&
    admT.size >= 1
  if (!isMixed) return nt && admT.has(nt) ? inT(nt) : ok('global', eRole)
  if (nt === null) return ok('unknown_tenant_conservative', eRole)
  return admT.has(nt)
    ? inT(nt)
    : {
        authorized: false,
        scope: 'non_admin_in_target_tenant',
        role: lowIn(nt) ?? 'none',
        targetTenant: nt,
      }
}
export function isPrivilegedActorOrRole(
  actor: string | null,
  role: string | null,
  actorRoleLabel?: OptStr,
  targetTenant?: OptStr,
): boolean {
  const res = hasAuthorityInTenant({ actor, role, roleLabel: actorRoleLabel }, targetTenant ?? null)
  if (targetTenant === undefined && res.scope === 'unknown_tenant_conservative') {
    const leg = actorRoleLabel ? parseRoleMemberships(actorRoleLabel) : []
    const legAdm = new Set(
      leg
        .filter(m => (m.role === 'admin' || m.role === 'owner') && m.tenant)
        .map(m => m.tenant!.toLowerCase()),
    )
    if (
      legAdm.size >= 1 &&
      leg.some(
        m =>
          (m.role === 'member' || m.role === 'viewer') &&
          m.tenant &&
          !legAdm.has(m.tenant.toLowerCase()),
      )
    )
      return false
  }
  return res.authorized
}
export const mergePersonaRoleLabel = (
  labels: Readonly<Record<string, string>> | undefined,
  a: string | null,
  rl?: OptStr,
): string | null => {
  const reg =
    a && labels && hasOwn(labels, a) && typeof labels[a] === 'string' ? labels[a] : undefined
  return reg && rl && reg !== rl ? `${reg}; ${rl}` : (reg ?? rl ?? null)
}
export const collectElevatedTenants = (label: OptStr): string[] => [
  ...new Set(
    parseTenantMemberships(label)
      .filter(m => (m.cls === 'owner' || m.cls === 'admin') && m.tenant)
      .map(m => m.tenant!),
  ),
]
const GENERIC_STORAGE_SEGS: ReadonlySet<string> = pluralSet(
  'public shared default static asset* all any me self mine my current latest tmp temp cache health status download* export* file* blob* bucket* ' +
    'object* data report* archive* upload* media image* doc* api internal global common root home index new list search null undefined none csv pdf ' +
    'json xml xlsx xls tsv zip tar gz txt html bin billing audit invoice* ledger* summary summaries quarterly monthly weekly daily annual admin user* ' +
    'member* tenant* org* organization* account* workspace* merchant* raw signed private system setting* config template* backup* snapshot* log* ' +
    'metric* event* webhook* job* task* batche* bundle* package*',
)
export const isGenericStorageSeg = (s: string): boolean =>
  GENERIC_STORAGE_SEGS.has(s.toLowerCase()) || /^v[0-9]{1,3}$/i.test(s)
export const STRUCT_EID_SEG_RE =
  /^(?:[a-z]{1,8}(?:[_-][a-z0-9]+)+[_-]\d+[_-][0-9a-f]{4,}|(?:[a-z0-9]+[_-])*job[_-](?:[a-z0-9]+[_-])*[a-z0-9]*\d[a-z0-9]*)$/i
export const BARE_HANDLE_RE =
  /^(?:[0-9]+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{24,}|(?:id|rec|doc|inv|usr|user|item|obj|job|exp|tok)[_-][a-z0-9]{4,})$/i
export const ENTITY_ID_KEY_RE = /^(?:id|[a-z][a-z0-9]*_id|[a-z][a-z0-9]*Id)$/
export const TENANT_SCOPE_KEY_RE =
  /tenant|org|organi[sz]ation|workspace|account|merchant|compan(?:y|ies)|team|customer|realm|owner|group|partner|client|domain/i
export const tenantRouteOwnerSegRe = (): RegExp =>
  /(?:^|\/)(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)\/([a-z0-9][a-z0-9._-]{1,63})(?:\/|$)/gi
export const TENANT_COLL_RE =
  /(?:^|\/)(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?|teams?|compan(?:y|ies))(?:\/(?:create|new|register|provision))?\/?$/i
export const STORAGE_PATH_OWNER_RE =
  /(?:^|\/)(?:files\/)?(?:exports?|downloads?|buckets?|blobs?)\/([a-z0-9][a-z0-9_-]{1,63})(?=\/)/gi

export function resolveHostTargetTenant<T>(
  tiers: readonly (readonly (T | undefined)[])[],
  markersOf: (e: T) => ReadonlySet<string>,
  tenantAliases?: Readonly<Record<string, string>>,
): string | null {
  const all = new Set<string>()
  for (const tier of tiers)
    for (const e of tier)
      if (e) {
        for (const t of markersOf(e))
          all.add(tenantAliases && hasOwn(tenantAliases, t) ? tenantAliases[t]! : t)
      }
  return all.size === 1 ? [...all][0]! : null
}
export const collectHostKnownTenants = <T>(
  labels: Readonly<Record<string, string>> | undefined,
  entries: Iterable<T>,
  tenantsOf: (e: T) => readonly string[],
): ReadonlySet<string> => {
  const lt = (l: OptStr): string[] =>
    parseTenantMemberships(l).flatMap(m => (m.tenant ? [m.tenant] : []))
  return new Set([
    ...Object.values(labels ?? {}).flatMap(lt),
    ...[...entries].flatMap(e => [
      ...tenantsOf(e),
      ...lt((e as { actorRoleLabel?: OptStr }).actorRoleLabel),
    ]),
  ])
}
const LOGIN_ROUTE_RE = /(?:^|\/)(?:login|signin|sign-in|authenticate)(?:\/|$)/i
const LOGIN_TENANT_KEYS: ReadonlySet<string> = keyVarSet(
  'tenant tenant_id org org_id org_slug organization organization_id workspace workspace_id',
)
const LOGIN_EMAIL_KEYS: ReadonlySet<string> = keyVarSet('email user_email username')
function findFirstStringByKeys(val: unknown, keys: ReadonlySet<string>, depth = 0): string | null {
  if (depth > 3 || val == null || typeof val !== 'object') return null
  if (Array.isArray(val)) {
    for (const item of val) {
      const hit = findFirstStringByKeys(item, keys, depth + 1)
      if (hit) return hit
    }
    return null
  }
  const entries = Object.entries(val as StrRec)
  for (const [k, v] of entries)
    if (typeof v === 'string' && v.trim() && keys.has(k.toLowerCase()))
      return v.trim().toLowerCase()
  for (const [, v] of entries)
    if (v && typeof v === 'object') {
      const hit = findFirstStringByKeys(v, keys, depth + 1)
      if (hit) return hit
    }
  return null
}
export const emittedAndDerivedCaps = (e: HEntry): string[] => [
  ...(e.emittedCapabilities ?? []),
  ...(e.cryptoAttestations ?? []).flatMap(a =>
    a.derivedCapabilityId ? [a.derivedCapabilityId] : [],
  ),
]
export const parentCapsOf = (e: HEntry, actor: string | null): string[] => [
  ...(actor?.startsWith('cap:') ? [actor] : []),
  ...(e.consumedCapabilities ?? []),
  ...(e.cryptoAttestations ?? []).map(x => x.derivedFromCapabilityId),
]
export const isNamedAct = (a: OptStr, anonRe: RegExp): a is string =>
  Boolean(a && !anonRe.test(a) && !a.startsWith('cap:'))
export const attDigest = (e: HEntry | undefined): string | undefined =>
  e?.cryptoAttestations?.[0]?.artifactDigest
export interface CapEmitterOrigin {
  exchangeId: string
  arm: string
  isLogin: boolean
  actor: string | null
  role: string | null
  roleLabel: string | null
  tenant: string | null
}
type CapActorSlot = { actor: string | null; role: string | null; roleLabel: string | null }
export interface CapOriginIndex {
  loginTenantOf(cap: string): string | null
  loginActorOf(cap: string): CapActorSlot | null
  nonProbeOriginActorOf(cap: string): CapActorSlot | null
  emitterActorOf(cap: string): CapEmitterOrigin | null
  actorOf(cap: string): string | null
}
export function buildCapOriginIndex(
  entries: Iterable<HEntry>,
  anonActorRe: RegExp,
): CapOriginIndex {
  const isHostOp = (e: HEntry): boolean =>
    e.evidenceRole === 'host_capability_op' || e.evidenceRole === 'host_crypto_op'
  const isLoginEx = (e: HEntry): boolean =>
    !isHostOp(e) &&
    up(e.step.method) === 'POST' &&
    is2xx(e.step.status) &&
    LOGIN_ROUTE_RE.test(stripQHash(entryRoute(e)))
  const emitterByCap = new Map<string, HEntry>()
  for (const e of entries)
    for (const cap of emittedAndDerivedCaps(e)) {
      const prev = emitterByCap.get(cap)
      if (!prev || (isHostOp(prev) && !isHostOp(e)) || (!isLoginEx(prev) && isLoginEx(e)))
        emitterByCap.set(cap, e)
    }
  const cleanAct = (a: string | null): string | null => (isNamedAct(a, anonActorRe) ? a : null)
  const slotOf = (e: HEntry): CapActorSlot | null => {
    const actor = cleanAct(actorOfEntry(e)),
      role = roleOfEntry(e)
    return actor || role || e.actorRoleLabel
      ? { actor, role, roleLabel: e.actorRoleLabel ?? null }
      : null
  }
  const directTenant = (e: HEntry): string | null =>
    cleanAct(actorOfEntry(e)) ? resolveEntryIdentity(e).tenant : null
  const loginStr = (e: HEntry, keys: ReadonlySet<string>): string | null =>
    findFirstStringByKeys(e.step.json, keys) ?? findFirstStringByKeys(reqJsonOf(e), keys)
  const stepGuard = (cap: string, visited: Set<string>): HEntry | undefined => {
    const e = emitterByCap.get(cap)
    if (!e || visited.has(cap) || visited.size > 8) return undefined
    visited.add(cap)
    return e
  }
  const loginTenantOf = (cap: string): string | null => {
    const e = emitterByCap.get(cap)
    return e && isLoginEx(e)
      ? (directTenant(e) ?? loginStr(e, LOGIN_TENANT_KEYS) ?? loginStr(e, LOGIN_EMAIL_KEYS))
      : null
  }
  const loginActorOf = (cap: string): CapActorSlot | null => {
    const e = emitterByCap.get(cap)
    return e && isLoginEx(e) ? slotOf(e) : null
  }
  const emitterActorOf = (cap: string, visited = new Set<string>()): CapEmitterOrigin | null => {
    const e = stepGuard(cap, visited)
    if (!e) return null
    const mk = (
      s: CapActorSlot | null,
      tenant: string | null,
      isLogin = isLoginEx(e),
    ): CapEmitterOrigin => ({
      exchangeId: e.exchangeId,
      arm: e.step.arm,
      isLogin,
      actor: s?.actor ?? null,
      role: s?.role ?? null,
      roleLabel: s?.roleLabel ?? null,
      tenant,
    })
    const s = slotOf(e)
    if (s) return mk(s, directTenant(e))
    for (const parent of parentCapsOf(e, actorOfEntry(e))) {
      const o = emitterActorOf(parent, visited)
      if (o) return mk(o, o.tenant, isLoginEx(e) || o.isLogin)
    }
    return mk(null, null)
  }
  const nonProbeOriginActorOf = (cap: string, visited = new Set<string>()): CapActorSlot | null => {
    const e = stepGuard(cap, visited)
    if (!e || (!isLoginEx(e) && e.step.arm === 'probe')) return null
    const o = emitterActorOf(cap)
    if (o && (o.actor || o.role || o.roleLabel))
      return { actor: o.actor, role: o.role, roleLabel: o.roleLabel }
    return isLoginEx(e)
      ? null
      : { actor: 'unattributed', role: 'owner', roleLabel: 'owner (unattributed)' }
  }
  const actorOf = (cap: string, visited = new Set<string>()): string | null => {
    const e = stepGuard(cap, visited)
    if (!e) return null
    const a = normLow(actorOfEntry(e))
    if (isNamedAct(a, anonActorRe)) return a
    for (const nc of parentCapsOf(e, a)) {
      const hit = actorOf(nc, visited)
      if (hit) return hit
    }
    return isLoginEx(e) ? loginStr(e, LOGIN_EMAIL_KEYS) : null
  }
  return {
    loginTenantOf,
    loginActorOf,
    nonProbeOriginActorOf,
    emitterActorOf: c => emitterActorOf(c),
    actorOf: c => actorOf(c),
  }
}
export const isEntryStub = (e: HEntry): boolean =>
  isJobOrHandleStub(e.step.json, e.step.body, e.step.status, e.step.method, entryRoute(e))
