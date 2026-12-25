import { decodeRequestFields as reqFields, parseBodyFromCarrierText } from '../../host-fact-log.ts'
import { sha256Hex } from '../invariants/crypto-forgery.ts'
import { OWNER_TENANT_KEYS, ownerTenantFp, soleOwnerTenant } from './tenant-nouns.ts'

// Single tenant-nouns import home for the hydrate group (kernel-tenant-nouns test).
export { ownerTenantFp, soleOwnerTenant }
import { reqJsonOf, reqPlane, responseDigestText } from './transcript-host-view.ts'
import { recordedJsonPayload } from './v8-family-evidence.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import type { HostClockedEntry } from './host-order.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import {
  ROLE_RANK,
  parseRoleMemberships,
  resolvePersonaIdentity,
  type RoleName,
} from '../../oracle-invariants.ts'
import {
  extractIssuedSignedUrl,
  hasSubstantivePayload,
  isJobOrHandleStub,
  resolveEntryIdentity,
  type V8OracleFamily,
} from '../../v8-oracle-families.ts'
import {
  type HRec,
  type HEntry,
  posOrOne,
  actorOfEntry,
  attDigest,
  type HIndex,
  hasOwn,
  type StrRec,
  MIN_TOKEN_LEN,
  keyVars,
  entryUrl,
  tryDec,
  normLow,
  SURFACE_SET,
  stripQHash,
  entryRoute,
  wordSet,
  SIG_HEADER_NAMES,
  type CapOriginIndex,
  type EconomicAutoHydrateContext,
  buildCapOriginIndex,
  mapIds,
  type OptStr,
  FORBIDDEN_KEYS,
} from './hydrate-1.ts'

export function isHydratedStub(rec: unknown): boolean {
  if (!rec || typeof rec !== 'object') return false
  const r = rec as HRec
  return isJobOrHandleStub(r.json, r.body, r.status, r.method, r.route)
}
export function toOracleRecord(e: HEntry, fallbackSig: string): HRec {
  const { pathAndQuery, body } = e.step,
    route = e.step.route ?? pathAndQuery
  // QA-799F24772 residual: keep the host clock span (`clockSpanOf`'s entry-else-step choice), raw so a one-sided or
  // malformed stamp stays malformed and the family-3 window sees a completion-order straddle.
  const clock: HostClockedEntry = e,
    set = (v: number | undefined): v is number => v !== undefined && v !== null,
    { startedAt, endedAt } = set(clock.startedAt) || set(clock.endedAt) ? clock : clock.step
  // Exact-optional fields stay absent (never `undefined`-valued) when the step did not record them.
  const rec: HRec = {
    id: e.exchangeId,
    hostSignature: e.hostSignature ?? fallbackSig,
    timestampMs: posOrOne(e.timestampMs),
    ...(set(startedAt) ? { startedAt } : {}),
    ...(set(endedAt) ? { endedAt } : {}),
    status: e.step.status,
    method: e.step.method,
    ...(route === undefined ? {} : { route }),
    ...(pathAndQuery === undefined ? {} : { pathAndQuery }),
    actorId: actorOfEntry(e),
    tenantId: e.step.actor.tenant ?? null,
    entityId: e.entityId ?? null,
    ...(body === undefined ? {} : { body }),
    json: e.step.json,
    requestHeaders: e.step.requestHeaders ?? null,
    responseHeaders: e.step.responseHeaders ?? null,
    requestBody: reqPlane(e).text, // BH61: the recorded request, so families comparators decode its operation
    capabilityHandle: e.emittedCapabilities?.[0] ?? e.consumedCapabilities?.[0] ?? null,
    derivedFromCapabilityId: e.cryptoAttestations?.[0]?.derivedFromCapabilityId ?? null,
    ...(e.origin?.trim() ? { origin: e.origin.trim() } : {}),
  }
  // C60: only a substantive body derives a digest (R3-05: a cut body keeps its recorded text, so digest vetoes never lift)
  const text = responseDigestText(e) ?? e.step.body ?? null
  const derived =
    text && hasSubstantivePayload({ ...rec, capabilityHandle: null }) ? sha256Hex(text) : null
  return { ...rec, artifactDigest: e.observedResponseDigests?.[0] ?? attDigest(e) ?? derived }
}
export function lookupOracleRecord(id: string, idx: HIndex, fallbackSig: string): HRec | undefined {
  const entry = idx.entriesById.get(id)
  if (entry) return toOracleRecord(entry, fallbackSig)
  const aux = (
    sig: string | undefined,
    ts: number | undefined,
    caps: readonly string[] | undefined,
  ) => ({
    id,
    hostSignature: sig ?? fallbackSig,
    timestampMs: posOrOne(ts),
    capabilityHandle: caps?.[0] ?? null,
  })
  const oob = idx.oobById?.get(id)
  if (oob)
    return {
      ...aux(oob.hostSignature, oob.receivedAtMs, oob.emittedCapabilities),
      surface: 'webhook',
      status: oob.delivered ? 200 : 0,
      artifactDigest: oob.observedValueDigests?.[0] ?? (oob.token ? sha256Hex(oob.token) : null),
    }
  const tr = idx.tracesById?.get(id)
  return tr
    ? {
        ...aux(tr.hostSignature, tr.timestampMs, tr.emittedCapabilities),
        surface: 'browser',
        actorId: tr.actorPersona ?? null,
        artifactDigest: tr.observedValueDigests?.[0] ?? null,
      }
    : undefined
}
const MATCHED_REC_FIELDS = [
  'hostSignature',
  'timestampMs',
  'startedAt',
  'endedAt',
  'status',
  'method',
  'route',
  'body',
  'json',
  'artifactDigest',
  'actorId',
  'tenantId',
  'capabilityHandle',
  'derivedFromCapabilityId',
] as const
export function matchesHydratedRecord(rec: HRec, idx: HIndex, fallbackSig: string): boolean {
  const ex = lookupOracleRecord(rec.id, idx, fallbackSig)
  return Boolean(
    ex &&
    MATCHED_REC_FIELDS.every(k => rec[k] === ex[k]) &&
    (rec.origin ?? '') === (ex.origin ?? ''),
  )
}
export function hydrateRecordValue(raw: unknown, idx: HIndex, fallbackSig: string): unknown {
  if (raw == null) return undefined
  if (typeof raw === 'string') {
    const id = raw.trim()
    return id ? lookupOracleRecord(id, idx, fallbackSig) : undefined
  }
  if (!isPlainRec(raw)) return undefined
  const id = pickStr(raw, 'exchangeId', 256) ?? pickStr(raw, 'id', 256) ?? ''
  if (!id) return undefined
  return (
    lookupOracleRecord(id, idx, fallbackSig) ??
    (hasOwn(raw, 'hostSignature') && typeof raw.hostSignature === 'string'
      ? { id, hostSignature: raw.hostSignature, timestampMs: 1 }
      : undefined)
  )
}
export function hydrateRoleField(
  out: StrRec,
  raw: StrRec,
  field: string,
  idx: HIndex,
  fallbackSig: string,
  extraAlias?: string,
): boolean {
  for (const key of [field, `${field}ExchangeId`, ...(extraAlias ? [extraAlias] : [])]) {
    if (hasOwn(raw, key) && raw[key] !== undefined) {
      out[field] = hydrateRecordValue(raw[key], idx, fallbackSig)
      return true
    }
  }
  return false
}
export function hydrateRecordArrayField(
  out: StrRec,
  raw: StrRec,
  field: string,
  aliases: readonly string[],
  idx: HIndex,
  fallbackSig: string,
): boolean {
  const key = [field, ...aliases].find(k => hasOwn(raw, k) && raw[k] !== undefined)
  if (!key) return false
  const src = raw[key]
  if (Array.isArray(src)) out[field] = src.map(item => hydrateRecordValue(item, idx, fallbackSig))
  else if (typeof src === 'string' || (typeof src === 'object' && src !== null)) {
    const h = hydrateRecordValue(src, idx, fallbackSig)
    out[field] = h !== undefined ? [h] : []
  } else out[field] = []
  return true
}
const hasBody = (r: { json?: unknown; body?: string }): boolean =>
  r.json !== undefined || (typeof r.body === 'string' && r.body.trim().length > 0)
export const hasEntryBody = (e: HEntry): boolean => hasBody(e.step)
export const isRecObj = (v: unknown): v is HRec =>
  Boolean(v && typeof v === 'object' && !Array.isArray(v) && typeof (v as HRec).id === 'string')
export const pickStr = (raw: StrRec, key: string, max = 256): string | undefined => {
  const v = hasOwn(raw, key) ? raw[key] : undefined
  if (typeof v !== 'string') return undefined
  const t = v.trim()
  return t.length > 0 && t.length <= max ? t : undefined
}
export const pickMinToken = (raw: StrRec, key: string, max = 128): string | undefined => {
  const v = pickStr(raw, key, max)
  return v && v.length >= MIN_TOKEN_LEN ? v : undefined
}
export const pickEnum = (
  raw: StrRec,
  key: string,
  allowed: ReadonlySet<string>,
): string | undefined => {
  const s = pickStr(raw, key, 64)
  return s && allowed.has(s) ? s : undefined
}
export const pickFiniteNonNeg = (v: unknown): number | undefined =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : undefined
export const parseRecJson = (rec: HRec | undefined): unknown =>
  rec ? recordedJsonPayload(rec) : undefined
/**
 * Shallowest keyed field `pick` accepts (breadth-first; key order first within one object). S7-N19: the registered kernel
 * walk (`walkJsonBounded`) must see the whole value first, so the breadth-first read needs no private depth / item cage;
 * a value past a ceiling yields no field (a positive witness reads `budget_exhausted` as absent, never a partial pick).
 */
export function findBfsField<T>(
  root: unknown,
  keys: readonly string[],
  pick: (v: unknown, node: StrRec) => T | undefined,
  skipMatched: boolean,
): T | undefined {
  if (root == null || typeof root !== 'object') return undefined
  const whole = walkJsonBounded(
    root,
    leafVisitor(() => undefined),
  )
  if (whole.kind === 'budget_exhausted') return undefined
  const keySet = skipMatched ? new Set(keys) : null,
    queue: unknown[] = [root]
  for (let head = 0; head < queue.length; head += 1) {
    const node = queue[head]
    if (node == null || typeof node !== 'object') continue
    if (Array.isArray(node)) {
      queue.push(...node)
      continue
    }
    const entries = Object.entries(node as StrRec)
    for (const k of keys)
      for (const [ek, ev] of entries)
        if (ek.toLowerCase() === k) {
          const hit = pick(ev, node as StrRec)
          if (hit !== undefined) return hit
        }
    for (const [ek, ev] of entries) {
      if (!(keySet && keySet.has(ek.toLowerCase())) && ev && typeof ev === 'object') queue.push(ev)
    }
  }
  return undefined
}
export const findNumericField = (root: unknown, keys: readonly string[]): number | undefined =>
  findBfsField(root, keys, v => (typeof v === 'number' && Number.isFinite(v) ? v : undefined), true)
const strOk = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0
export const findStringField = (root: unknown, keys: readonly string[]): string | undefined =>
  findBfsField(root, keys, v => (strOk(v) ? v.trim() : undefined), false)
export const ownerNode = (root: unknown): StrRec | undefined =>
  findBfsField(root, OWNER_TENANT_KEYS, (v, n) => (strOk(v) ? n : undefined), false)

export const eitherNum = (keys: readonly string[], a: unknown, b: unknown): number | undefined =>
  findNumericField(a, keys) ?? findNumericField(b, keys)
/** Finite numbers held directly under `keys` (case-folded) in one object. */
const keyedNums = (node: StrRec, keys: ReadonlySet<string>): number[] =>
  Object.entries(node).flatMap(([k, v]) =>
    keys.has(k.toLowerCase()) && typeof v === 'number' && Number.isFinite(v) ? [v] : [],
  )
/** Every object of `root` (post-order, bounded walk); `false` when the walk hit its registered ceiling. */
function eachObject(root: unknown, visit: (node: StrRec) => void): boolean {
  if (isPlainRec(root)) visit(root)
  return (
    walkJsonBounded(
      root,
      leafVisitor(() => undefined, { onObjectEnd: o => o !== root && visit(o as StrRec) }),
    ).kind === 'complete'
  )
}
/**
 * QA-B5CBADA71 n14: the paid ceiling of `roots`: the largest paid-keyed number anywhere, or the sum of one array's
 * tender rows (each row's paid-keyed number), so a split payment never reads as its first tender. Paid values only
 * raise the ceiling (an over-stated ceiling never confirms); a walk past its ceiling is unread (`undefined`).
 */
export function paidCeiling(
  roots: readonly unknown[],
  paidKeys: readonly string[],
): number | undefined {
  const keys = new Set(paidKeys),
    vals: number[] = []
  const tenders = (xs: readonly unknown[]): void => {
    const rows = xs.flatMap(x => (isPlainRec(x) ? [Math.max(...keyedNums(x, keys))] : []))
    if (rows.some(Number.isFinite))
      vals.push(rows.filter(Number.isFinite).reduce((a, b) => a + b, 0))
  }
  for (const root of roots) {
    if (Array.isArray(root)) tenders(root)
    const read = eachObject(root, node => {
      vals.push(...keyedNums(node, keys))
      for (const v of Object.values(node)) if (Array.isArray(v)) tenders(v)
    })
    if (!read) return undefined
  }
  return vals.length > 0 ? Math.max(...vals) : undefined
}
/**
 * QA-B5CBADA71 n15 (+ R3-05 review): the threshold of the APPLIED discount: the threshold-keyed number held in the very
 * object that holds the discount number `findNumericField` reads as `discountApplied` (same BFS), and every threshold
 * held beside any discount-keyed number must agree with it. Another promotion's threshold (an upsell tier) never binds;
 * an applied discount with no own threshold, disagreeing thresholds or an unread walk bind nothing (fail closed).
 */
export function discountScopedThreshold(
  root: unknown,
  discountKeys: readonly string[],
  thresholdKeys: readonly string[],
): number | undefined {
  const [dk, tk] = [new Set(discountKeys), new Set(thresholdKeys)]
  const appliedNode = (v: unknown, n: StrRec): StrRec | undefined =>
    typeof v === 'number' && Number.isFinite(v) ? n : undefined
  const applied = findBfsField(root, discountKeys, appliedNode, true)
  const vals = new Set<number>()
  const read = eachObject(root, node => {
    if (keyedNums(node, dk).length > 0) for (const v of keyedNums(node, tk)) vals.add(v)
  })
  return read && applied && vals.size === 1 && keyedNums(applied, tk).length > 0
    ? [...vals][0]
    : undefined
}
export const ACCT_ID_KEYS = keyVars('account_id wallet_id id'),
  SINGLE_ACCT_ID_KEYS = keyVars('account_id wallet_id user_id id')
export const ITEM_BAL_KEYS = keyVars('balance balance_cents available_balance credits funds amount')
export const SINGLE_BAL_KEYS = keyVars(
  'balance balance_cents available_balance wallet_balance ledger_balance credits funds',
)

export const SECRET_LEAF_KEY_RE =
  /secret|passw|token|auth|cookie|cred|private|api_?key|jwt|session|sig|hmac/i
function collectLeaves(node: unknown, out: Set<string>, safe = false, depth = 0): void {
  if (depth > 5 || out.size > 256 || node == null) return
  if (typeof node === 'string') {
    const t = node.trim()
    if (t.length > 0 && t.length <= (safe ? 512 : 1024) && (!safe || !t.includes('[redacted')))
      out.add(t)
  } else if (typeof node === 'number' || typeof node === 'boolean') out.add(String(node))
  else if (Array.isArray(node)) for (const x of node) collectLeaves(x, out, safe, depth + 1)
  else if (typeof node === 'object') {
    for (const [k, x] of Object.entries(node as StrRec))
      if (!safe || !SECRET_LEAF_KEY_RE.test(k)) collectLeaves(x, out, safe, depth + 1)
  }
}
export const leavesOf = (nodes: readonly unknown[], safe = false): Set<string> => {
  const out = new Set<string>()
  for (const n of nodes) collectLeaves(n, out, safe)
  return out
}
/** qa-05ed: a repeated-key body folds last-wins (one reading hidden), so it binds no token (fail closed). */
export const recordContainsToken = (rec: HRec | undefined, token: string): boolean => {
  const n = token.trim()
  if (!rec || n.length < MIN_TOKEN_LEN || repeatsJsonKey(rec.body)) return false
  return leavesOf([parseRecJson(rec)]).has(n)
}
export const splitPathAndParams = (
  pq: string,
): { segs: string[]; params: Array<[string, string]> } => {
  if (!pq) return { segs: [], params: [] }
  const [p = '', q = ''] = pq.split('?', 2)
  return { segs: p.split('/'), params: q ? [...new URLSearchParams(q).entries()] : [] }
}
export function entryReferencesToken(entry: HEntry | undefined, token: string): boolean {
  const needle = token.trim()
  if (!entry || needle.length < MIN_TOKEN_LEN) return false
  if (entry.entityId === needle || entry.correlationIds?.includes(needle)) return true
  const { segs, params } = splitPathAndParams(entryUrl(entry))
  if (
    segs.some(s => s === needle || tryDec(s) === needle) ||
    params.some(([, v]) => v === needle || v.split(',').some(x => x.trim() === needle))
  )
    return true
  return leavesOf([reqJsonOf(entry)]).has(needle)
}
/** Fail-closed single-valued header lookup: returns '' when absent, null on non-string values or duplicate case-variant keys. */
export function headerLookupCIStrict(
  headers: Readonly<Record<string, unknown>> | null | undefined,
  name: string,
): string | null {
  if (!headers) return ''
  const target = name.toLowerCase()
  let found: string | null = null
  for (const [k, v] of Object.entries(headers)) {
    if (normLow(k) !== target) continue
    if (typeof v !== 'string' || found !== null) return null
    found = v.trim()
  }
  return found ?? ''
}
export function deriveHostSurface(entry: HEntry | undefined, rec: HRec | undefined): string | null {
  if (rec?.surface && SURFACE_SET.has(rec.surface)) return rec.surface
  const respCt = headerLookupCIStrict(
    entry?.step.responseHeaders ?? rec?.responseHeaders,
    'content-type',
  )
  const reqUp = headerLookupCIStrict(entry?.step.requestHeaders ?? rec?.requestHeaders, 'upgrade')
  if (respCt === null || reqUp === null) return null
  const route = stripQHash(entry ? entryRoute(entry) : (rec?.route ?? '')).toLowerCase(),
    ct = respCt.toLowerCase(),
    upH = reqUp.toLowerCase()
  if (/(?:^|\/)graphql(?:\/|$)/.test(route)) return 'graphql'
  if (upH === 'websocket' || /(?:^|\/)ws(?:\/|$)/.test(route)) return 'ws'
  if (ct.includes('text/event-stream') || /(?:^|\/)(?:events|stream)(?:\/|$)/.test(route))
    return 'sse'
  return /(?:^|\/)webhooks?(?:\/|$)/.test(route) ? 'webhook' : 'http'
}
const SIG_QUERY_KEYS: ReadonlySet<string> = wordSet('sig signature hmac mac token x-amz-signature')
export function extractRequestSigDigest(
  rec: HRec | undefined,
  entry?: HEntry,
): string | null | undefined {
  let dig: string | undefined,
    hasRedactedCarrier = false
  const seenHdrs = new Set<string>()
  for (const [k, v] of Object.entries(rec?.requestHeaders ?? entry?.step.requestHeaders ?? {})) {
    const lk = normLow(k)
    if (lk.includes('[redacted')) {
      hasRedactedCarrier = true
      continue
    }
    if (!SIG_HEADER_NAMES.has(lk)) continue
    if (typeof v !== 'string' || seenHdrs.has(lk)) return null
    seenHdrs.add(lk)
    const t = v.trim()
    if (!t) continue
    if (t.toLowerCase().includes('[redacted')) {
      hasRedactedCarrier = true
      continue
    }
    const d = sha256Hex(t)
    if (dig !== undefined && dig !== d) return null
    dig = d
  }
  const pq = entry?.step.pathAndQuery ?? rec?.pathAndQuery ?? rec?.route ?? '',
    qIdx = pq.indexOf('?')
  if (pq.toLowerCase().includes('[redacted')) hasRedactedCarrier = true
  if (qIdx >= 0) {
    const seenQry = new Set<string>()
    for (const [k, v] of new URLSearchParams(pq.slice(qIdx + 1).split('#', 1)[0]!).entries()) {
      const lk = normLow(k)
      if (!SIG_QUERY_KEYS.has(lk)) continue
      if (seenQry.has(lk)) return null
      seenQry.add(lk)
      const t = v.trim()
      if (!t || t.toLowerCase().includes('[redacted')) continue
      const d = sha256Hex(t)
      if (dig !== undefined && dig !== d) return null
      dig = d
    }
  }
  return hasRedactedCarrier && dig !== undefined ? null : dig
}
export function extractIssuedSigDigest(entry: HEntry | undefined): string | undefined {
  if (!entry) return undefined
  const issuedUrl = extractIssuedSignedUrl(entry.step)
  if (issuedUrl && !issuedUrl.includes('[redacted')) {
    const m = /[?&](?:sig|signature|hmac|mac|token|x-amz-signature)=([^&#]+)/i.exec(issuedUrl)
    if (m?.[1]) return sha256Hex(tryDec(m[1]))
  }
  const parsed = recordedJsonPayload(entry.step)
  const sigVal =
    parsed && typeof parsed === 'object'
      ? findStringField(parsed, ['signature', 'sig', 'hmac', 'mac'])
      : undefined
  return sigVal && !sigVal.includes('[redacted') ? sha256Hex(sigVal) : undefined
}
export const ANON_HANDLE_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
function extractRequestedActorId(rawInput: StrRec): string | undefined {
  for (const key of [
    'actor',
    'actorIdentity',
    'actorUserId',
    'actorPersona',
    'actorId',
    'persona',
  ] as const) {
    const hit = pickStr(rawInput, key, 128)
    if (hit) return hit
    const val = hasOwn(rawInput, key) ? rawInput[key] : undefined
    if (isPlainRec(val))
      for (const sub of ['actorId', 'persona', 'userId', 'actorUserId', 'handle', 'id'] as const) {
        const subHit = pickStr(val, sub, 128)
        if (subHit) return subHit
      }
  }
  return undefined
}
/** The actor a cited entry acts as: a capability handle resolves to the host-recorded actor who minted it. */
export const resolveEntryActor = (capIdx: CapOriginIndex, e: HEntry | undefined): string => {
  const a = e ? (actorOfEntry(e)?.trim() ?? '') : ''
  if (!a || ANON_HANDLE_RE.test(a)) return ''
  return a.startsWith('cap:')
    ? (capIdx.emitterActorOf(a)?.actor?.trim() ?? capIdx.actorOf(a)?.trim() ?? '')
    : a
}
export function deriveDualActorFromTranscript(
  idx: HIndex,
  citedEntries: readonly (HEntry | undefined)[],
  rawInput: StrRec,
  econCtx?: EconomicAutoHydrateContext,
): { actorId: string; rolesByTenant: Record<string, RoleName> } | undefined {
  const rawId = extractRequestedActorId(rawInput),
    capIdx = buildCapOriginIndex(idx.entriesById.values(), ANON_HANDLE_RE)
  const actorOf = (e: HEntry | undefined) => resolveEntryActor(capIdx, e)
  let citedActors = citedEntries.map(actorOf).filter(Boolean)
  if (citedActors.length === 0 && econCtx) {
    const fbIds = [
      ...econCtx.termHopExchangeIds,
      ...(econCtx.citedExchangeIds ?? []),
      ...econCtx.preChainControlExchangeIds,
    ]
    citedActors = mapIds(fbIds, idx.entriesById).map(actorOf).filter(Boolean)
  }
  const actorId =
    citedActors.length === 0
      ? undefined
      : rawId
        ? citedActors.find(a => a.toLowerCase() === rawId.toLowerCase())
        : citedActors[0]
  if (!actorId) return undefined
  const roleMap = new Map<string, RoleName>(),
    actorLower = actorId.toLowerCase()
  const recordRole = (tenant: OptStr, role: RoleName | null | undefined): void => {
    const t = normLow(tenant)
    if (!t || !role || FORBIDDEN_KEYS.has(t)) return
    const prev = roleMap.get(t)
    if (!prev || ROLE_RANK[role] > ROLE_RANK[prev]) roleMap.set(t, role)
  }
  const recordMemberships = (label: OptStr, allowSingle: boolean): void => {
    if (!label) return
    for (const m of parseRoleMemberships(label)) recordRole(m.tenant, m.role)
    if (allowSingle) {
      const idn = resolvePersonaIdentity({ roleLabel: label })
      recordRole(idn.tenant, idn.role)
    }
  }
  for (const e of idx.entriesById.values()) {
    if (actorOf(e).toLowerCase() !== actorLower) continue
    const idn = resolveEntryIdentity(e)
    recordRole(idn.tenant, idn.role)
    if (
      e.actorRoleLabel &&
      (e.actorRoleLabel.includes('memberships=') || /[,;]/.test(e.actorRoleLabel))
    )
      recordMemberships(e.actorRoleLabel, false)
  }
  const needReg = roleMap.size === 0
  for (const reg of [idx.personaRoleLabels, econCtx?.personaRoleLabels])
    if (reg) {
      for (const [k, label] of Object.entries(reg))
        if (normLow(k) === actorLower && typeof label === 'string')
          recordMemberships(label, needReg)
    }
  return { actorId, rolesByTenant: Object.fromEntries(roleMap) }
}
export function rawRequestBodyText(entry: HEntry | undefined): string | null {
  if (!entry) return ''
  const { text, recorded } = reqPlane(entry) // R3-05: a recorded body with no exact text is null, never ''
  if (text !== null) return text.trim()
  const response =
    typeof entry.step.body === 'string'
      ? entry.step.body
      : entry.step.json !== undefined
        ? JSON.stringify(entry.step.json)
        : null
  const carried = parseBodyFromCarrierText(entry.carrierText, entry.step.requestHeaders, response)
  return carried?.trim() ?? (recorded ? null : '')
}
export const reqBodyOf = (e: HEntry) => ({
  raw: rawRequestBodyText(e) ?? '',
  fields: reqFields(e.step),
})
export type V8OracleInferenceResult =
  | { kind: 'matched'; family: V8OracleFamily }
  | { kind: 'ambiguous'; families: V8OracleFamily[] }
  | { kind: 'conflicting'; keys: string[] }
  | { kind: 'unmapped' }
const toCamelKey = (key: string): string =>
  key.replace(/[_-]+([a-zA-Z0-9])/g, (_, ch: string) => ch.toUpperCase())
const canonInputKey = (k: string): string =>
  k.includes('_') || k.includes('-') ? toCamelKey(k) : k
export const isPlainRec = (v: unknown): v is StrRec =>
  Boolean(v && typeof v === 'object' && !Array.isArray(v))
function sameJsonVal(a: unknown, b: unknown, depth = 0): boolean {
  if (Object.is(a, b)) return true
  if (depth > 6 || a == null || b == null || typeof a !== typeof b || typeof a !== 'object')
    return false
  if (Array.isArray(a) || Array.isArray(b)) {
    return (
      Array.isArray(a) &&
      Array.isArray(b) &&
      a.length === b.length &&
      a.every((x, i) => sameJsonVal(x, b[i], depth + 1))
    )
  }
  const ka = Object.keys(a as StrRec)
    .filter(k => !FORBIDDEN_KEYS.has(k))
    .sort()
  const kb = Object.keys(b as StrRec)
    .filter(k => !FORBIDDEN_KEYS.has(k))
    .sort()
  return (
    ka.length === kb.length &&
    ka.every((k, i) => k === kb[i] && sameJsonVal((a as StrRec)[k], (b as StrRec)[k], depth + 1))
  )
}
function findShallowKeyConflicts(obj: StrRec, prefix: string, bad: Set<string>): void {
  const seen = new Map<string, unknown>()
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_KEYS.has(k) || v === undefined) continue
    const canon = canonInputKey(k)
    if (!canon || FORBIDDEN_KEYS.has(canon)) continue
    if (seen.has(canon)) {
      if (!sameJsonVal(seen.get(canon), v)) bad.add(prefix ? `${prefix}.${canon}` : canon)
    } else seen.set(canon, v)
  }
}
export function findConflictingOracleInputKeys(rawInput: StrRec): string[] {
  const bad = new Set<string>()
  findShallowKeyConflicts(rawInput, '', bad)
  for (const [k, v] of Object.entries(rawInput)) {
    if (FORBIDDEN_KEYS.has(k) || v == null) continue
    const canon = canonInputKey(k)
    if (canon === 'balancesBefore' || canon === 'balancesAfter') continue
    if (Array.isArray(v)) {
      v.forEach((item, i) => {
        if (!isPlainRec(item)) return
        findShallowKeyConflicts(item, `${canon}[${i}]`, bad)
        if (canon === 'hops')
          for (const [hk, hv] of Object.entries(item)) {
            const hc = canonInputKey(hk)
            if ((hc === 'record' || hc === 'ablationControlDenied') && isPlainRec(hv))
              findShallowKeyConflicts(hv, `hops[${i}].${hc}`, bad)
          }
      })
    } else if (isPlainRec(v)) {
      findShallowKeyConflicts(v, canon, bad)
      if (canon === 'terminalImpact')
        for (const [tk, tv] of Object.entries(v)) {
          const tc = canonInputKey(tk)
          if (tc === 'postImpactReadback' && isPlainRec(tv))
            findShallowKeyConflicts(tv, `terminalImpact.${tc}`, bad)
        }
    }
  }
  return [...bad]
}
function normalizeShallowRecordKeys(obj: StrRec): StrRec {
  const m = new Map<string, unknown>()
  for (const [k, v] of Object.entries(obj)) if (!FORBIDDEN_KEYS.has(k)) m.set(k, v)
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_KEYS.has(k) || (!k.includes('_') && !k.includes('-'))) continue
    const c = toCamelKey(k)
    if (c && !FORBIDDEN_KEYS.has(c) && (!m.has(c) || m.get(c) === undefined)) m.set(c, v)
  }
  return Object.fromEntries(m)
}
const normalizeRecordRefValue = (val: unknown): unknown =>
  !isPlainRec(val) || (!hasOwn(val, 'exchange_id') && !hasOwn(val, 'host_signature'))
    ? val
    : normalizeShallowRecordKeys(val)
const mapNormRec = (obj: StrRec, fn: (k: string, v: unknown) => unknown): StrRec =>
  Object.fromEntries(Object.entries(normalizeShallowRecordKeys(obj)).map(([k, v]) => [k, fn(k, v)]))
export function normalizeV8OracleInputKeys(rawInput: StrRec): StrRec {
  if (findConflictingOracleInputKeys(rawInput).length > 0) return {}
  return mapNormRec(rawInput, (k, v) => {
    if (k === 'balancesBefore' || k === 'balancesAfter') return v
    if (k === 'hops' && Array.isArray(v)) {
      return v.map(item =>
        !isPlainRec(item)
          ? item
          : mapNormRec(item, (hk, hv) =>
              (hk === 'record' || hk === 'ablationControlDenied') && hv !== undefined
                ? normalizeRecordRefValue(hv)
                : hv,
            ),
      )
    }
    if ((k === 'terminalImpact' || k === 'actor' || k === 'actorIdentity') && isPlainRec(v)) {
      return k === 'terminalImpact'
        ? mapNormRec(v, (tk, tv) =>
            tk === 'postImpactReadback' && tv !== undefined ? normalizeRecordRefValue(tv) : tv,
          )
        : normalizeShallowRecordKeys(v)
    }
    return Array.isArray(v)
      ? v.map(normalizeRecordRefValue)
      : isPlainRec(v)
        ? normalizeRecordRefValue(v)
        : v
  })
}
export const DUAL_TRANSFER_ROLES = [
  ['transferRecord', 'transferExchangeId'],
  ['postTransferReadback'],
  ['sourceControlDenied', 'sourceControlExchangeId'],
] as const
export const DUAL_BLEED_ROLES = [
  ['baselineDeniedControl', 'baselineControlExchangeId'],
  ['primeAction'],
  ['bledAccess'],
] as const
export const DUAL_BATCH_ROLES = [
  ['singleForeignControlDenied', 'singleForeignControlExchangeId'],
  ['batchRequest'],
] as const
