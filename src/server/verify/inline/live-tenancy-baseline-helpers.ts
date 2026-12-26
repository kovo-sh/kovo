/**
 * Host-side helpers for V10 live tenancy-baseline & intra-tenant RBAC verification (layer `verify`).
 *
 * Strict, pure host-side extraction of `victim_baseline_id` records and sealed host tenancy-canary mint/bind custody.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { defineContract, post } from '../../core/contracts/index.ts'
import { headerCI } from '../../core/http/header-read.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { isRecordIdKey } from '../../kernel/support/tenancy-record-id-keys.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'
import * as secondaryFk from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { PUBLIC_TENANTS } from '../../kernel/support/tenant-identity.ts'
import { snakeKey } from '../../kernel/support/volatile-state-keys.ts'
import { decodeProtocolRequest, decodeProtocolResponse, decodeRequestArgsMeta } from '../../protocol/operation-ir.ts'
import { wireKeyRecord } from '../wire-key-fold.ts'

export { snakeKey }

const SELF_ID_WORD_RE = /^(?:pk|uid|guid|cuid|ulid|nanoid)$/
const BASELINE_ID_RE = /^[A-Za-z0-9_.:-]{8,128}$/

export const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
export const isNamedTenant = (t: string | null | undefined): t is string => {
  const v = norm(t); return v.length > 0 && !PUBLIC_TENANTS.has(v)
}
const { hasPeriodicBody } = secondaryFk

/**
 * Baseline-id admission is the kernel's own gate (`isValidBaselineObjectId`): an opaque high-entropy id or a canonical
 * `>= 15`-digit string snowflake, so the host harvests exactly the ids the kernel will bind (no host-local drift).
 */
export const isValidBaselineId: (token: unknown) => token is string = secondaryFk.isValidBaselineObjectId

export type BaselineIdIneligibility =
  | 'non_string_id_ineligible' | 'numeric_id_ineligible' | 'id_shape_ineligible' | 'generic_id_ineligible'
  | 'low_entropy_id_ineligible'

/** Diagnostic twin of {@link isValidBaselineId}: `null` iff it accepts `token`, else which rule refused it (facts only). */
export function baselineIdIneligibility(token: unknown): BaselineIdIneligibility | null {
  if (isValidBaselineId(token)) return null
  if (typeof token === 'number') return 'numeric_id_ineligible'
  if (typeof token !== 'string') return 'non_string_id_ineligible'
  if (/^\d+$/.test(token.trim())) return 'numeric_id_ineligible'
  if (token.trim() !== token || !BASELINE_ID_RE.test(token)) return 'id_shape_ineligible'
  if (PUBLIC_TENANTS.has(token.toLowerCase())) return 'generic_id_ineligible'
  return 'low_entropy_id_ineligible'
}

/** The ids the kernel's baseline-object gate (`isValidBaselineObjectId`) accepts, stated once for every host pre-check. */
export const KERNEL_BASELINE_ID_SHAPE =
  'a server-generated high-entropy id (an opaque / UUID-style string, or an all-digit snowflake of >= 15 digits)'

/**
 * Facts for an id the kernel's baseline gate refuses: its masked shape (character class + length, never the value) and
 * the refusing rule ({@link baselineIdIneligibility}; an all-digit id short of a snowflake reads `numeric_id_ineligible`).
 */
export function ineligibleBaselineIdFacts(id: string): { readonly shape: string; readonly rule: BaselineIdIneligibility } {
  return {
    shape: /^\d+$/.test(id) ? `digits(${id.length})` : `string(${id.length})`,
    rule: baselineIdIneligibility(id) ?? 'numeric_id_ineligible',
  }
}

/**
 * Hint for an adopt-only read baseline id the kernel's baseline gate refuses (no seed mint was sent): the masked shape,
 * the refusing rule and the anchor `step`, so the next round changes the id source instead of re-sending it. Facts only.
 */
export function adoptedBaselineIneligibleHint(id: string, step: string): string {
  const { shape, rule } = ineligibleBaselineIdFacts(id)
  return (
    `adopted_baseline_id_ineligible: the adopted victim baseline id (${shape}, from ${step}) is ${rule}: ` +
    `the kernel binds a read baseline only to ${KERNEL_BASELINE_ID_SHAPE}, so re-sending this binding settles the ` +
    'same baseline_id_invalid (no probe of this id can confirm). Probe a victim-tenant object id with that shape ' +
    "the owner's 2xx response returned, or kovo.mint('victimCanary') a seed into the owner's create and read it back."
  )
}

/**
 * OOM ceiling on IDs / JSON nodes one baseline walk retains (far above any real listing page). It replaces the former
 * 16-ID truncation: a baseline anchor at row 17+ of a listing is just as valid as row 1, so membership checks
 * (`.includes(canary)`) must see the whole parsed response, not its first page.
 */
// kovo-cap: physical:BASELINE_WALK_OOM_GUARD
export const MAX_BASELINE_ID_SCAN = 4096
// kovo-cap: physical:BASELINE_WALK_OOM_GUARD
export const MAX_JSON_WALK_NODES = 50_000

/** How a {@link walkJsonBfs} ended: only `complete` proves a value absent; `clipped` names the ceiling that hid nodes. */
export type JsonWalkOutcome =
  | { readonly kind: 'complete'; readonly visited: number }
  | { readonly kind: 'stopped_by_visitor'; readonly visited: number }
  | { readonly kind: 'clipped'; readonly by: 'depth' | 'nodes'; readonly visited: number }

/**
 * Visited-set BFS over a parsed JSON value: every object/array node is visited at most once (cycle-safe even for
 * host-built object graphs), depth-bounded, and governed by an OOM node budget instead of a flat iteration cap.
 * `visit` returns `true` to stop early. The outcome is `clipped: 'depth'` only when a node at the depth ceiling holds an
 * object / array no visit reaches: a document whose deepest nodes hold only scalars is `complete`.
 */
export function walkJsonBfs(
  root: unknown, visit: (node: object, depth: number) => boolean | void,
  opts: { readonly maxDepth?: number; readonly maxNodes?: number } = {},
): JsonWalkOutcome {
  const maxDepth = opts.maxDepth ?? 8, maxNodes = opts.maxNodes ?? MAX_JSON_WALK_NODES
  if (!root || typeof root !== 'object') return { kind: 'complete', visited: 0 }
  const seen = new WeakSet<object>(), queue: Array<[object, number]> = [[root, 0]]
  seen.add(root)
  let visited = 0, depthClipped = false
  for (let head = 0; head < queue.length; head += 1) {
    if (visited >= maxNodes) return { kind: 'clipped', by: 'nodes', visited }
    const [node, depth] = queue[head]!
    visited += 1
    if (visit(node, depth) === true) return { kind: 'stopped_by_visitor', visited }
    const children = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>)
    if (depth >= maxDepth) {
      // BFS queued every node within the ceiling before this one, so an unseen child here is never visited.
      depthClipped ||= children.some(child => child && typeof child === 'object' && !seen.has(child))
      continue
    }
    for (const child of children) if (child && typeof child === 'object' && !seen.has(child)) { seen.add(child); queue.push([child, depth + 1]) }
  }
  return depthClipped ? { kind: 'clipped', by: 'depth', visited } : { kind: 'complete', visited }
}

/** A baseline id walk read every nested node: a trip says ids may lie below the ceiling, not that there were none. */
const BASELINE_WALK_WHOLE = defineContract('verify.baseline_ids.walk_not_depth_clipped', 'diagnostic')
const BASELINE_WALK_MAX_DEPTH = 8

/**
 * Extract unique valid baseline object IDs (document order) from a JSON object or collection array. Self-identifier keys
 * (`id`/`uid`/`*Identifier`, legacy `objectId`…) always count; a prefixed `<noun>Id` only as the row's own primary key —
 * never beside a self-identifier (FK ref), on an envelope wrapping ID-bearing children (`requestId` / `traceId`), or
 * with a value repeated across sibling rows (a scope container such as `workspaceId`). Structurally, a collection of
 * >= 2 rows with no self-identifier key yields its sole row-id column (`siblingRowIdColumn`) under any key name.
 * Nodes below {@link BASELINE_WALK_MAX_DEPTH} are not read; hitting it trips {@link BASELINE_WALK_WHOLE}.
 */
export function extractBaselineObjectIds(node: unknown, limit = MAX_BASELINE_ID_SCAN): string[] {
  const out: string[] = [], seen = new Set<string>(), visitedNodes = new WeakSet<object>(), none: ReadonlySet<string> = new Set()
  const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
  const hasKind = (o: Record<string, unknown>, self?: true): boolean =>
    Object.keys(o).some(k => (self ? baselineIdKeyKind(k) === 'self' : baselineIdKeyKind(k) !== null))
  const refs = (o: Record<string, unknown>): string[] =>
    Object.entries(o).flatMap(([k, v]) => (typeof v === 'string' && baselineIdKeyKind(k) === 'ref' ? [`${k}\0${v.trim()}`] : []))
  let unreadBelowCeiling = 0
  const walk = (cur: unknown, depth: number, shared: ReadonlySet<string>): void => {
    if (out.length >= limit || !cur || typeof cur !== 'object' || visitedNodes.has(cur)) return
    if (depth > BASELINE_WALK_MAX_DEPTH) { unreadBelowCeiling += 1; return }
    visitedNodes.add(cur)
    if (Array.isArray(cur)) {
      const all = cur.filter(isObj).flatMap(refs), dup = new Set(all.filter((kv, i) => all.indexOf(kv) !== i))
      const column = siblingRowIdColumn(cur)
      for (const row of column === null ? [] : (cur as Record<string, unknown>[])) {
        const s = row[column!] as string
        if (!seen.has(s)) { seen.add(s); out.push(s); if (out.length >= limit) return }
      }
      for (const item of cur) walk(item, depth + 1, dup)
      return
    }
    const obj = cur as Record<string, unknown>
    const refIsPk = !hasKind(obj, true) && !Object.values(obj).some(v => (Array.isArray(v) ? v.some(isObj) : isObj(v) && hasKind(v)))
    for (const [k, v] of Object.entries(obj)) {
      const kind = typeof v === 'string' ? baselineIdKeyKind(k) : null, s = typeof v === 'string' ? v.trim() : ''
      if (kind === 'self' || (kind === 'ref' && refIsPk && !shared.has(`${k}\0${s}`))) {
        if (isValidBaselineId(s) && !seen.has(s)) { seen.add(s); out.push(s); if (out.length >= limit) return }
      }
      if (v && typeof v === 'object') walk(v, depth + 1, none)
    }
  }
  walk(node, 0, none)
  post(BASELINE_WALK_WHOLE, unreadBelowCeiling === 0, { unread_nodes: unreadBelowCeiling, ids: out.length })
  return out
}
/**
 * Structural row-id column of a sibling collection (no key-name guess): every element is an object row without a
 * self-identifier key, there are >= 2 rows, and EXACTLY ONE property is a string in every row whose values all pass the
 * kernel baseline-id gate, are not host canaries, and are 100% distinct across the rows (`key` / `urn` / `handle` /
 * `ulid`…). A value repeated across rows is a scope container; two qualifying columns are ambiguous (an FK beside the
 * row id), so both fail closed to null.
 */
function siblingRowIdColumn(rows: readonly unknown[]): string | null {
  if (rows.length < 2) return null
  const objs: Record<string, unknown>[] = []
  for (const r of rows) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) return null
    const o = r as Record<string, unknown>
    if (Object.keys(o).some(k => baselineIdKeyKind(k) === 'self')) return null
    objs.push(o)
  }
  const columns = Object.keys(objs[0]!).filter(k => {
    const vals = objs.map(o => o[k])
    return vals.every(v => typeof v === 'string' && isValidBaselineId(v) && !secondaryFk.isHighEntropyTenancyCanary(v))
      && new Set(vals).size === vals.length
  })
  return columns.length === 1 ? columns[0]! : null
}
/** Classify an identifier key: `self` (the record's own ID), `ref` (prefixed `<noun>Id`: PK or FK by position), or null. */
export function baselineIdKeyKind(rawKey: string): 'self' | 'ref' | null {
  const words = snakeKey(rawKey).split('_').filter(Boolean), last = words.at(-1) ?? ''
  if (isRecordIdKey(words.join('')) || last === 'identifier' || (words.length === 1 && SELF_ID_WORD_RE.test(last))) return 'self'
  return words.length > 1 && /^(?:id|uid|uuid|guid)$/.test(last) && words.every(w => /^[a-z][a-z0-9]*$/.test(w)) ? 'ref' : null
}
/** Non-identifier structural scalar argument (`first: 5`, `includeArchived: false`): a finite number / boolean value under
 * a key that is not itself an entity id key (`{ id: 42 }` stays a record ref). Never an arbitrary string. */
const isStructuralScalarArg = (key: string, v: unknown): boolean =>
  (typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) && baselineIdKeyKind(key.split('.').at(-1) ?? key) === null
/** Argument value structurally equal to an attested caller-own tenant / actor scope value (never matched by key name). */
const isAttestedOwnScopeArg = (v: unknown, ownScope: ReadonlySet<string> | undefined): boolean =>
  !!ownScope && (typeof v === 'string' || typeof v === 'number') && String(v).trim() !== '' && ownScope.has(String(v).trim())
/** Attested caller-own scope values of a reading persona (one builder: `ownScopeOfRecorded` in host-persona-directory). */
export type BaselineOwnScopeOf = (persona: string | null | undefined) => ReadonlySet<string> | undefined
/**
 * Clean unscoped collection read the verifier harvests `victim_baseline_id` anchors from (and the witness planner's
 * baseline pool admits, in parity): a REST GET with no query / body, or a tRPC / GraphQL / RPC read whose decoded
 * arguments are empty, non-identifier structural scalars (numbers / booleans), or values equal to an
 * attested caller-own tenant / actor scope value (`ownScope`: the caller persona's attested tenant ref / tenant headers /
 * ledger-owned containers). Unattested string arguments (`{ filter: { status: 'open' } }`, foreign ids) never qualify.
 */
export function isCleanEmptyQueryGet(ex: {
  readonly method: string; readonly path: string; readonly query?: Readonly<Record<string, string>>
  readonly requestHeaders?: HeaderBag; readonly requestBody?: unknown
}, ownScope?: ReadonlySet<string>): boolean {
  if (Object.keys(ex.requestHeaders ?? {}).some(k => k.toLowerCase() === 'range')) return false
  const reqIn = {
    method: ex.method, path: ex.path, ...(ex.query ? { query: ex.query } : {}),
    ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
    ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}),
  }
  const dec = decodeProtocolRequest(reqIn)
  if (!dec.isReadOperation) return false
  const { args, decodeSucceeded } = decodeRequestArgsMeta(reqIn, dec)
  if (!decodeSucceeded) return false
  if (dec.transport === 'rest') {
    if (ex.query && Object.keys(ex.query).length > 0) return false
    const qPart = (ex.path.split('#')[0] ?? '').split('?')[1]
    if (qPart && qPart.trim().length > 0) return false
    return ex.requestBody === undefined || ex.requestBody === null || (typeof ex.requestBody === 'string' && !ex.requestBody.trim())
  }
  return Object.entries(args).every(([k, v]) => v === null || v === undefined
    || (typeof v === 'object' && !Array.isArray(v) && Object.keys(v as Record<string, unknown>).length === 0)
    || isStructuralScalarArg(k, v) || isAttestedOwnScopeArg(v, ownScope))
}

// ---- Host-sealed seed canaries (v11 host canary seeding & binding, C11 scoped proof ledger) --------------------------
// Host seeders (Stage 0.5 World Builder, matrix-sweep owner seeding) mint `kovo_tc_<32hex>` tokens whose
// INTENDED owning principal + purpose (+ optional `runId` scope) are sealed INTO the token: 16 hex nonce + 16 hex
// HMAC-SHA256 tag under a per-process host key. There is NO process-global intent registry: binding re-derives custody
// from the token alone, so nothing leaks across runs (a `runId`-scoped token never binds under another run) and nothing
// needs disposal. Every live egress exchange passes through `registerBaselineIdsFromExchange`, which binds a sealed
// token only when that exact principal carries it in the REQUEST of an `ok` mutating exchange (2xx, or a 301/302/303/307/308
// non-auth `Location` redirect create). Unsealed (LLM-invented) tokens, reads, echoes, and foreign principals never bind.
type HostMintPurpose = 'victim_seed' | 'attacker_mutation'
const HOST_MINT_PURPOSES: readonly HostMintPurpose[] = ['victim_seed', 'attacker_mutation']
const HOST_TC_TOKEN_RE = /kovo_tc_[0-9a-f]{32}(?![0-9A-Za-z_-])/g
const HOST_SEAL_KEY = randomBytes(32)
const REDIRECT_CREATE_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
const sealTag = (scope: string, owner: string, purpose: HostMintPurpose, nonce: string): string =>
  createHmac('sha256', HOST_SEAL_KEY).update(`${scope}\u0000${norm(owner)}\u0000${purpose}\u0000${nonce}`).digest('hex').slice(0, 16) // 64-bit tag (token format)

/** One sealed `kovo_tc_<16hex nonce><16hex tag>` token (re-drawn up to 8x past low-entropy / periodic bodies). */
function sealHostToken(owner: string, purpose: HostMintPurpose, runId: string | undefined): string {
  let hex = ''
  for (let i = 0; i < 8; i += 1) {
    const nonce = randomBytes(8).toString('hex')
    hex = `${nonce}${sealTag(runId?.trim() ?? '', owner, purpose, nonce)}`
    if (new Set(hex).size >= 8 && !hasPeriodicBody(hex)) break
  }
  return `kovo_tc_${hex}`
}
/**
 * Mint a 128-bit `kovo_tc_<32hex>` host canary sealing its intended owning principal/purpose (and optional `runId` scope).
 * Strict non-empty owner: a `''` literal is a type error and a blank runtime owner throws (fail closed). There is no
 * unsealed fallback.
 */
export function mintHostTenancyCanary<T extends string>(
  ownerPrincipal: T & (T extends '' ? never : unknown), purpose: HostMintPurpose = 'victim_seed', runId?: string,
): string {
  const owner = typeof ownerPrincipal === 'string' ? ownerPrincipal.trim() : ''
  if (!owner) throw new TypeError('mintHostTenancyCanary: owner principal must be a non-empty persona handle')
  return sealHostToken(owner, purpose, runId)
}
/** Re-derive the sealed host intent of `token` for `persona` under `runId` scope; `null` = unsealed / foreign principal / other run. */
function unsealHostIntent(token: string, persona: string, runId: string | undefined): HostMintPurpose | null {
  const hex = token.slice('kovo_tc_'.length), nonce = hex.slice(0, 16), tag = Buffer.from(hex.slice(16), 'hex')
  for (const purpose of HOST_MINT_PURPOSES) {
    if (timingSafeEqual(tag, Buffer.from(sealTag(runId?.trim() ?? '', persona, purpose, nonce), 'hex'))) return purpose
  }
  return null
}
/** True iff a mutating response proves a create/update landed: semantic-`ok` 2xx, or a non-auth `Location` 3xx redirect create. */
export function isBindableCreateResponse(status: number, headers?: HeaderBag): boolean {
  if (status >= 200 && status < 300) return true
  if (!REDIRECT_CREATE_STATUSES.has(status)) return false
  const loc = headerCI(headers, 'location')
  return Boolean(loc) && decodeProtocolResponse({ method: 'POST', path: '/' }, { status, headers: { location: loc } }).outcome === 'ok'
}
const serializeReq = (pathAndQuery: string, body: unknown): string => {
  if (body === undefined || body === null) return pathAndQuery
  try { return `${pathAndQuery}\n${typeof body === 'string' ? body : JSON.stringify(body)}` } catch { return pathAndQuery }
}
function bindHostMintedCanariesFromExchange(
  ledger: HostCanaryMintRecord[], params: Parameters<typeof registerBaselineIdsFromExchange>[1], persona: string, tenant: string,
): void {
  const reqTokens = [...new Set(serializeReq(params.pathAndQuery, params.requestBody).match(HOST_TC_TOKEN_RE) ?? [])]
  if (reqTokens.length === 0) return
  const { path, query } = parsePathAndQuery(params.pathAndQuery)
  const req = decodeProtocolRequest({
    method: params.method, path, ...(query ? { query } : {}), ...(params.requestHeaders ? { headers: params.requestHeaders } : {}),
    ...(params.requestBody !== undefined ? { body: params.requestBody } : {}),
  })
  if (req.isReadOperation) return
  const res = decodeProtocolResponse(req, {
    status: params.status, ...(params.responseHeaders ? { headers: params.responseHeaders } : {}), ...(params.responseJson !== undefined ? { json: params.responseJson } : {}),
  })
  if (res.outcome !== 'ok' || !isBindableCreateResponse(params.status, params.responseHeaders)) return
  const mintedAt = { mintedInExchangeId: params.exchangeId, ...(params.seq !== undefined ? { mintedSeq: params.seq } : {}) }
  for (const token of reqTokens) {
    const intent = unsealHostIntent(token, persona, params.runId) // null: unsealed, caller-echoed / foreign principal, or other run
    const idx = ledger.findIndex(m => m.canary === token && (!intent || m.purpose === intent))
    const existing = idx >= 0 ? ledger[idx]! : undefined
    if (intent) {
      if (existing && (existing.mintedInExchangeId || existing.purpose === 'attacker_mutation')) continue // first binding wins
      const rec: HostCanaryMintRecord = { canary: token, ownerPersona: persona, ownerTenant: tenant, purpose: intent, ...(intent === 'victim_seed' ? mintedAt : {}) }
      if (existing) ledger[idx] = rec
      else ledger.push(rec)
      continue
    }
    // Ledger-minted (agent `mint_canary`) record still awaiting attribution: bind only a consistent, unbound record.
    if (!existing || existing.mintedInExchangeId) continue
    if (existing.ownerPersona && norm(existing.ownerPersona) !== norm(persona)) continue
    if (isNamedTenant(existing.ownerTenant) && norm(existing.ownerTenant) !== tenant) continue
    if (existing.purpose === 'victim_seed') ledger[idx] = { ...existing, ownerPersona: persona, ownerTenant: tenant, ...mintedAt }
    else if (existing.purpose === 'attacker_mutation' && !existing.ownerPersona) ledger[idx] = { ...existing, ownerPersona: persona, ownerTenant: tenant }
  }
}
/**
 * Register host mint-ledger entries from one authenticated live exchange (called from `recordV9Exchange`):
 *   - binds host-sealed `victim_seed` / `attacker_mutation` canaries carried in the request of a successful mutating
 *     exchange (2xx, or a non-auth `Location` 3xx redirect create; pass `responseHeaders`) by their intended principal
 *     (exact `mintedInExchangeId` / `mintedSeq` = the CREATE exchange + owner principal/tenant);
 *   - registers `victim_baseline_id` entries from an authenticated 2xx empty-query GET response.
 */
export function registerBaselineIdsFromExchange(
  ledger: HostCanaryMintRecord[] | undefined,
  params: {
    readonly exchangeId: string; readonly seq?: number; readonly method: string; readonly status: number
    readonly pathAndQuery: string; readonly requestHeaders?: HeaderBag
    readonly requestBody?: unknown; readonly responseJson?: unknown; readonly responseHeaders?: HeaderBag
    readonly actorPersona: string | null | undefined; readonly actorTenant: string | null | undefined
    /** Run scope sealed into `mintHostTenancyCanary(…, runId)` tokens: a token minted for another run never binds here. */
    readonly runId?: string
    /** The actor's attested own scope (same builder as the verifier harvest), resolved only for a non-empty-argument read. */
    readonly ownScope?: () => ReadonlySet<string> | undefined
  },
): void {
  if (!ledger || !isBindableCreateResponse(params.status, params.responseHeaders)) return
  const persona = params.actorPersona?.trim() ?? ''
  if (isUnauthenticatedPersonaId(persona) || !isNamedTenant(params.actorTenant)) return
  bindHostMintedCanariesFromExchange(ledger, params, persona, norm(params.actorTenant))
  if (params.responseJson === undefined || params.status >= 300) return
  const read = {
    method: params.method, path: params.pathAndQuery,
    ...(params.requestHeaders ? { requestHeaders: params.requestHeaders } : {}),
    ...(params.requestBody !== undefined ? { requestBody: params.requestBody } : {}),
  }
  // Scope-free admission is a subset of scoped admission, so the attested scope is built only when it can matter.
  if (!isCleanEmptyQueryGet(read) && !isCleanEmptyQueryGet(read, params.ownScope?.())) return
  if (!admitsNumericArgCollection(read, params.responseJson)) return
  const tenant = norm(params.actorTenant)
  const existing = new Set(ledger.map(m => `${m.purpose}|${m.canary}|${norm(m.ownerTenant)}`))
  for (const id of extractBaselineObjectIds(params.responseJson)) {
    const key = `victim_baseline_id|${id}|${tenant}`
    if (existing.has(key)) continue
    existing.add(key)
    ledger.push({
      canary: id, ownerPersona: persona, ownerTenant: tenant, purpose: 'victim_baseline_id',
      mintedInExchangeId: params.exchangeId, ...(params.seq !== undefined ? { mintedSeq: params.seq } : {}),
    })
  }
}
/**
 * A clean read carrying numeric arguments (`{ first: 5 }`, `{ invoiceNumber: 1042 }`) harvests baseline ids only as a
 * collection: the response holds an array and never echoes a numeric argument value anywhere (a singleton lookup by
 * number echoes its key or returns a bare object). An exhausted walk fails closed. Argument-free reads pass through.
 */
function admitsNumericArgCollection(
  read: {
    readonly method: string; readonly path: string
    readonly requestHeaders?: Readonly<Record<string, string>>; readonly requestBody?: unknown
  },
  responseJson: unknown,
): boolean {
  const reqIn = {
    method: read.method, path: read.path, ...(read.requestHeaders ? { headers: read.requestHeaders } : {}),
    ...(read.requestBody !== undefined ? { body: read.requestBody } : {}),
  }
  const dec = decodeProtocolRequest(reqIn)
  if (dec.transport === 'rest') return true
  const nums = new Set(Object.values(decodeRequestArgsMeta(reqIn, dec).args)
    .flatMap(v => (typeof v === 'number' && Number.isFinite(v) ? [String(v)] : [])))
  if (nums.size === 0) return true
  let hasArray = false, echoed = false
  const walked = walkJsonBfs(responseJson, node => {
    if (Array.isArray(node)) hasArray = true
    for (const v of Object.values(node))
      if ((typeof v === 'number' || typeof v === 'string') && nums.has(String(v).trim())) echoed = true
    return echoed
  }, { maxDepth: Number.POSITIVE_INFINITY })
  return hasArray && !echoed && walked.kind === 'complete'
}
const BAD_PCT_RE = /%(?![0-9a-fA-F]{2})/

export function parsePathAndQuery(pathAndQuery: string): { path: string; query?: Record<string, string>; hasDuplicateQueryKey?: boolean } {
  const raw = pathAndQuery.startsWith('/') ? pathAndQuery : `/${pathAndQuery}`
  const qIdx = raw.indexOf('?')
  // Never erase a `#` fragment before the kernel sees it (k1-fuzz-ambiguous-target): a fragment after the query left
  // the query binding ambiguous while `targetsExactObject(strict)` only saw the stripped path. Keep the raw target.
  if (qIdx < 0 || raw.includes('#')) return { path: raw }
  const qStr = raw.slice(qIdx + 1)
  if (BAD_PCT_RE.test(raw)) return { path: raw, hasDuplicateQueryKey: true }
  const path = raw.slice(0, qIdx) || '/'
  const query = wireKeyRecord<string>()
  for (const [k, v] of new URLSearchParams(qStr)) {
    if (Object.hasOwn(query, k)) return { path: raw, hasDuplicateQueryKey: true }
    query[k] = v
  }
  return Object.keys(query).length > 0 ? { path, query } : { path }
}
const safeStr = (v: unknown): string => { try { return typeof v === 'string' ? v : JSON.stringify(v) ?? '' } catch { return '' } }

/** Path of a node in a decoded JSON response: object keys and array indices from the root. */
export type JsonLeafPath = readonly (string | number)[] & { readonly __brand: 'JsonLeafPath' }

/** Where a marker newly shows, and the innermost property name on the way there. */
export interface MarkerLeaf {
  readonly path: JsonLeafPath
  readonly fieldName: string
}

/**
 * Locate the response JSON value newly carrying `marker` in `after` vs `before` (both walked in lockstep, array items by
 * index). A marker no scalar within the registered walk depth shows (an object key, a deeper value) is located at the
 * innermost property reached.
 */
export function findMarkerLeaf(after: unknown, before: unknown, marker: string): MarkerLeaf | null {
  const visit = (a: unknown, b: unknown, path: readonly (string | number)[], name: string | null): MarkerLeaf | null => {
    if (a === null || typeof a !== 'object' || path.length >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH) return null
    const listed = Array.isArray(a)
    for (const [k, v] of Object.entries(a)) {
      const step = listed ? Number(k) : k
      const prior = childOf(b, step)
      if (!safeStr(v).includes(marker) || safeStr(prior).includes(marker)) continue
      const at = [...path, step]
      const fieldName = listed ? name : k
      const hit = visit(v, prior, at, fieldName)
      if (hit) return hit
      if (fieldName !== null) return { path: at as readonly (string | number)[] as JsonLeafPath, fieldName }
    }
    return null
  }
  return visit(after, before, [], null)
}

/** The own child of a decoded JSON node: an index of an array, a key of an object; `undefined` for any other pairing. */
function childOf(node: unknown, step: string | number): unknown {
  if (node === null || typeof node !== 'object' || Array.isArray(node) !== (typeof step === 'number')) return undefined
  return Object.hasOwn(node, step) ? (node as Record<string | number, unknown>)[step] : undefined
}

/** The value at `path` of a decoded JSON response (`undefined` when any step is absent). */
export function readJsonLeafAt(root: unknown, path: JsonLeafPath): unknown {
  return path.reduce<unknown>(childOf, root)
}
