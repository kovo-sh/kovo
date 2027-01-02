/**
 * Host-side helpers for V10 live tenancy-baseline & intra-tenant RBAC verification (layer `verify`).
 *
 * Strict, pure host-side extraction of baseline object ids, plus bounded JSON walks over decoded responses.
 */
import { defineContract, post } from '../../core/contracts/index.ts'
import { headerCI } from '../../core/http/header-read.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { isRecordIdKey } from '../../kernel/support/tenancy-record-id-keys.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'
import * as secondaryFk from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { PUBLIC_TENANTS } from '../../kernel/support/tenant-identity.ts'
import { snakeKey } from '../../kernel/support/volatile-state-keys.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'

export { snakeKey }

const SELF_ID_WORD_RE = /^(?:pk|uid|guid|cuid|ulid|nanoid)$/
const BASELINE_ID_RE = /^[A-Za-z0-9_.:-]{8,128}$/

export const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
export const isNamedTenant = (t: string | null | undefined): t is string => {
  const v = norm(t); return v.length > 0 && !PUBLIC_TENANTS.has(v)
}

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
const REDIRECT_CREATE_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
/** True iff a mutating response proves a create/update landed: semantic-`ok` 2xx, or a non-auth `Location` 3xx redirect create. */
export function isBindableCreateResponse(status: number, headers?: HeaderBag): boolean {
  if (status >= 200 && status < 300) return true
  if (!REDIRECT_CREATE_STATUSES.has(status)) return false
  const loc = headerCI(headers, 'location')
  return Boolean(loc) && decodeProtocolResponse({ method: 'POST', path: '/' }, { status, headers: { location: loc } }).outcome === 'ok'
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
