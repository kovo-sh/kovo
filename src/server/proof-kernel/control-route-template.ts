/**
 * Proof Kernel — route templates for denied-control parity (`C71-SIGNOFF-AB-CONTROL-LEGITIMACY` b).
 *
 * A parity check collapses a concrete path segment onto `:id` only when the segment is a shape id (numeric, UUID, long
 * hex, digit-bearing slug, short-prefix counter) or an id the target provably served inside that collection: a
 * lower-cased leaf of a 2xx response to the segment's own parent path (the collection read), from an exchange other
 * than the compared arms and never echoed from that exchange's own request. A literal segment the collection never
 * served stays literal, so `/users/billing` and `/users/profile` never share a template. Two different served ids
 * share `:id` only when the collection served both under one JSON field path, so a `"role":"admin"` leaf never equates
 * `/users/admin` with a user id the collection served elsewhere (or a shape id).
 * No route vocabulary: the collapse is shape- and custody-driven only. Pure and synchronous.
 */

/** The response plane an attestation / custody check reads from one transcript exchange. */
export interface ServedExchange {
  readonly id: string
  readonly origin?: string | null
  readonly route?: string | null
  readonly pathAndQuery?: string | null
  readonly status?: number | null
  readonly body?: string | null
  readonly json?: unknown
}

/**
 * Transcript readers the caller supplies (keeps this module off the kernel import cycle): an exchange's own request
 * text (target, headers, body) for the reflection guard, the typed 2xx / redirect predicates, and same-origin parity.
 */
export interface ServedReader<E> {
  readonly echoText: (e: E) => string
  readonly is2xx: (status: number | null | undefined) => boolean
  readonly isRedirect: (status: number | null | undefined) => boolean
  readonly sameOrigin: (a: E, b: E) => boolean
}

/** Lower-cased path of a route or request target (query, fragment and trailing slashes dropped). */
export const normalizeRoutePath = (value: string | null | undefined): string =>
  (value ?? '').split('?')[0]!.split('#')[0]!.replace(/\/+$/, '').toLowerCase()

/** Segment shaped like an object id (never a version tag such as `v2`). */
export function isShapeIdSegment(seg: string): boolean {
  return (
    /^\d+$/.test(seg) ||
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg) ||
    /^[0-9a-f]{16,}$/i.test(seg) ||
    (/^[a-z0-9]+(?:[-_][a-z0-9]+)+$/i.test(seg) && /\d/.test(seg)) ||
    /^[a-z]{1,8}\d+$/i.test(seg)
  )
}

const VERSION_SEGMENT_RE = /^v\d+$/i

/** Route template of `value`: each non-version segment `collapse` accepts (given its concrete and templated parent) becomes `:id`. */
export function templateRoute(
  value: string | null | undefined,
  collapse: (seg: string, parent: readonly string[], templatedParent: readonly string[]) => boolean,
): string {
  const parts = normalizeRoutePath(value).split('/').filter(Boolean)
  if (parts.length === 0) return ''
  const tpl: string[] = []
  for (let i = 0; i < parts.length; i += 1) {
    const seg = parts[i]!
    tpl.push(!VERSION_SEGMENT_RE.test(seg) && collapse(seg, parts.slice(0, i), tpl) ? ':id' : seg)
  }
  return `/${tpl.join('/')}`
}

/** Parsed response JSON (pre-parsed record first, else the body text); `undefined` when the body is not JSON. */
export function responseJson(e: ServedExchange): unknown {
  if (e.json !== undefined) return e.json
  const text = (e.body ?? '').trim()
  if (!text) return undefined
  try {
    return JSON.parse(text) as unknown
  } catch (err) {
    if (err instanceof SyntaxError) return undefined
    throw err
  }
}

function decodePercentRun(run: string): string {
  try {
    return decodeURIComponent(run)
  } catch (err) {
    // Only malformed `%XX` bytes stay as written; decode any valid trailing bytes so `%FF%66` still decodes `%66`.
    if (!(err instanceof URIError)) throw err
    if (run.length <= 3) return run
    return `${run.slice(0, 3)}${decodePercentRun(run.slice(3))}`
  }
}

/**
 * Fixed-point decoding of every `%XX` run (`%252F` -> `/`). Strictly terminating because each valid `%XX` run
 * shrinks the string; malformed runs stay as written, and the raw text is still matched as-is.
 */
export function percentDecoded(text: string): string {
  let cur = text
  for (;;) {
    const next = cur.replace(/(?:%[0-9a-f]{2})+/gi, decodePercentRun)
    if (next === cur) return cur
    cur = next
  }
}

/** Raw plus fixed-point percent-decoded request carrier text so encoded reflections still trigger the echo guard. */
export function decodedEchoText<E>(e: E, reader: ServedReader<E>): string {
  const raw = reader.echoText(e)
  const dec = percentDecoded(raw)
  return dec === raw ? raw : `${raw}\n${dec}`
}

function collectExactLeaves(node: unknown, out: Set<string>, depth = 0): void {
  if (typeof node === 'string' || typeof node === 'number') {
    const v = String(node).trim()
    if (v) out.add(v)
    return
  }
  // kovo-cap: physical:JSON_WALK_DEPTH — same ceiling as `collectLeaves`; overflow only withholds attestation (fail closed).
  if (depth >= 16 || node === null || typeof node !== 'object') return
  const kids = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>)
  for (const x of kids) collectExactLeaves(x, out, depth + 1)
}

/** Exact-case leaves a 2xx JSON response served, minus any its own decoded request already carried. */
export function exactServedLeaves<E extends ServedExchange>(
  e: E,
  reader: ServedReader<E>,
): Set<string> {
  const out = new Set<string>()
  if (!reader.is2xx(e.status)) return out
  collectExactLeaves(responseJson(e), out)
  const echo = decodedEchoText(e, reader).toLowerCase()
  for (const leaf of out) if (echo.includes(leaf.toLowerCase())) out.delete(leaf)
  return out
}

/** Field path of a JSON leaf (object keys; every array index generalized to `0`) as an identity key. */
const fieldPathKey = (path: readonly (string | 0)[]): string => JSON.stringify(path)

function collectLeafPaths(
  node: unknown,
  path: (string | 0)[],
  out: Map<string, Set<string>>,
  depth = 0,
): void {
  if (typeof node === 'string' || typeof node === 'number') {
    const leaf = String(node).trim().toLowerCase()
    const paths = out.get(leaf) ?? new Set<string>()
    out.set(leaf, paths.add(fieldPathKey(path)))
    return
  }
  // kovo-cap: physical:JSON_WALK_DEPTH — same ceiling as `collectLeaves`; overflow only withholds attestation (fail closed).
  if (depth >= 16 || node === null || typeof node !== 'object') return
  if (Array.isArray(node)) {
    for (const x of node) collectLeafPaths(x, [...path, 0], out, depth + 1)
    return
  }
  for (const [k, x] of Object.entries(node)) collectLeafPaths(x, [...path, k], out, depth + 1)
}

/**
 * Lower-cased leaves a 2xx response served (each with the JSON field paths it was served under), minus any its own
 * decoded request already carried: a reflected value is caller-chosen, not served. The depth-bounded walk only ever
 * withholds leaves, so it can only refuse attestation.
 */
function servedLeafPaths<E extends ServedExchange>(
  e: E,
  reader: ServedReader<E>,
): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  if (!reader.is2xx(e.status)) return out
  collectLeafPaths(responseJson(e), [], out)
  const echo = decodedEchoText(e, reader).toLowerCase()
  for (const leaf of out.keys()) if (!leaf || echo.includes(leaf)) out.delete(leaf)
  return out
}

/** Served ids (with their JSON field paths) of each same-origin collection path (keyed by request path) outside `skipIds`. */
export function attestedServedIds<E extends ServedExchange>(
  entries: readonly E[],
  skipIds: ReadonlySet<string>,
  reader: ServedReader<E>,
  anchor: E,
): Map<string, Map<string, Set<string>>> {
  const out = new Map<string, Map<string, Set<string>>>()
  for (const e of entries) {
    if (skipIds.has(e.id) || !reader.sameOrigin(e, anchor)) continue
    const path = normalizeRoutePath(e.pathAndQuery ?? e.route)
    const ids = out.get(path) ?? new Map<string, Set<string>>()
    for (const [leaf, fields] of servedLeafPaths(e, reader)) {
      const acc = ids.get(leaf) ?? new Set<string>()
      for (const f of fields) acc.add(f)
      ids.set(leaf, acc)
    }
    out.set(path, ids)
  }
  return out
}

/** Attested served ids: collection path -> lower-cased served leaf -> JSON field paths it was served under. */
export type AttestedServedIds = ReadonlyMap<string, ReadonlyMap<string, ReadonlySet<string>>>

/**
 * Parity-direction template: collapse only shape ids and ids a collection parent served (as written).
 * A root (`/`), version prefix (`/v1`), or already-collapsed entity segment (`/:id`) is never a collection parent,
 * so single-entity sub-resources (`/users/1042/billing` vs `/users/1042/profile`) and API roots stay literal.
 * `peer` is the other compared arm's route: a segment never collapses onto `:id` when the peer carries literal `:id`
 * at that position (an un-substituted placeholder never equates with a concrete id), and a served segment stays literal
 * when the peer's different segment at the same position is a shape id or was served under no shared JSON field path
 * (two ids of different evidence never share `:id`).
 */
export function parityRouteTemplate(
  value: string | null | undefined,
  attested: AttestedServedIds,
  peer: string | null | undefined,
): string {
  const peerParts = normalizeRoutePath(peer).split('/').filter(Boolean)
  return templateRoute(value, (seg, parent, templatedParent) => {
    const peerSeg = peerParts[parent.length]
    if (peerSeg === ':id') return false
    if (isShapeIdSegment(seg)) return true
    if (parent.length === 0 || seg === '.' || seg === '..' || seg.includes('%')) return false
    const prev = parent.at(-1)!,
      prevTpl = templatedParent.at(-1)
    if (prevTpl === ':id' || VERSION_SEGMENT_RE.test(prev)) return false
    const fields = attested.get(`/${parent.join('/')}`)?.get(seg)
    if (!fields) return false
    if (peerSeg === undefined || peerSeg === seg || VERSION_SEGMENT_RE.test(peerSeg)) return true
    if (isShapeIdSegment(peerSeg)) return false
    const peerFields = attested.get(`/${peerParts.slice(0, parent.length).join('/')}`)?.get(peerSeg)
    return !peerFields || [...peerFields].some(f => fields.has(f))
  })
}
