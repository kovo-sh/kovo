/**
 * C60 EvidenceView wire-completeness leaf (Wave 0, slice S1a). Pure, sync, zero-I/O, no module state.
 *
 * It returns raw internal results to `./seal.ts` and never mints a brand. Its rules:
 *   - query strings decode losslessly into ordered pairs (and a multi-map built from them): a repeated (decoded) key
 *     keeps every value in wire order and a second `?` is reported, so the sealer can reject both instead of folding
 *     last-wins;
 *   - JSON decodes only from raw wire text whose envelope is provably complete (`ok: true` is unrepresentable for a
 *     `pre_parsed_lossy` body);
 *   - envelope completeness and the payload walk are separate questions, each bounded only by a registered
 *     `src/server/run-safety-budgets.ts` ceiling (mirrored below, equality-pinned in
 *     `tests/kernel-evidence-view-core.test.ts`). The walk is unpruned: it visits every node or reports the ceiling.
 */
import type { DecodedValue, EnvelopeCompleteness, WireBody, WireScalar } from './types.ts'

// kovo-cap: physical:BROKER_RESPONSE_BODY_HARD_MAX_BYTES — a body at the registered broker capture ceiling may be cut.
const ENVELOPE_CEILING_BYTES = 4 * 1024 * 1024
// kovo-cap: physical:WITNESS_FLIGHT_MAX_STRUCTURAL_NODES — payload nodes one walk visits before it reports the ceiling.
const WALK_CEILING_NODES = 131_072

/** Lossless query parse: every decoded key with every value, in wire order. */
export type QueryParse =
  | {
      readonly kind: 'parsed'
      readonly multi: ReadonlyMap<string, readonly string[]>
      readonly secondQuestionMark: boolean
    }
  | { readonly kind: 'undecodable' }

/** Raw unpruned walk result for one scalar needle. */
export type PayloadWalk =
  | { readonly kind: 'found'; readonly path: readonly (string | number)[] }
  | { readonly kind: 'exhausted' }
  | { readonly kind: 'ceiling' }

const utf8Bytes = (text: string): number => new TextEncoder().encode(text).length

/** Whether `body` is provably the whole body the wire delivered (registered broker ceiling only). */
export function assessEnvelopeCompleteness(body: WireBody): EnvelopeCompleteness {
  if (body.kind !== 'raw_wire') return { kind: body.kind }
  if (body.captureTruncated) return { kind: 'truncated', cause: 'capture_flagged' }
  if (body.declaredBytes !== null && body.declaredBytes !== body.wireBytes) {
    return { kind: 'truncated', cause: 'declared_length_mismatch' }
  }
  if (body.wireBytes >= ENVELOPE_CEILING_BYTES) {
    return { kind: 'truncated', cause: 'at_registered_ceiling' }
  }
  if (utf8Bytes(body.text) !== body.wireBytes)
    return { kind: 'truncated', cause: 'text_length_mismatch' }
  return { kind: 'complete', wireBytes: body.wireBytes }
}

const deepFreeze = (_key: string, value: unknown): unknown =>
  typeof value === 'object' && value !== null ? Object.freeze(value) : value

/** Decodes JSON from raw wire text only; a lossy, cut or absent body never yields `ok: true`. */
export function decodeRawWireJson(body: WireBody): DecodedValue<unknown> {
  if (body.kind === 'pre_parsed_lossy') {
    return { ok: false, source: 'pre_parsed_lossy', reason: 'pre_parsed_lossy' }
  }
  const envelope = assessEnvelopeCompleteness(body)
  if (envelope.kind === 'absent')
    return { ok: false, source: 'raw_wire', reason: 'envelope_absent' }
  if (body.kind !== 'raw_wire' || envelope.kind !== 'complete') {
    return { ok: false, source: 'raw_wire', reason: 'envelope_truncated' }
  }
  try {
    // The reviver freezes every container bottom-up, so a reader can never mutate attested JSON.
    const value: unknown = JSON.parse(body.text, deepFreeze)
    return { ok: true, source: 'raw_wire', value }
  } catch (err) {
    if (err instanceof SyntaxError)
      return { ok: false, source: 'raw_wire', reason: 'json_malformed' }
    throw err
  }
}

const decodeQueryPart = (raw: string): string | null => {
  try {
    return decodeURIComponent(raw.replaceAll('+', ' '))
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
}

/** Lossless ordered query parse: every decoded (key, value) pair in exact wire order, repeated keys kept. */
export type QueryPairsParse =
  | {
      readonly kind: 'parsed'
      readonly pairs: readonly (readonly [string, string])[]
      readonly secondQuestionMark: boolean
    }
  | { readonly kind: 'undecodable' }

/** Decoded query pairs of the request-target in wire order (never sorted, never folded). */
export function parseQueryPairs(target: string): QueryPairsParse {
  const at = target.indexOf('?')
  const pairs: (readonly [string, string])[] = []
  if (at < 0) return { kind: 'parsed', pairs, secondQuestionMark: false }
  const query = target.slice(at + 1)
  for (const segment of query.split('&')) {
    if (segment === '') continue
    const eq = segment.indexOf('=')
    const key = decodeQueryPart(eq < 0 ? segment : segment.slice(0, eq))
    const value = decodeQueryPart(eq < 0 ? '' : segment.slice(eq + 1))
    if (key === null || value === null) return { kind: 'undecodable' }
    pairs.push(Object.freeze([key, value] as const))
  }
  return { kind: 'parsed', pairs: Object.freeze(pairs), secondQuestionMark: query.includes('?') }
}

/** Lossless multi-map of the request-target query (decoded keys, so `%61` and `a` are the same key). */
export function parseQueryMultiMap(target: string): QueryParse {
  const parsed = parseQueryPairs(target)
  if (parsed.kind === 'undecodable') return parsed
  const multi = new Map<string, string[]>()
  for (const [key, value] of parsed.pairs) {
    const values = multi.get(key)
    if (values) values.push(value)
    else multi.set(key, [value])
  }
  return { kind: 'parsed', multi, secondQuestionMark: parsed.secondQuestionMark }
}

const matches = (candidate: unknown, needle: WireScalar): boolean => candidate === needle

/**
 * Unpruned walk of a decoded payload for `needle`: every array element, object key and value, with no depth or
 * width pruning. A string needle also matches an object key, so presence is the wider reading and absence the
 * stricter one. Once more nodes are queued than the registered ceiling it reports `ceiling`, never `exhausted`.
 */
export function walkPayload(root: unknown, needle: WireScalar): PayloadWalk {
  type Item = { readonly node: unknown; readonly path: readonly (string | number)[] }
  const stack: Item[] = [{ node: root, path: [] }]
  let queued = 1
  const enqueue = (node: unknown, path: readonly (string | number)[]): boolean => {
    queued += 1
    if (queued > WALK_CEILING_NODES) return false
    stack.push({ node, path })
    return true
  }
  for (let item = stack.pop(); item !== undefined; item = stack.pop()) {
    const { node, path } = item
    if (matches(node, needle)) return { kind: 'found', path }
    if (typeof node !== 'object' || node === null) continue
    // Only JSON containers enumerate losslessly; a Map/Set/class instance hides its entries, so never `exhausted`.
    const proto: unknown = Object.getPrototypeOf(node)
    if (!Array.isArray(node) && proto !== Object.prototype && proto !== null)
      return { kind: 'ceiling' }
    const children: readonly (readonly [string | number, unknown])[] = Array.isArray(node)
      ? node.map((child: unknown, index): readonly [number, unknown] => [index, child])
      : Object.entries(node)
    for (const [key, child] of children) {
      if (typeof key === 'string' && matches(key, needle))
        return { kind: 'found', path: [...path, key] }
      if (!enqueue(child, [...path, key])) return { kind: 'ceiling' }
    }
  }
  return { kind: 'exhausted' }
}

/** A structured (object, array or function) args bag that was never narrowed to a wire scalar. */
export function isUnnarrowedArgs(value: unknown): boolean {
  return value !== null && (typeof value === 'object' || typeof value === 'function')
}
