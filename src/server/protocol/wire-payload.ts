/**
 * The lossless wire planes of one recorded message. {@link requestPayloadOf} is the custody reading the confirmation
 * kernel (sealed views) and prove-host share; {@link wireBodyOf} / {@link queryPlaneOf} are the bounded planes every
 * protocol codec decodes. `JSON.parse` folds a repeated key last-wins; here that body is its own variant, so a reader
 * must decide what two readings mean (the kernel: unobserved; token custody: every occurrence) and never folds one in.
 *
 * Whether a body was sent, kept only pre-parsed or cut is a custody question the caller answers before it holds text.
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { parseWireJsonText, type WireJson } from '../core/json/wire-json.ts'

export type RequestPayload =
  /** One JSON document with one reading; every container of `wire.value` is frozen. */
  | { readonly kind: 'json_unique'; readonly wire: Extract<WireJson, { kind: 'unique' }> }
  /** One JSON document that repeats an object key: `orderedJsonReading(wire)` keeps every occurrence. */
  | {
      readonly kind: 'json_duplicate_key'
      readonly wire: Extract<WireJson, { kind: 'duplicate_key' }>
    }
  /** No JSON reading: another grammar (form, multipart, frames), empty, malformed, cut, or past the decode ceiling. */
  | { readonly kind: 'not_json' }

export function requestPayloadOf(text: string): RequestPayload {
  const wire = parseWireJsonText(text)
  switch (wire.kind) {
    case 'unique':
      freezeContainers(wire.value)
      return { kind: 'json_unique', wire }
    case 'duplicate_key':
      return { kind: 'json_duplicate_key', wire }
    case 'invalid_or_truncated':
      return { kind: 'not_json' }
    default:
      return assertNeverWireJson(wire)
  }
}

/** A reader can never mutate attested JSON (explicit stack: no native-stack depth bound). */
function freezeContainers(root: unknown): void {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node !== 'object' || node === null) continue
    Object.freeze(node)
    for (const child of Object.values(node)) stack.push(child)
  }
}

function assertNeverWireJson(wire: never): never {
  throw new Error(`wire-payload: unhandled wire JSON reading ${JSON.stringify(wire)}`)
}

/**
 * Wire-decode bounds of the protocol codecs (registered in `core/budgets/run-safety-budgets-transport.ts`; the
 * confirmation kernel may not import that registry). Never silent: a batch past `maxBatchItems` decodes `opaque`
 * (`batch_overflow`) and its reply is an `error`; argument metadata past any other bound fails its decode verdict.
 */
// kovo-cap: physical:PROTOCOL_DECODE_BUDGETS (per-message decode fan-out; overflow is an opaque operation, never a prefix)
export const PROTOCOL_DECODE_BUDGETS = Object.freeze({
  maxBatchItems: 32,
  maxArgSlots: 64,
  maxActionArgs: 32,
  maxNestedActionArgs: 64,
} as const)

// kovo-cap: physical:JSON_PARSE_DOS_GUARD (per-body parse ceiling; oversized JSON fails closed, never truncated)
/** UTF-16 units of trimmed body text parsed as JSON / multipart per wire body. */
export const MAX_JSON_PARSE_CHARS = 262_144

/** One message body as a codec reads it: the lossless {@link WireJson} is embedded, never flattened or folded. */
export type WireBodyReading =
  /** No body was recorded. */
  | { readonly kind: 'absent' }
  | {
      readonly kind: 'json_unique'
      readonly rawText: string
      readonly wire: Extract<WireJson, { readonly kind: 'unique' }>
    }
  | {
      readonly kind: 'json_duplicate_key'
      readonly rawText: string
      readonly wire: Extract<WireJson, { readonly kind: 'duplicate_key' }>
    }
  /** A JSON-looking document past {@link MAX_JSON_PARSE_CHARS}: explicit, never read as some other grammar. */
  | { readonly kind: 'json_oversized'; readonly rawText: string }
  /** Text of another grammar (form, multipart, frames, prose), blank, or malformed JSON. */
  | { readonly kind: 'text'; readonly rawText: string }
  /** A value the caller parsed itself: whether its wire text repeated a key is unknown here. */
  | { readonly kind: 'pre_parsed_lossy'; readonly value: unknown }

/**
 * The bounded lossless reading of one wire text. The text is trimmed first (a UTF-8 BOM and Unicode spaces are no JSON
 * whitespace, yet servers and `Response.json()` skip a BOM) and bounded in trimmed UTF-16 units. Values are not frozen.
 */
export function parseBoundedWireJson(
  rawText: string,
): Exclude<WireBodyReading, { readonly kind: 'absent' | 'pre_parsed_lossy' }> {
  const text = rawText.trim()
  if (text.length > MAX_JSON_PARSE_CHARS)
    return text.startsWith('{') || text.startsWith('[')
      ? { kind: 'json_oversized', rawText }
      : { kind: 'text', rawText }
  const wire = parseWireJsonText(text)
  switch (wire.kind) {
    case 'unique':
      return { kind: 'json_unique', rawText, wire }
    case 'duplicate_key':
      return { kind: 'json_duplicate_key', rawText, wire }
    case 'invalid_or_truncated':
      return { kind: 'text', rawText }
    default:
      return assertNeverWireJson(wire)
  }
}

/** The reading of a recorded body: raw text is authoritative; any other present value was already parsed. */
export function wireBodyOf(body: unknown): WireBodyReading {
  if (body === undefined || body === null) return { kind: 'absent' }
  return typeof body === 'string'
    ? parseBoundedWireJson(body)
    : { kind: 'pre_parsed_lossy', value: body }
}

/** The JSON values a server may have read: one, both of a repeated key (first-wins, last-wins), or none. */
export function jsonReadingsOf(body: WireBodyReading): readonly unknown[] {
  switch (body.kind) {
    case 'json_unique':
      return [body.wire.value]
    case 'json_duplicate_key':
      return [body.wire.firstWins, body.wire.lastWins]
    case 'pre_parsed_lossy':
      return [body.value]
    case 'absent':
    case 'json_oversized':
    case 'text':
      return []
  }
}

/**
 * The JSON value operation identity keys on (`undefined`: no JSON). A repeated key reads last-wins like most servers;
 * the decoded operation then carries `opaque` fidelity, so this one reading is never taken for the exact request.
 */
export const bodyJsonOf = (body: WireBodyReading): unknown => jsonReadingsOf(body).at(-1)

/** The recorded body text (`undefined`: no body, or one kept only pre-parsed). */
export const bodyTextOf = (body: WireBodyReading): string | undefined =>
  'rawText' in body ? body.rawText : undefined

/** {@link bodyJsonOf} of one embedded JSON text (a query value, form field, frame or packet payload). */
export const jsonValueOf = (text: string | undefined): unknown => bodyJsonOf(wireBodyOf(text))

/** The text is one JSON document that repeats an object key. */
export const textRepeatsJsonKey = (text: string): boolean =>
  parseBoundedWireJson(text).kind === 'json_duplicate_key'

/** The decoded URL query: every pair in wire order, never folded. */
export interface QueryPlane {
  /** `unseen_target`: a body-carrying request recorded without its target, so its query has no known reading. */
  readonly kind: 'exact' | 'unseen_target'
  readonly pairs: readonly (readonly [string, string])[]
  /** Some key repeats (a query bag member that only restates the target's own copy does not count). */
  readonly hasRepeatedKey: boolean
  /** Repeated keys whose copies differ (first-wins and last-wins servers disagree), each with every copy in order. */
  readonly conflictingKeys: ReadonlyMap<string, readonly string[]>
}

/** Read a query plane from the target's pairs and the recorder's (already folded) query bag. */
export function queryPlaneOf(
  kind: QueryPlane['kind'],
  target: readonly (readonly [string, string])[],
  bag: readonly (readonly [string, string])[] = [],
): QueryPlane {
  const last = new Map(target)
  const pairs = [...target, ...bag]
  const copies = new Map<string, string[]>()
  for (const [k, v] of pairs) {
    const prior = copies.get(k)
    if (prior) prior.push(v)
    else copies.set(k, [v])
  }
  return {
    kind,
    pairs,
    hasRepeatedKey:
      last.size < target.length || bag.some(([k, v]) => last.has(k) && last.get(k) !== v),
    conflictingKeys: new Map([...copies].filter(([, vs]) => vs.some(v => v !== vs[0]))),
  }
}

/** The query names no single request: a key repeats, or the target itself was never recorded. */
export const queryIsAmbiguous = (q: QueryPlane): boolean =>
  q.kind === 'unseen_target' || q.hasRepeatedKey

/** The last copy of `key` (`undefined`: not sent); a differing repeat is reported by {@link QueryPlane.conflictingKeys}. */
export const queryValueOf = (q: QueryPlane, key: string): string | undefined =>
  q.pairs.findLast(([k]) => k === key)?.[1]

/** Every distinct key with its last copy, in first-sent order. */
export const lastQueryCopies = (q: QueryPlane): ReadonlyMap<string, string> => new Map(q.pairs)
