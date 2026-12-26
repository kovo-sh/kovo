/**
 * C-44: the one closed `JwtWireCarrier` union of a wire JWT and the lossless reading of its request slot (`layer:
 * kernel` k2; pure, sync, zero-I/O, zero-regex, zero-wordlist). The host producer and the causal JWT kernel both read a
 * query / body carrier here, off the raw request text:
 *  - `token`: the slot's one value, `frame` (the request with only that value blanked: two requests with equal frames
 *    are byte-identical outside the slot) and `rest` (the request with the whole slot removed);
 *  - `absent`: the request does not name the slot; `rest` is the request itself;
 *  - `ambiguous`: no single reading (a repeated query / form / JSON key, a malformed escape, a non-string value, an
 *    unread body, or a body that is not the declared format): every caller fails closed.
 */
import { asJson, readBodyJson, repeatsJsonKey } from './json-leaves.ts'

/** Where a JWT rides the wire. */
export type JwtWireCarrier =
  | { readonly kind: 'authorization_bearer' }
  | { readonly kind: 'cookie'; readonly name: string }
  | { readonly kind: 'custom_header'; readonly name: string }
  | { readonly kind: 'query_param'; readonly name: string }
  | {
      readonly kind: 'body_field'
      readonly path: readonly string[]
      readonly format: 'json' | 'form'
    }

/** The carriers outside the header plane (no credential header carries them). */
export type RequestSlotCarrier = Extract<JwtWireCarrier, { kind: 'query_param' | 'body_field' }>
export type HeaderJwtCarrier = Exclude<JwtWireCarrier, RequestSlotCarrier>

export function isRequestSlot(c: JwtWireCarrier): c is RequestSlotCarrier {
  switch (c.kind) {
    case 'query_param':
    case 'body_field':
      return true
    case 'authorization_bearer':
    case 'cookie':
    case 'custom_header':
      return false
    default:
      return unknownCarrier(c)
  }
}

function unknownCarrier(c: never): never {
  throw new TypeError(`unknown JWT wire carrier ${JSON.stringify(c)}`)
}

/** The raw request text a slot is read from (`body`: `''` = none sent, `null` = the host cannot show it whole). */
export interface SlotRequest {
  readonly pathAndQuery: string
  /** The one `Content-Type` media type, parameters dropped, lowercased (`''`: none; `null`: unobserved or repeated). */
  readonly mediaType: string | null
  readonly body: string | null
}

export type SlotReading =
  | { readonly kind: 'absent'; readonly rest: string }
  | {
      readonly kind: 'token'
      readonly token: string
      readonly frame: string
      readonly rest: string
    }
  | { readonly kind: 'ambiguous' }

const AMBIGUOUS: SlotReading = Object.freeze({ kind: 'ambiguous' })
const FORM_MEDIA = 'application/x-www-form-urlencoded'

/** `application/x-www-form-urlencoded` component decode (`null`: a malformed escape has no single reading). */
function decodeComponent(raw: string): string | null {
  try {
    return decodeURIComponent(raw.replaceAll('+', ' '))
  } catch {
    return null // fail closed: every caller reads `null` as ambiguous
  }
}

interface Pair {
  readonly rawKey: string
  readonly key: string | null
  readonly value: string | null
}

/** The `&`-joined pairs of a query or urlencoded form text, wire order kept (`''`: no pair at all). */
const pairsOf = (text: string): readonly Pair[] =>
  text === ''
    ? []
    : text.split('&').map(seg => {
        const eq = seg.indexOf('=')
        const rawKey = eq < 0 ? seg : seg.slice(0, eq)
        const value = eq < 0 ? null : decodeComponent(seg.slice(eq + 1))
        return { rawKey, key: decodeComponent(rawKey), value }
      })

/** The slot `name` of an `&`-joined text; `wrap` seals the parts around it into one comparable key. */
function pairSlot(text: string, name: string, wrap: (parts: unknown) => string): SlotReading {
  const pairs = pairsOf(text)
  const keys = pairs.map(p => p.key)
  if (keys.includes(null) || new Set(keys).size !== keys.length) return AMBIGUOUS
  const at = keys.indexOf(name)
  const segs = text === '' ? [] : text.split('&')
  if (at < 0) return { kind: 'absent', rest: wrap(segs) }
  const { rawKey, value } = pairs[at]!
  if (value === null) return AMBIGUOUS
  return {
    kind: 'token',
    token: value,
    frame: wrap([segs.slice(0, at), rawKey, segs.slice(at + 1)]),
    rest: wrap(segs.toSpliced(at, 1)),
  }
}

/** One string value of a JSON text: its object-key path (`null`: under an array) and its raw member span. */
interface JsonStringLeaf {
  readonly path: readonly string[] | null
  readonly value: string
  readonly keyStart: number
  readonly start: number
  readonly end: number
}

const isWs = (c: string | undefined): boolean => c === ' ' || c === '\t' || c === '\n' || c === '\r'

/** Every string value of a JSON text that already parsed, each copy of a repeated key kept. */
function jsonStringLeaves(s: string): readonly JsonStringLeaf[] {
  const out: JsonStringLeaf[] = []
  const stack: { readonly object: boolean; key: string; keyStart: number }[] = []
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i]
    if (ch === '{' || ch === '[') stack.push({ object: ch === '{', key: '', keyStart: -1 })
    else if (ch === '}' || ch === ']') stack.pop()
    else if (ch === '"') {
      let j = i + 1
      while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1
      const text = String(asJson(`[${s.slice(i, j + 1)}]`))
      let k = j + 1
      while (isWs(s[k])) k += 1
      const top = stack.at(-1)
      if (top?.object === true && s[k] === ':') {
        top.key = text
        top.keyStart = i
      } else {
        const path = stack.every(f => f.object) ? stack.map(f => f.key) : null
        out.push({ path, value: text, keyStart: top?.keyStart ?? -1, start: i, end: j + 1 })
      }
      i = j
    }
  }
  return out
}

/** `s` with one whole object member (`"key": value` and one adjoining comma) removed, every other byte kept. */
function withoutMember(s: string, leaf: JsonStringLeaf): string {
  let [from, to] = [leaf.keyStart, leaf.end]
  while (isWs(s[to])) to += 1
  if (s[to] === ',') return s.slice(0, from) + s.slice(to + 1)
  while (from > 0 && isWs(s[from - 1])) from -= 1
  return s[from - 1] === ','
    ? s.slice(0, from - 1) + s.slice(leaf.end)
    : s.slice(0, leaf.keyStart) + s.slice(leaf.end)
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function jsonSlot(
  body: string,
  path: readonly string[],
  wrap: (parts: unknown) => string,
): SlotReading {
  if (body === '') return { kind: 'absent', rest: wrap('') }
  const root = readBodyJson({ body }) // `unread` on a repeated key: never one last-wins fold
  if (path.length === 0 || root.kind !== 'parsed' || !isRecord(root.value)) return AMBIGUOUS
  let node: unknown = root.value
  for (const key of path) {
    if (!isRecord(node)) return AMBIGUOUS
    if (!Object.hasOwn(node, key)) return { kind: 'absent', rest: wrap(body) }
    node = node[key]
  }
  const leaf = jsonStringLeaves(body).find(
    l => l.path?.length === path.length && l.path.every((k, i) => k === path[i]),
  )
  if (typeof node !== 'string' || leaf === undefined || leaf.value !== node) return AMBIGUOUS
  return {
    kind: 'token',
    token: node,
    frame: wrap([body.slice(0, leaf.start), body.slice(leaf.end)]),
    rest: wrap(withoutMember(body, leaf)),
  }
}

const splitTarget = (target: string): readonly [string, string] => {
  const at = target.indexOf('?')
  return at < 0 ? [target, ''] : [target.slice(0, at), target.slice(at + 1)]
}

/** The one lossless reading of `carrier`'s slot on a raw request (module doc). */
export function readRequestSlot(carrier: RequestSlotCarrier, r: SlotRequest): SlotReading {
  const { body, pathAndQuery } = r
  if (body === null || pathAndQuery.includes('#')) return AMBIGUOUS
  switch (carrier.kind) {
    case 'query_param': {
      const [path, query] = splitTarget(pathAndQuery)
      return pairSlot(query, carrier.name, parts => JSON.stringify([path, parts, body]))
    }
    case 'body_field': {
      const wrap = (parts: unknown) => JSON.stringify([pathAndQuery, parts])
      if (carrier.format === 'json') return jsonSlot(body, carrier.path, wrap)
      const [name, ...deeper] = carrier.path
      if (name === undefined || deeper.length > 0 || r.mediaType !== FORM_MEDIA) return AMBIGUOUS
      return pairSlot(body, name, wrap)
    }
    default:
      return unknownCarrier(carrier)
  }
}

/** `without` is `carried`'s request with exactly the slot omitted (both read losslessly). */
export function omitsRequestSlot(
  c: RequestSlotCarrier,
  without: SlotRequest,
  carried: SlotRequest,
): boolean {
  const [w, q] = [readRequestSlot(c, without), readRequestSlot(c, carried)]
  return w.kind === 'absent' && q.kind === 'token' && w.rest === q.rest
}

/** `seg` is the one unpadded base64url spelling of its bytes (no other alphabet, padding or set unused trailing bit). */
const isCanonicalSegment = (seg: string): boolean =>
  Buffer.from(seg, 'base64url').toString('base64url') === seg

/** One canonical base64url JOSE segment decoded to a JSON object, else `null` (non-canonical, repeated key, not an object). */
function joseObject(seg: string): Record<string, unknown> | null {
  const bytes = Buffer.from(seg, 'base64url')
  const text = bytes.toString('utf8')
  // A repeated member is ambiguous: `JSON.parse` folds it last-wins, a first-wins verifier reads the other copy.
  if (
    seg === '' ||
    !isCanonicalSegment(seg) ||
    !Buffer.from(text).equals(bytes) ||
    repeatsJsonKey(text)
  )
    return null
  const v = asJson(text) // undecodable JSON reads `undefined`: no JOSE structure (fail closed)
  return isRecord(v) ? v : null
}

/** A compact JWS's JOSE reading: its `alg`, whether it is signed, and whether its claims set is a JSON object. */
export interface JoseReading {
  /**
   * `alg: none`; `null` when the claims or signature segment is not canonical base64url. A verifier that compares decoded
   * signature bytes accepts a re-spelling of the target's own token, whose digest no served one equals: such a token is
   * neither a signed nor an unsecured forgery, so it witnesses no technique (fail closed).
   */
  readonly unsecured: boolean | null
  readonly signed: boolean
  readonly claimsObject: boolean
}

export function readJws(token: string): JoseReading | null {
  const segs = token.split('.')
  if (segs.length !== 3) return null
  const [header, claims, sig] = segs as [string, string, string]
  const alg = joseObject(header)?.['alg']
  if (typeof alg !== 'string' || alg.trim() === '') return null
  const canonical = isCanonicalSegment(claims) && isCanonicalSegment(sig)
  const unsecured = canonical ? alg.trim().toLowerCase() === 'none' : null
  return {
    unsecured,
    signed: unsecured === false && sig !== '',
    claimsObject: joseObject(claims) !== null,
  }
}

const isJwsChar = (c: number): boolean =>
  (c >= 48 && c <= 57) ||
  (c >= 65 && c <= 90) ||
  (c >= 97 && c <= 122) ||
  c === 45 ||
  c === 46 ||
  c === 95

/** Every compact JWS among the maximal base64url / `.` runs of `text`, a non-canonical one too (it may be the genuine one). */
export function jwsIn(text: string): readonly string[] {
  const out: string[] = []
  for (let i = 0; i < text.length; i += 1) {
    const start = i
    while (i < text.length && isJwsChar(text.charCodeAt(i))) i += 1
    if (i > start && readJws(text.slice(start, i)) !== null) out.push(text.slice(start, i))
  }
  return out
}

/**
 * One compact JWS outside the header plane; `carrier` is `null` when it is no whole value of a representable slot, or not
 * canonical base64url (the broker attests no such header token either).
 */
export interface CarriedJws {
  readonly token: string
  readonly carrier: RequestSlotCarrier | null
}

/** Every compact JWS the request's query and body carry, each copy kept (a repeated key keeps every value). */
export function requestSlotJws(r: SlotRequest): readonly CarriedJws[] {
  const at = (text: string, carrier: RequestSlotCarrier | null): readonly CarriedJws[] =>
    jwsIn(text).map(token => ({
      token,
      carrier: token === text && token.split('.').every(isCanonicalSegment) ? carrier : null,
    }))
  const pairs = (text: string, slot: (name: string) => RequestSlotCarrier) =>
    pairsOf(text).flatMap(p =>
      p.value === null ? [] : at(p.value, p.key === null ? null : slot(p.key)),
    )
  const [path, query] = splitTarget(r.pathAndQuery)
  const target = [...at(path, null), ...pairs(query, name => ({ kind: 'query_param', name }))]
  const body = r.body ?? ''
  if (readBodyJson({ body }).kind === 'parsed')
    return [
      ...target,
      ...jsonStringLeaves(body).flatMap(l =>
        at(l.value, l.path && { kind: 'body_field', path: l.path, format: 'json' }),
      ),
    ]
  return r.mediaType === FORM_MEDIA
    ? [...target, ...pairs(body, name => ({ kind: 'body_field', path: [name], format: 'form' }))]
    : [...target, ...at(body, null)]
}
