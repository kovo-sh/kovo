/**
 * Wire readings of one host transcript entry for the owner-planted AuthZ core (`composite-authz-adapter.ts`): the request as
 * its server reads it, the answer's leaves and records, and how two requests relate. Pure and sync; it decides no verdict.
 */
import { isBatchOperation, type DecodedOperation } from '../../protocol/operation-ir.ts'
import { isDeepestSmallIntPathSlot } from '../causal/db-row-ownership.ts'
import { hasShareOrGrantInput, isObjectIdKey } from '../fact-graph/predicates.ts'
import type { ReceiptTranscriptEntry } from '../ir/proof-receipt-types.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import { readbackStateFingerprint } from '../support/json-leaves.ts'
import {
  extractRequestAddressSurface,
  type RequestAddressSurface,
} from '../support/object-address.ts'
import { foldRequestHeaders, type AddressRequest } from '../support/object-address-planes.ts'
import {
  decodeEntryCallArgs,
  decodeEntryRequest,
  entryRawPath,
  entryRequestBody,
  entryRequestJson,
  headerPlaneOf,
  isFoldedJsonParam,
} from '../support/protocol-entry-codec.ts'
import { hostPartFields } from '../support/object-binding-prg-mention.ts'
import { jsonText, readResponseJson, walkJson } from '../support/response-json.ts'
import { freshLeaves, setupAuthoredValues } from '../support/value-provenance.ts'

/** One host transcript entry, on the k0 types (a composite receipt's entry is assignable). */
export type Entry = ReceiptTranscriptEntry &
  HydratableEntry & { readonly cleanSession?: boolean; readonly actorRoleLabel?: string | null }

export const hopActor = ({
  step,
  actorPersona = step.actor.handle ?? null,
}: Entry): string | null => actorPersona
export const requestOf = (e: Entry): AddressRequest => {
  const body = entryRequestBody(e)
  const text =
    body.kind === 'wire'
      ? body.text
      : body.kind === 'none'
        ? null
        : body.kind === 'pre_parsed'
          ? JSON.stringify(body.record)
          : ({ kind: 'pre_parsed_lossy' } as const)
  return {
    method: e.step.method.toUpperCase(),
    target: entryRawPath(e),
    headers: foldRequestHeaders(e.step.requestHeaders),
    attestedAuthHeaders: e.wireCredentialProvenance?.vaultHeaderNames ?? [],
    body: text,
  }
}
/** The multipart body the host recorded as its parts, by name (`null`: no such record, or a name sent twice). */
function partsOf(e: Entry): Readonly<Record<string, string>> | null {
  const read = entryRequestBody(e)
  const body = read.kind === 'wire' ? read.text : read.kind === 'pre_parsed' ? read.record : null
  const isMultipart = Object.entries(e.step.requestHeaders ?? {}).some(
    ([k, v]) => k.trim().toLowerCase() === 'content-type' && /^\s*multipart\//i.test(v),
  )
  if (typeof body !== 'string' || !(isMultipart || body.startsWith('--part '))) return null
  const fields = hostPartFields(body) ?? []
  const members = Object.fromEntries(fields.map(f => [f.name, f.value]))
  return fields.length > 0 && Object.keys(members).length === fields.length ? members : null
}
/**
 * `e`'s request as the address planes read it: a recorded part list is one JSON object of its members, and a doubled inner
 * slash names no segment. Two requests are compared by {@link requestOf} instead, as sent.
 */
export function addressedRequestOf(e: Entry): AddressRequest {
  const { headers, target, body, ...rest } = requestOf(e)
  const parts = partsOf(e)
  const [path = '', ...query] = target.split('?')
  const [root = '', first = '', ...inner] = path.split('/')
  const trail = inner.at(-1) === '' ? [''] : []
  const joined = [root, first, ...inner.filter(Boolean), ...trail].join('/')
  const isSplit = first !== '' && inner.length > 0
  const at = [isSplit ? joined : path, ...query].join('?')
  if (parts === null || headers.kind !== 'folded') return { ...rest, headers, target: at, body }
  const entries = new Map([...headers.entries].filter(([k]) => k !== 'content-type'))
  return { ...rest, headers: { ...headers, entries }, target: at, body: JSON.stringify(parts) }
}
/** Every string leaf of a whole JSON response (`null`: absent, cut, repeated keys, or past the walk budget). */
export function responseLeaves(e: Entry): ReadonlySet<string> | null {
  const reading = readResponseJson(e)
  const leaves = new Set<string>()
  const add = (v: unknown): void => void (typeof v === 'string' && leaves.add(v))
  return reading.kind === 'parsed' && walkJson(reading.value, add) === 'complete' ? leaves : null
}
/** Every object of `e`'s whole JSON response that names one of `ids` as its own member. */
export function recordsNaming(
  e: Entry,
  ids: readonly string[],
): readonly Record<string, unknown>[] {
  const reading = readResponseJson(e)
  const found: Record<string, unknown>[] = []
  if (reading.kind !== 'parsed') return found
  const skipObj = (o: Record<string, unknown>): boolean => {
    if (Object.values(o).some(v => ids.includes(String(v)))) found.push(o)
    return false
  }
  return walkJson(reading.value, () => {}, { skipObj }) === 'complete' ? found : []
}
/** Whether member `k` holds one persisted state in both records (volatile members always do). */
export const sameMember = (
  a: Record<string, unknown>,
  b: Record<string, unknown>,
  k: string,
): boolean =>
  readbackStateFingerprint({ json: { [k]: a[k] } }) ===
  readbackStateFingerprint({ json: { [k]: b[k] } })
/**
 * Whether `e` answers `id` as an object's own id: every leaf that carries it is that id whole, under an id member. A bare
 * `key` names an access key as often as an object, so it is no id here. A longer leaf counts only as an `isOwnLink`.
 */
export function answersAsObjectId(
  e: Entry,
  id: string,
  isOwnLink: (leaf: string) => boolean = () => false,
): boolean {
  const reading = readResponseJson(e)
  const readings: boolean[] = []
  const isId = (key: string): boolean => isObjectIdKey(key) && key.toLowerCase() !== 'key'
  const add = (v: unknown, key: string): void => {
    if (typeof v === 'string' && v !== id && isOwnLink(v)) return
    // A credential spelled in another case than the id is the same value.
    if (String(v).toLowerCase().includes(id.toLowerCase()))
      readings.push(String(v) === id && isId(key))
  }
  const whole = reading.kind === 'parsed' && walkJson(reading.value, add) === 'complete'
  return whole && readings.length > 0 && readings.every(Boolean)
}
/** The path segments of a URL or an absolute path (`null`: any other text). */
const linkSegments = (text: string): readonly string[] | null => {
  if (!text.startsWith('/') && !URL.canParse(text)) return null
  const base = 'https://link.invalid'
  return URL.canParse(text, base) ? new URL(text, base).pathname.split('/').slice(1) : null
}
/**
 * Whether `leaf` is a link to the object `id` that hands its holder nothing: `term` does not follow it, or `term` asks for
 * the object under the very collection `setup` created it in, where the link is the object's own address. A link the prober
 * does follow elsewhere (`/s/<id>`, `/join/<id>`) may be what let them in.
 */
export function isOwnLink(leaf: string, id: string, setup: Entry, term: Entry): boolean {
  const segments = linkSegments(leaf)
  const probed = linkSegments(entryRawPath(term))
  const own = [...(linkSegments(entryRawPath(setup)) ?? []), id]
  if (segments === null || probed === null || !segments.includes(id)) return false
  const isFollowed = segments.join('/') === probed.join('/')
  return !isFollowed || own.every((s, i) => s === probed[i])
}
/** An ISO 8601 date or date-time. */
const isIsoInstant = (v: string): boolean => {
  const at = new Date(v)
  return (
    v.length >= 10 && !Number.isNaN(at.getTime()) && at.toISOString().startsWith(v.slice(0, 10))
  )
}
/**
 * Whether two successive answers are one, member by member: only an instant may move, and only forward. No key name excuses
 * a change: a read counter, a used flag or a shortened lifetime shows that reading uses the object up.
 */
export function answersAlike(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (typeof a === 'string' && typeof b === 'string')
    return isIsoInstant(a) && isIsoInstant(b) && Date.parse(a) < Date.parse(b)
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false
  const members = new Map<string, unknown>(Object.entries(b))
  const was = Object.entries(a)
  return (
    Array.isArray(a) === Array.isArray(b) &&
    was.length === members.size &&
    was.every(([k, v]) => members.has(k) && answersAlike(v, members.get(k)))
  )
}
/** The members of `values` that can only be content or an id: prose, or a minted-id shape, never a flag or an enum. */
export const contentOf = (values: readonly string[]): ReadonlySet<string> =>
  freshLeaves({
    authorship: { kind: 'unobserved', suffix: 'request_absent' },
    setupResponseLeaves: new Set(values),
    proberObserved: () => false,
  })

/** A request as its server reads it: where it names an object, and every argument value it sent. */
interface AskedOperation {
  readonly transport: DecodedOperation['transport']
  readonly surface: RequestAddressSurface
  /** Path segments and query values (`address`), body or call arguments (`args`), each as its exact text. */
  readonly address: readonly string[]
  readonly args: readonly string[]
  /** No plane decodes it, so `args` are only the leaves its body shows (`askedVerbatim`). */
  readonly isVerbatim: boolean
}

/** Every leaf of `e`'s request document (`null`: it does not decode or walk whole). */
function documentLeaves(e: Entry): readonly string[] | null {
  const doc = requestDocumentOf(e)
  const leaves: string[] = []
  const walk = walkJson(doc?.json, v => void leaves.push(String(v)))
  return doc !== null && walk === 'complete' ? leaves : null
}
/**
 * `e`'s request JSON, or the members of a recorded part list; the frames of a WebSocket record are one document each, on a
 * line of their own.
 */
export function requestDocumentOf(e: Entry): { readonly json: unknown } | null {
  const parts = partsOf(e)
  if (parts !== null) return { json: parts }
  const [body, wire] = [entryRequestJson(e), entryRequestBody(e)]
  if (body !== null || wire.kind !== 'wire') return body
  const frames = wire.text.split('\n').map(jsonText)
  return frames.length > 1 && !frames.includes(undefined) ? { json: frames } : null
}

/** What a request no plane decodes still shows (a batch, `//rpc`): its body's leaves, and no address. */
export function askedVerbatim(e: Entry): AskedOperation | null {
  const surface = extractRequestAddressSurface(addressedRequestOf(e))
  const args = documentLeaves(e)
  const { transport } = decodeEntryRequest(e)
  return args === null ? null : { transport, surface, address: [], args, isVerbatim: true }
}

/** `e`'s one reading (`null`: a batch, a repeated key, or a plane that does not decode whole). */
export function askedBy(e: Entry): AskedOperation | null {
  const operation = decodeEntryRequest(e)
  const { transport } = operation
  const surface = extractRequestAddressSurface(addressedRequestOf(e))
  const body = requestDocumentOf(e)
  if (body === null || surface.kind === 'undecidable' || isBatchOperation(operation)) return null
  const on = (...planes: readonly string[]): readonly string[] =>
    surface.slots.filter(s => planes.includes(s.carrier.plane)).map(s => s.exact)
  const address = on('path', 'query')
  if (transport === 'rest')
    return { transport, surface, address, args: on('body_json', 'form'), isVerbatim: false }
  const call = decodeEntryCallArgs(e, operation)
  const args: string[] = []
  const walk = walkJson(call.args, v => void args.push(String(v)))
  const whole = call.decodeSucceeded && walk === 'complete'
  return whole ? { transport, surface, address, args, isVerbatim: false } : null
}
/** The `ids` the request names as its exact leaf target; a REST body only references an object. */
export function targetsOf(asked: AskedOperation, ids: readonly string[]): readonly string[] {
  const { transport, surface, address, args, isVerbatim } = asked
  const isQuery = (v: string): boolean =>
    surface.kind === 'decoded' &&
    surface.slots.some(s => s.exact === v && s.carrier.plane === 'query')
  return ids.filter(v => {
    if (transport !== 'rest' || isVerbatim) return args.includes(v)
    const once = address.filter(x => x === v).length === 1
    return once && (isQuery(v) || isDeepestSmallIntPathSlot(surface, v))
  })
}

/** One origin and one non-credential header plane (either side unrecorded: unbound). */
export const onSamePlane = (a: Entry, b: Entry): boolean =>
  bindEvidence([
    { dimension: 'origin', claim: a.origin ?? null, citation: b.origin ?? null },
    { dimension: 'requestPlane', claim: headerPlaneOf(a), citation: headerPlaneOf(b) },
  ]).bound
export const sameWireRequest = (a: Entry, b: Entry): boolean => {
  const [x, y] = [requestOf(a), requestOf(b)]
  const headers = ({ headers: p }: AddressRequest): string | null =>
    p.kind === 'folded' ? JSON.stringify([...p.entries].sort()) : null
  return (
    onSamePlane(a, b) &&
    x.method === y.method &&
    x.target === y.target &&
    JSON.stringify(x.body) === JSON.stringify(y.body) &&
    headers(x) !== null &&
    headers(x) === headers(y)
  )
}

/** The members `e`'s request sent, call arguments, JSON or form (`null`: a body that does not decode whole). */
export function sentMembers(e: Entry): Readonly<Record<string, unknown>> | null {
  const body = requestDocumentOf(e)
  const operation = decodeEntryRequest(e)
  if (operation.transport !== 'rest') {
    const { args, decodeSucceeded } = decodeEntryCallArgs(e, operation)
    return decodeSucceeded && args !== null && typeof args === 'object' && !Array.isArray(args)
      ? (args as Record<string, unknown>)
      : null
  }
  if (body === null) return null
  if (body.json !== undefined)
    return typeof body.json === 'object' && !Array.isArray(body.json)
      ? (body.json as Record<string, unknown> | null)
      : null
  const surface = extractRequestAddressSurface(addressedRequestOf(e))
  if (surface.kind === 'undecidable') return null
  const pairs = surface.slots.flatMap(({ carrier: c, exact }) =>
    c.plane === 'form' ? [[c.foldedKey, exact] as const] : [],
  )
  return Object.fromEntries(pairs)
}

/**
 * The flags `e`'s request sets that may open the object it creates: every boolean member (a form or a part list spells it
 * `true` or `false`, a checked box `on`) but one the share reading knows to close it: the opposite value would share. Each
 * as `member=value`; `null`: the body does not walk whole.
 */
export function openingFlagsOf(e: Entry): readonly string[] | null {
  const body = requestDocumentOf(e)
  const flags: string[] = []
  const add = (v: unknown, key: string): void => {
    const isSet = v === true || v === 'true' || v === 'on'
    if (!isSet && v !== false && v !== 'false') return
    if (!hasShareOrGrantInput({ requestJson: { [key]: !isSet } })) flags.push(`${key}=${isSet}`)
  }
  const sent = body !== null && body.json === undefined ? sentMembers(e) : body?.json
  return body !== null && walkJson(sent ?? undefined, add) === 'complete' ? flags.sort() : null
}

/** The prose and minted-id values the owner's create sent (never a flag, an enum or a short name). */
export const plantedContentOf = (setup: Entry): ReadonlySet<string> =>
  contentOf(askedBy(setup)?.args ?? documentLeaves(setup) ?? [])

/** Whether every value `e` sent can be read: none is a JSON-shaped text no strict reader decodes (a lenient server may). */
export function isWhollyRead(e: Entry): boolean {
  const surface = extractRequestAddressSurface(addressedRequestOf(e))
  if (surface.kind === 'undecidable') return documentLeaves(e) !== null
  return !surface.slots.some(
    s => (s.carrier.plane === 'query' || s.carrier.plane === 'form') && isFoldedJsonParam(s.exact),
  )
}

/** The prose `e` answered: with no request body recorded, all that says what its owner planted. */
export const answeredProseOf = (e: Entry): ReadonlySet<string> =>
  contentOf([...(responseLeaves(e) ?? [])].filter(v => v.trim().includes(' ')))

/** Whether the create sent `v` as member `k`: an authored word, long enough to be no code (`setupAuthoredValues`). */
export const sentAuthoredWord = (
  planned: Readonly<Record<string, unknown>> | null,
  k: string,
  v: string,
): boolean =>
  planned !== null &&
  Object.hasOwn(planned, k) &&
  planned[k] === v &&
  setupAuthoredValues({
    authorship: { kind: 'observed', leaves: new Set([v]) },
    setupResponseLeaves: new Set(),
    proberObserved: () => false,
  }).size > 0

export const onSameOrigin = (a: Entry, b: Entry): boolean =>
  bindEvidence([{ dimension: 'origin', claim: a.origin ?? null, citation: b.origin ?? null }]).bound
