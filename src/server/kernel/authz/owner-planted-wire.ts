/**
 * Wire readings of one host transcript entry for the owner-planted AuthZ core (`composite-authz-adapter.ts`): the request as
 * its server reads it, the answer's leaves and records, and how two requests relate. Pure and sync; it decides no verdict.
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  inspectGraphqlRequestSlots,
  isBatchOperation,
  type DecodedOperation,
} from '../../protocol/operation-ir.ts'
import { isDeepestSmallIntPathSlot } from '../causal/db-row-ownership.ts'
import { hasShareOrGrantInput, isObjectIdKey } from '../fact-graph/predicates.ts'
import type { ReceiptTranscriptEntry } from '../ir/proof-receipt-types.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import { isDecimalIntKey } from '../support/carries-token.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import { readbackStateFingerprint } from '../support/json-leaves.ts'
import {
  extractRequestAddressSurface,
  type RequestAddressSurface,
} from '../support/object-address.ts'
import {
  foldRequestHeaders,
  type AddressRequest,
  type AddressSlot,
} from '../support/object-address-planes.ts'
import {
  decodeEntryCallArgs,
  decodeEntryRequest,
  entryRawPath,
  entryRequestBody,
  entryRequestJson,
  headerPlaneOf,
  isFoldedJsonParam,
  isProtocolSucceedingEntry,
  toEntryReqInput,
} from '../support/protocol-entry-codec.ts'
import { hostPartFields } from '../support/host-part-fields.ts'
import { jsonText, readResponseJson, walkJson } from '../support/response-json.ts'
import { freshLeaves, setupAuthoredValues } from '../support/value-provenance.ts'
import { isVolatileStateKey, snakeKey } from '../support/volatile-state-keys.ts'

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
/** The runs of ASCII digits of `v`, each without its leading zeros: the numerals a reader may take from it. */
const numeralsIn = (v: string): readonly string[] =>
  Array.from(v, ch => (ch >= '0' && ch <= '9' ? ch : ' '))
    .join('')
    .split(' ')
    .map(run => run.slice([...run].findIndex(ch => ch !== '0')))
/**
 * Whether the answered leaf `v` carries `id`. A decimal id is a numeral: it is carried where it stands whole (`41`, `/s/41`,
 * `inv41x`, `0041`), never by digits of a longer run (`1412`), of another JSON number or of an ISO instant. Any other id is
 * carried by any text that holds it, in any case: a credential spelled in another case than the id is the same value.
 */
const carriesId = (v: unknown, id: string): boolean => {
  if (!isDecimalIntKey(id)) return String(v).toLowerCase().includes(id.toLowerCase())
  if (typeof v !== 'string') return String(v) === id
  return !isIsoInstant(v) && numeralsIn(v).includes(id)
}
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
    if (carriesId(v, id)) readings.push(String(v) === id && isId(key))
  }
  const whole = reading.kind === 'parsed' && walkJson(reading.value, add) === 'complete'
  return whole && readings.length > 0 && readings.every(Boolean)
}
/** The path segments of a URL or an absolute path (`null`: any other text). */
export const linkSegments = (text: string): readonly string[] | null => {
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
/** A calendar date, alone or with a clock and its zone or numeric offset. */
const INSTANT =
  // @syntactic-regex: wire-grammar RFC 3339 — full-date or date-time, its seconds and its offset colon optional
  /^\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?: ?(?:[Zz]|UTC|[+-]\d{2}:?\d{2}))?)?$/
/** An ISO 8601 date or date-time. Its date is a real one where its own clock stands, not necessarily the UTC date. */
const isIsoInstant = (v: string): boolean => {
  if (!INSTANT.test(v) || Number.isNaN(Date.parse(v))) return false
  const day = new Date(`${v.slice(0, 10)}T00:00:00Z`)
  return !Number.isNaN(day.getTime()) && day.toISOString().startsWith(v.slice(0, 10))
}
/** Seconds since 1970 reached this in 2001: no counter, quota or lifetime does. */
const EPOCH_FLOOR_SEC = 1_000_000_000
const hasSpace = (v: string): boolean => [...v].some(ch => ch.trim() === '')
/**
 * Whether member `k` names the exchange itself (`request_id`, `traceId`): volatile only as an id, for its stem alone is not.
 * A revision tag, a nonce or a `last_seen_id` is what a read may have moved.
 */
function isExchangeIdKey(k: string): boolean {
  const key = snakeKey(k)
  return key.endsWith('_id') && isVolatileStateKey(key) && !isVolatileStateKey(key.slice(0, -3))
}
/**
 * Whether member `k` names a revision (`version`, `etag`, `nonce`): volatile only as the whole name, where a clock's stays
 * volatile at the end of a longer one (`server_time`). It says the record moved, though it is spelled as an instant.
 */
function isRevisionKey(k: string): boolean {
  const key = snakeKey(k)
  return isVolatileStateKey(key) && !isVolatileStateKey(`of_${key}`)
}
/** Whether member `k` moved as one only a response carries: a clock that ran on, or one minted exchange id in another's place. */
function isPerResponse(a: unknown, b: unknown, k: string): boolean {
  if (typeof a === 'number' && typeof b === 'number') return a >= EPOCH_FLOOR_SEC && a < b
  if (!isExchangeIdKey(k)) return false
  const isMinted = (v: unknown): boolean =>
    typeof v === 'string' && !hasSpace(v) && contentOf([v]).size > 0
  return isMinted(a) && isMinted(b)
}
type RecordTest = (o: Record<string, unknown>) => boolean
/** `isOwn`: which object is the record itself; `null`: `a` and `b` are the record, or lie inside it. `key`: their member. */
function alike(a: unknown, b: unknown, isOwn: RecordTest | null, key = ''): boolean {
  if (a === b) return true
  if (isRevisionKey(key)) return JSON.stringify(a) === JSON.stringify(b)
  if (typeof a === 'string' && typeof b === 'string' && isIsoInstant(a) && isIsoInstant(b))
    return Date.parse(a) < Date.parse(b)
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object')
    return isOwn !== null && isPerResponse(a, b, key)
  const [x, y] = [a as Record<string, unknown>, b as Record<string, unknown>]
  const inside = isOwn === null || isOwn(x) || isOwn(y) ? null : isOwn
  const members = new Map<string, unknown>(Object.entries(y))
  const was = Object.entries(x)
  return (
    Array.isArray(a) === Array.isArray(b) &&
    was.length === members.size &&
    was.every(([k, v]) => members.has(k) && alike(v, members.get(k), inside, k))
  )
}
/**
 * Whether two successive answers are one, member by member: only an instant may move, and only forward. No key name excuses
 * a change: a read counter, a used flag or a shortened lifetime shows that reading uses the object up.
 */
export const answersAlike = (a: unknown, b: unknown): boolean => alike(a, b, null)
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
  /**
   * Path segments and query values (`address`), body or call arguments (`args`), each as its exact text. A REST body member
   * that repeats the address id as the object's own is left out of `args`: `address` holds it. One that names another id than
   * the address does (`PUT /notes/41` with `{"id":40}`) stays, so that request never lines up with a true echo.
   */
  readonly address: readonly string[]
  readonly args: readonly string[]
  /** `args` with the own-id echoes kept: every value the body or the call sent, for a reader that must not miss one. */
  readonly sent: readonly string[]
  /** Every member name of the request document at any depth, lower-case; an array position is none (`null`: unread). */
  readonly memberNames: readonly string[] | null
  /** The digest that alone names the stored document a call runs ({@link operationDigestOf}). */
  readonly operationDigest: string | null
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

/** The member names of a request document (`null`: it holds a JSON body the document does not show, or does not walk whole). */
function memberNamesOf(
  surface: RequestAddressSurface,
  json: unknown,
): AskedOperation['memberNames'] {
  const names: string[] = []
  const skipObj = (o: Record<string, unknown>): boolean => {
    names.push(...Object.keys(o).map(k => k.toLowerCase()))
    return false
  }
  const isUnshown =
    json === undefined &&
    surface.kind === 'decoded' &&
    surface.slots.some(s => s.carrier.plane === 'body_json')
  return !isUnshown && walkJson(json, () => {}, { skipObj }) === 'complete' ? names : null
}
/**
 * The SHA-256 digest of a persisted GraphQL call that sends no document. The codec makes it the operation key, and a control
 * must carry the terminal's key, so it is one value in both requests: it cannot name the object that differs between them.
 * Beside a document the key is the document's, so the digest is not bound and stays a value like any other.
 */
function operationDigestOf(e: Entry, { transport }: DecodedOperation): string | null {
  if (transport !== 'graphql') return null
  const slots = inspectGraphqlRequestSlots(toEntryReqInput(e)) ?? []
  const [slot] = slots
  return slots.length === 1 && slot?.type === 'persisted' ? slot.persistedHash : null
}

/** What a request no plane decodes still shows (a batch, `//rpc`): its body's leaves, and no address. */
export function askedVerbatim(e: Entry): AskedOperation | null {
  const surface = extractRequestAddressSurface(addressedRequestOf(e))
  const args = documentLeaves(e)
  const { transport } = decodeEntryRequest(e)
  const unread = { memberNames: null, operationDigest: null, isVerbatim: true }
  return args === null ? null : { transport, surface, address: [], args, sent: args, ...unread }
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
  const memberNames = memberNamesOf(surface, body.json)
  const operationDigest = operationDigestOf(e, operation)
  const read = { transport, surface, address, memberNames, operationDigest, isVerbatim: false }
  if (transport === 'rest') {
    const sent = surface.slots.filter(s => bodyMemberOf(s) !== null)
    const args = sent.filter(s => !isOwnIdEcho(surface, s))
    return { ...read, args: args.map(s => s.exact), sent: sent.map(s => s.exact) }
  }
  const call = decodeEntryCallArgs(e, operation)
  const args: string[] = []
  const walk = walkJson(call.args, v => void args.push(String(v)))
  const whole = call.decodeSucceeded && walk === 'complete'
  return whole ? { ...read, args, sent: args } : null
}
/** The member a body slot sits under, lower-case (`null`: a path, query or header slot). */
const bodyMemberOf = ({ carrier: c }: AddressSlot): string | null =>
  c.plane === 'body_json'
    ? c.slotPath.toLowerCase()
    : c.plane === 'form'
      ? c.foldedKey.toLowerCase()
      : null
/**
 * The body members that repeat the address id `v` as the object's own. A query id is repeated only under its own name: any
 * other pair (`?acting_team_id=41` with `{"id":41}`) may name two objects. A path id is repeated by its record's `id`
 * (`note.id` under `/notes/41`), by a root member typed by the path's own collection (`note_id`, `noteId`), and by a root
 * `id` or `_id` only where the path ends: under `/notes/41/team` that is the team's.
 */
function ownIdMembersOf(surface: RequestAddressSurface, v: string): readonly string[] {
  if (surface.kind !== 'decoded') return []
  const path = surface.slots.filter(s => s.carrier.plane === 'path')
  return surface.slots.flatMap(({ carrier: c, exact }) => {
    if (exact !== v) return []
    if (c.plane === 'query') return [c.foldedKey]
    if (c.plane !== 'path') return []
    const collection = path[path.findIndex(s => s.carrier === c) - 1]?.exact.toLowerCase() ?? ''
    const one = collection.endsWith('s') ? collection.slice(0, -1) : ''
    const words = one.replaceAll('-', '_')
    const typed = one === '' ? [] : [`${one}.id`, `${words}_id`, `${words.replaceAll('_', '')}id`]
    return [...(c.terminal ? ['id', '_id'] : []), `${collection}.id`, ...typed]
  })
}
/** Whether body slot `s` only repeats an address id as that object's own ({@link ownIdMembersOf}). */
const isOwnIdEcho = (surface: RequestAddressSurface, s: AddressSlot): boolean => {
  const member = bodyMemberOf(s)
  return member !== null && ownIdMembersOf(surface, s.exact).includes(member)
}
/**
 * Whether a query, form or JSON member name holds `v` (`{"acting_teams":{"41":true}}`, `?team41=1`): it may name a second
 * object, and no list of values shows it. Any name that holds `v` counts, for a sibling's request is told by its text. The
 * position of an array element is no name: no request spells it (`items[1].sku` for the object `1`).
 */
const isInMemberName = ({ surface, memberNames }: AskedOperation, v: string): boolean => {
  if (surface.kind !== 'decoded' || memberNames === null) return true
  const params = surface.slots.flatMap(({ carrier: c }) =>
    c.plane === 'query' || c.plane === 'form' ? [c.foldedKey] : [],
  )
  return [...memberNames, ...params].some(name => name.includes(v.toLowerCase()))
}
/**
 * Whether a call's address and body hold `v` once: a tenant in the endpoint's path (`/teams/41/rpc`) or in a member beside
 * the arguments (GraphQL `extensions`) is a second object, and `args` does not show it. A longer text among `args` is
 * compared whole there, so it does not count. The slots are counted: a codec may list one GraphQL variable twice in `args`.
 * The digits of the call's own `operationDigest` name nothing.
 */
const isNamedOnce = ({ surface, args, operationDigest }: AskedOperation, v: string): boolean =>
  surface.kind === 'decoded' &&
  surface.slots
    .filter(s => s.carrier.plane !== 'header' && s.exact !== operationDigest)
    .filter(s => s.exact === v || !args.includes(s.exact))
    .reduce((n, s) => n + s.exact.split(v).length - 1, 0) <= 1
/**
 * The `ids` the request names as its exact leaf target. A REST body only references an object: one that repeats the address
 * id as the object's own (`PUT /notes/41` with `{"id":41}`) says nothing new, but the same value under any other member
 * (`acting_team_id`), inside a member name, or a second time in a call ({@link isNamedOnce}) names a second object. A refusal
 * may be about that one, so the request has no one target.
 */
export function targetsOf(asked: AskedOperation, ids: readonly string[]): readonly string[] {
  const { transport, surface, address, args, isVerbatim } = asked
  if (isVerbatim) return ids.filter(v => args.includes(v))
  if (surface.kind !== 'decoded') return []
  if (transport !== 'rest')
    return ids.filter(v => args.includes(v) && isNamedOnce(asked, v) && !isInMemberName(asked, v))
  const unechoed = { ...surface, slots: surface.slots.filter(s => bodyMemberOf(s) === null) }
  return ids.filter(v => {
    if (address.filter(x => x === v).length !== 1) return false
    const named = surface.slots.filter(s => s.exact === v && bodyMemberOf(s) !== null)
    const isQuery = surface.slots.some(s => s.exact === v && s.carrier.plane === 'query')
    return (
      named.every(s => isOwnIdEcho(surface, s)) &&
      !isInMemberName(asked, v) &&
      (isQuery || isDeepestSmallIntPathSlot(unechoed, v))
    )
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

/** Whether any text or decoded leaf of `e`'s answer carries one of `values`. */
export const showsAny = (e: Entry, values: readonly string[]): boolean => {
  const sought = values.map(v => v.toLowerCase())
  // The decoded leaves too: a JSON encoder may escape what the owner wrote.
  return [e.step.body ?? '', ...(responseLeaves(e) ?? [])].some(shown =>
    sought.some(v => shown.toLowerCase().includes(v)),
  )
}
/** The answer's whole text when it is no JSON at all: a page, a note, a file (`null`: JSON-shaped, cut or empty). */
export function plainTextOf(e: Entry): string | null {
  const isCut =
    readResponseJson(e).kind !== 'absent' || carriesBrokerCutMark(e.step.responseHeaders)
  return isCut ? null : e.step.body?.trim() || null
}

/**
 * Whether reading the object `setup` created neither removes nor changes it: `reads` (at least two) follow each other
 * strictly between the create and `to`, and each serves the object in one state. One served read may use the object up. An
 * answer serves it as a record that names one of `ids`, or, with no id of its own, as what the owner wrote: a stub that says
 * neither is no reading of it. Beside the record, a member only the response carries may move ({@link isPerResponse}), when
 * the state fingerprint does not count it as state either; inside it, only an instant may.
 */
export function survivesReading<E extends Entry>(
  reads: readonly E[],
  ids: readonly string[],
  { setup, to, before }: { setup: E; to: E; before: (a: E, b: E) => boolean },
): boolean {
  const inTurn = [...reads].sort((a, b) => (before(a, b) ? -1 : before(b, a) ? 1 : 0))
  const chain = [setup, ...inTurn, to]
  // Prose the create only answered (a notice) is the owner's own only when no request body says what they wrote.
  const isUnsaid = entryRequestBody(setup).kind === 'none'
  const written = isUnsaid ? answeredProseOf(setup) : plantedContentOf(setup)
  const planned = sentMembers(setup)
  const isWritten = (k: string, v: unknown): boolean =>
    typeof v === 'string' &&
    (written.has(v.trim().toLowerCase()) || sentAuthoredWord(planned, k, v))
  const isOwn: RecordTest = o =>
    Object.entries(o).some(([k, v]) => ids.includes(String(v)) || isWritten(k, v))
  const isServed = (e: E): boolean => {
    const text = plainTextOf(e)?.toLowerCase()
    if (text !== undefined) return [...written].some(v => text.includes(v))
    let isFound = false
    const skipObj = (o: Record<string, unknown>): boolean => {
      isFound ||= isOwn(o)
      return false
    }
    const reading = readResponseJson(e)
    const walk = reading.kind === 'parsed' && walkJson(reading.value, () => {}, { skipObj })
    return walk === 'complete' && isFound
  }
  const isOneState = (a: E, b: E): boolean => {
    const [was, now] = [readResponseJson(a), readResponseJson(b)]
    if (was.kind !== 'parsed' || now.kind !== 'parsed')
      return plainTextOf(a) !== null && plainTextOf(a) === plainTextOf(b)
    return (
      readbackStateFingerprint(a.step) === readbackStateFingerprint(b.step) &&
      alike(was.value, now.value, isOwn)
    )
  }
  return (
    inTurn.length >= 2 &&
    chain.every((e, i) => i === 0 || before(chain[i - 1]!, e)) &&
    inTurn.every(e => isProtocolSucceedingEntry(e) && isServed(e)) &&
    inTurn.every((e, i) => isOneState(inTurn[i - 1] ?? e, e))
  )
}

/** The runs of ASCII letters and digits of lower-case `v`. */
const wordsIn = (v: string): readonly string[] => {
  const isWordChar = (ch: string): boolean => (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
  return Array.from(v, ch => (isWordChar(ch) ? ch : ' '))
    .join('')
    .split(' ')
    .filter(Boolean)
}
/** Every leaf of a JSON answer, a number too, or the text as served. */
function shownText(e: Entry): string {
  const reading = readResponseJson(e)
  const leaves: string[] = []
  if (reading.kind !== 'parsed') return e.step.body ?? ''
  const walk = walkJson(reading.value, v => void leaves.push(String(v)))
  return walk === 'complete' ? leaves.join('\n') : (e.step.body ?? '')
}

/** Fewer letters than this say nothing of a value (the floor `setupAuthoredValues` sets for an authored word). */
const EXCERPT_FLOOR_CHARS = 4
/**
 * Whether the page words `shown` hold `v` or an excerpt of it: all its words, or enough of them to tell it by. A cut may
 * end inside a word. A letter outside ASCII may be escaped in any way, so a value that holds one counts as shown.
 */
function showsExcerpt(shown: ReadonlySet<string>, v: string): boolean {
  const words = [...new Set(wordsIn(v.toLowerCase()))]
  // @syntactic-regex: wire-grammar Unicode general categories L and N, less the ASCII ones `wordsIn` reads
  const isBeyondAscii = /[^\P{L}a-z]|[^\P{N}0-9]/u.test(v.toLowerCase())
  const cut = [...shown].filter(w => w.length >= EXCERPT_FLOOR_CHARS)
  const seen = words.filter(word => shown.has(word) || cut.some(w => word.startsWith(w)))
  const letters = seen.reduce((n, word) => n + word.length, 0)
  return isBeyondAscii || seen.length === words.length || letters >= EXCERPT_FLOOR_CHARS
}

/**
 * Whether `e` only hands back a link its own request sent (a login page and its return address): the request names no
 * object, for each of `ids` sits inside a link it passes along, and the answer shows neither a record of the object nor
 * any of what the owner wrote, a cut excerpt too (a public link preview). Each word of a value is sought on its own, for a
 * page may escape what stands between them; so a page that shares a longer word with the object is no pure echo either.
 */
export function echoesOwnLink(e: Entry, ids: readonly string[], setup: Entry): boolean {
  const asked = askedBy(e)
  if (asked === null || ids.some(id => entryRawPath(e).split('?')[0]!.includes(id))) return false
  const carriers = [...asked.address, ...asked.args].filter(v => ids.some(id => v.includes(id)))
  const isLink = (v: string): boolean =>
    !ids.includes(v) && linkSegments(v)?.some(s => ids.includes(s)) === true
  if (carriers.length === 0 || !carriers.every(isLink)) return false
  const leaves = responseLeaves(e)
  const shown = (leaves === null ? plainTextOf(e) : [...leaves].join('\n'))?.toLowerCase()
  if (shown === undefined || recordsNaming(e, ids).length > 0) return false
  const written = [...plantedContentOf(setup), ...answeredProseOf(setup)]
  if (written.some(v => wordsIn(v).every(word => shown.includes(word)))) return false
  // A short word or an amount the owner sent, or a value the create minted, is the object's too, wherever it stands as words
  // of its own beside the link. A value with no such word cannot be sought, so it counts as shown. A minted id is no text to
  // excerpt: it counts whole.
  const sent = askedBy(setup)?.args ?? documentLeaves(setup)
  if (sent === null) return false
  const minted = [...contentOf([...(responseLeaves(setup) ?? [])])]
  const beside = carriers
    .flatMap(v => [v, encodeURIComponent(v)])
    .reduce((text, link) => text.replaceAll(link.toLowerCase(), ' '), shownText(e).toLowerCase())
  // An amount may be grouped, or its cents set off: `48,200.00`, `48.200,00`, `482.00`.
  const [noComma, noPoint] = [beside.replaceAll(',', ''), beside.replaceAll('.', '')]
  const texted = [beside, noComma, noPoint, noComma.replaceAll('.', '')]
  const words = new Set(texted.flatMap(wordsIn))
  const isFlag = (v: string): boolean =>
    v.trim() === '' || v === 'true' || v === 'false' || v === 'null'
  const isOwnId = (v: string): boolean => ids.some(id => v.includes(id.toLowerCase()))
  const texts = [...sent.filter(v => !isFlag(v)), ...minted.filter(hasSpace)]
  const mintedIds = minted.filter(v => !hasSpace(v) && !isOwnId(v))
  return !(
    texts.some(v => showsExcerpt(words, v)) ||
    mintedIds.some(v => wordsIn(v).every(word => words.has(word)))
  )
}
