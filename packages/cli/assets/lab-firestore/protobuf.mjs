// The messages of the Firestore API as Google's libraries for servers send them: protocol buffers (https://protobuf.dev/programming-guides/
// encoding/). {@link NUMBERS} is the one table of their fields. What kind a field is says the table of the plain calls (`MESSAGES`), so a
// message is read into the very form a plain call has, and judged there. A field that is not in the table is refused.
import { MESSAGES, WORDS } from './messages.mjs'
import { badRequest, notInLab } from './refusals.mjs'

/** A number that may be missing, which Google sends as a message of its own (`google.protobuf.Int32Value`). @param {number} number */
const wrapped = number => ({ wrapped: number })

/**
 * The numbers of the fields, as published in `google/firestore/v1/*.proto` and, for `Status` and the last three, `google/rpc/status.proto`,
 * `google/type/latlng.proto` and `google/protobuf/{timestamp,wrappers}.proto` (https://github.com/googleapis/googleapis).
 * @type {Record<string, Record<string, number | { wrapped: number }>>}
 */
export const NUMBERS = {
  Document: { name: 1, fields: 2, createTime: 3, updateTime: 4 },
  Value: {
    nullValue: 11, booleanValue: 1, integerValue: 2, doubleValue: 3, timestampValue: 10, stringValue: 17, bytesValue: 18,
    referenceValue: 5, geoPointValue: 8, arrayValue: 9, mapValue: 6,
  },
  ArrayValue: { values: 1 },
  MapValue: { fields: 1 },
  DocumentMask: { fieldPaths: 1 },
  Precondition: { exists: 1, updateTime: 2 },

  Write: { update: 1, delete: 2, transform: 6, updateMask: 3, updateTransforms: 7, currentDocument: 4 },
  DocumentTransform: { document: 1, fieldTransforms: 2 },
  FieldTransform: {
    fieldPath: 1, setToServerValue: 2, increment: 3, maximum: 4, minimum: 5, appendMissingElements: 6, removeAllFromArray: 7,
  },

  StructuredQuery: {
    select: 1, from: 2, where: 3, orderBy: 4, startAt: 7, endAt: 8, offset: 6, limit: wrapped(5), findNearest: 9,
  },
  Projection: { fields: 2 },
  FieldReference: { fieldPath: 2 },
  CollectionSelector: { collectionId: 2, allDescendants: 3 },
  Filter: { compositeFilter: 1, fieldFilter: 2, unaryFilter: 3 },
  CompositeFilter: { op: 1, filters: 2 },
  FieldFilter: { field: 1, op: 2, value: 3 },
  UnaryFilter: { op: 1, field: 2 },
  Order: { field: 1, direction: 2 },
  Cursor: { values: 1, before: 2 },
  StructuredAggregationQuery: { structuredQuery: 1, aggregations: 3 },
  Aggregation: { count: 1, sum: 2, avg: 3, alias: 7 },
  Count: { upTo: wrapped(1) },
  OfField: { field: 1 },

  TransactionOptions: { readOnly: 2, readWrite: 3 },
  ReadOnly: { readTime: 2 },
  ReadWrite: { retryTransaction: 1 },

  GetRequest: { name: 1, mask: 2, transaction: 3, readTime: 5 },
  ListRequest: {
    parent: 1, collectionId: 2, pageSize: 3, pageToken: 4, orderBy: 6, mask: 7, transaction: 8, readTime: 10, showMissing: 12,
  },
  BatchGetRequest: { database: 1, documents: 2, mask: 3, transaction: 4, newTransaction: 5, readTime: 7 },
  CommitRequest: { database: 1, writes: 2, transaction: 3 },
  RunQueryRequest: { parent: 1, structuredQuery: 2, transaction: 5, newTransaction: 6, readTime: 7, explainOptions: 10 },
  RunAggregationQueryRequest: {
    parent: 1, structuredAggregationQuery: 2, transaction: 4, newTransaction: 5, readTime: 6, explainOptions: 8,
  },
  BeginTransactionRequest: { database: 1, options: 2 },
  RollbackRequest: { database: 1, transaction: 2 },
  ListCollectionIdsRequest: { parent: 1, pageSize: 2, pageToken: 3, readTime: 4 },

  ListenRequest: { database: 1, addTarget: 2, removeTarget: 3, labels: 4 },
  Target: { query: 2, documents: 3, resumeToken: 4, readTime: 11, targetId: 5, once: 6, expectedCount: wrapped(12) },
  QueryTarget: { parent: 1, structuredQuery: 2 },
  DocumentsTarget: { documents: 2 },
  WriteRequest: { database: 1, streamId: 2, writes: 3, streamToken: 4, labels: 5 },
  ListenResponse: { targetChange: 2, documentChange: 3, documentDelete: 4, documentRemove: 6 },
  TargetChange: { targetChangeType: 1, targetIds: 2, cause: 3, resumeToken: 4, readTime: 6 },
  Status: { code: 1, message: 2 },
  DocumentChange: { document: 1, targetIds: 5, removedTargetIds: 6 },
  DocumentDelete: { document: 1, removedTargetIds: 6, readTime: 4 },
  DocumentRemove: { document: 1, removedTargetIds: 2, readTime: 4 },
  WriteResponse: { streamId: 1, streamToken: 2, writeResults: 3, commitTime: 4 },

  Empty: {},
  ListDocumentsResponse: { documents: 1, nextPageToken: 2 },
  BatchGetResponse: { found: 1, missing: 2, transaction: 3, readTime: 4 },
  CommitResponse: { writeResults: 1, commitTime: 2 },
  WriteResult: { updateTime: 1, transformResults: 2 },
  RunQueryResponse: { document: 1, transaction: 2, readTime: 3, skippedResults: 4, done: 6 },
  RunAggregationQueryResponse: { result: 1, transaction: 2, readTime: 3 },
  AggregationResult: { aggregateFields: 2 },
  BeginTransactionResponse: { transaction: 1 },
  ListCollectionIdsResponse: { collectionIds: 1, nextPageToken: 2 },

  LatLng: { latitude: 1, longitude: 2 },
  Timestamp: { seconds: 1, nanos: 2 },
  Wrapper: { value: 1 },
}

/** @typedef {import('./messages.mjs').Kind} Kind */

/** What a plain call has in its address, and what only this form has. @type {Record<string, Record<string, Kind>>} */
const MORE_KINDS = {
  GetRequest: { name: 'text', mask: 'DocumentMask', transaction: 'bytes', readTime: 'later' },
  ListRequest: {
    parent: 'text', collectionId: 'text', pageSize: 'small', pageToken: 'text', orderBy: 'text', mask: 'DocumentMask',
    transaction: 'bytes', readTime: 'later', showMissing: 'flag',
  },
  BatchGetRequest: { database: 'text' },
  CommitRequest: { database: 'text' },
  RunQueryRequest: { parent: 'text' },
  RunAggregationQueryRequest: { parent: 'text' },
  BeginTransactionRequest: { database: 'text' },
  RollbackRequest: { database: 'text' },
  ListCollectionIdsRequest: { parent: 'text' },
  Timestamp: { seconds: 'whole', nanos: 'small' },
}

/**
 * @typedef {{ field: string, number: number, kind: Kind, isWrapped: boolean }} Field
 * @typedef {{ byName: Map<string, Field>, byNumber: Map<number, Field> }} Form
 */
/** @type {Map<string, Form>} */
const FORMS = new Map(
  Object.entries(NUMBERS).map(([message, numbers]) => {
    const kinds = { ...MESSAGES[message]?.fields, ...MORE_KINDS[message] }
    const fields = Object.entries(numbers).map(([field, given]) => {
      const isWrapped = typeof given === 'object'
      const kind = kinds[field]
      // What decides nothing is read like the rest, and the judge of the plain calls drops it.
      const own = typeof kind === 'object' && 'ignored' in kind ? kind.ignored : kind
      return { field, number: isWrapped ? given.wrapped : given, kind: own, isWrapped }
    })
    return [message, { byName: new Map(fields.map(one => [one.field, one])), byNumber: new Map(fields.map(one => [one.number, one])) }]
  }),
)
/** @param {string} message @returns {Form} */
function formOf(message) {
  const form = FORMS.get(message)
  if (form === undefined) throw new Error(`no numbers for ${message}`)
  return form
}

/** How a value stands on the wire: a whole number of any length, 8 bytes, or bytes after their length. 4 bytes: in no field here. */
const VARINT = 0
const EIGHT = 1
const BYTES = 2
const FOUR = 5

/** The seconds of the first and the last moment that Google's times know, in the years 1 and 9999. */
const FIRST_SECOND = -62_135_596_800
const LAST_SECOND = 253_402_300_799

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
/** @param {Buffer} bytes */
function textIn(bytes) {
  try {
    return utf8.decode(bytes)
  } catch {
    throw badRequest()
  }
}

/** The whole number that begins there, and where it ends. @param {Buffer} bytes @param {number} from @returns {[bigint, number]} */
function varintAt(bytes, from) {
  let at = from
  let value = 0n
  for (let shift = 0n; shift < 70n; shift += 7n) {
    if (at >= bytes.length) throw badRequest()
    const byte = bytes[at++]
    value |= BigInt(byte & 127) << shift
    if (byte < 128) return [BigInt.asUintN(64, value), at]
  }
  throw badRequest()
}
/** A list of whole numbers, which stands in one field ("packed"). @param {Buffer} bytes @returns {Generator<bigint>} */
function* packed(bytes) {
  for (let at = 0; at < bytes.length; ) {
    const [value, end] = varintAt(bytes, at)
    at = end
    yield value
  }
}

/** The fields on the wire, in order: number, form and value. @param {Buffer} bytes @returns {Generator<[number, number, any]>} */
function* wireFields(bytes) {
  let at = 0
  const varint = () => {
    const [value, end] = varintAt(bytes, at)
    at = end
    return value
  }
  const take = (/** @type {number} */ count) => {
    if (count > bytes.length - at) throw badRequest()
    at += count
    return bytes.subarray(at - count, at)
  }
  while (at < bytes.length) {
    const tag = varint()
    const number = Number(tag >> 3n)
    const form = Number(tag & 7n)
    if (number === 0) throw badRequest()
    if (form === VARINT) yield [number, form, varint()]
    else if (form === EIGHT) yield [number, form, take(8)]
    else if (form === BYTES) yield [number, form, take(Number(varint()))]
    else if (form === FOUR) yield [number, form, take(4)]
    else throw badRequest()
  }
}

/** @param {Kind} kind */
function wireFormOf(kind) {
  if (typeof kind !== 'string') return BYTES
  if (kind === 'number') return EIGHT
  return ['flag', 'null', 'whole', 'small'].includes(kind) || Object.hasOwn(WORDS, kind) ? VARINT : BYTES
}

/** @param {Kind} kind of one value, never of many @param {any} raw @returns {unknown} in the form of a plain call */
function readValue(kind, raw) {
  if (typeof kind !== 'string') throw new Error(`unexpected kind ${JSON.stringify(kind)}`)
  if (Object.hasOwn(WORDS, kind)) {
    const word = WORDS[kind].words[Number(raw)]
    if (!word) throw badRequest()
    return word
  }
  switch (kind) {
    case 'flag':
      return raw !== 0n
    case 'null':
      return null
    case 'whole':
      return BigInt.asIntN(64, raw).toString()
    case 'small':
      return Number(BigInt.asIntN(32, raw))
    case 'number': {
      const number = raw.readDoubleLE()
      return Number.isFinite(number) ? number : String(number)
    }
    case 'bytes':
      return raw.toString('base64')
    case 'time': {
      const { seconds = '0', nanos = 0 } = readMessage('Timestamp', raw)
      const second = Number(seconds)
      if (second < FIRST_SECOND || second > LAST_SECOND || nanos < 0 || nanos > 999_999_999) throw badRequest()
      return `${new Date(second * 1000).toISOString().slice(0, 19)}.${String(nanos).padStart(9, '0')}Z`
    }
    case 'text':
    case 'document':
    case 'collection':
    case 'targetDocument':
    case 'targetParent':
      return textIn(raw)
    default:
      return readMessage(kind, raw)
  }
}

/**
 * A message as a plain call has it. A field that stands there twice is refused, unless it is a list.
 * @param {string} message @param {Buffer} bytes @returns {Record<string, any>}
 */
export function readMessage(message, bytes) {
  const { byNumber } = formOf(message)
  const out = Object.create(null)
  for (const [number, form, raw] of wireFields(bytes)) {
    const known = byNumber.get(number)
    if (known === undefined) throw notInLab(`The field number ${number} of ${message}`)
    const { field, kind, isWrapped } = known
    // The judge of the plain calls refuses it by its name.
    if (kind === 'later') {
      out[field] = true
      continue
    }
    const isList = typeof kind === 'object' && 'list' in kind
    const one = isList ? kind.list : kind
    // Whoever writes such a list may also write each number as a field of its own, and a reader takes both.
    if (isList && wireFormOf(one) === VARINT && form === BYTES) {
      for (const number of packed(raw)) (out[field] ??= []).push(readValue(one, number))
      continue
    }
    if (form !== (isWrapped ? BYTES : wireFormOf(one))) throw badRequest()
    if (typeof kind === 'object' && 'map' in kind) {
      const entry = new Map([...wireFields(raw)].map(([at, its, inner]) => {
        if (its !== BYTES || at > 2) throw badRequest()
        return [at, inner]
      }))
      const table = (out[field] ??= Object.create(null))
      table[textIn(entry.get(1) ?? Buffer.alloc(0))] = readValue(kind.map, entry.get(2) ?? Buffer.alloc(0))
    } else if (isList) (out[field] ??= []).push(readValue(one, raw))
    else {
      if (Object.hasOwn(out, field)) throw badRequest()
      out[field] = isWrapped ? unwrapped(kind, raw) : readValue(kind, raw)
    }
  }
  return out
}

/** @param {Kind} kind @param {Buffer} bytes */
function unwrapped(kind, bytes) {
  let value = 0n
  for (const [number, form, raw] of wireFields(bytes)) {
    if (number !== NUMBERS.Wrapper.value || form !== VARINT) throw badRequest()
    value = raw
  }
  return readValue(kind, value)
}

/** @param {bigint | number} value */
function varintOf(value) {
  const bytes = []
  let rest = BigInt.asUintN(64, BigInt(value))
  for (; rest > 127n; rest >>= 7n) bytes.push(Number(rest & 127n) | 128)
  bytes.push(Number(rest))
  return Buffer.from(bytes)
}
/** @param {number} number @param {Buffer} bytes */
const bytesField = (number, bytes) => [varintOf(number * 8 + BYTES), varintOf(bytes.length), bytes]

/** @param {Kind} kind @param {any} value @returns {Buffer} without the length of what has one */
function valueBytes(kind, value) {
  if (typeof kind !== 'string') throw new Error(`unexpected kind ${JSON.stringify(kind)}`)
  if (Object.hasOwn(WORDS, kind)) return varintOf(WORDS[kind].words.indexOf(value))
  switch (kind) {
    case 'flag':
      return varintOf(value ? 1 : 0)
    case 'null':
      return varintOf(0)
    case 'whole':
    case 'small':
      return varintOf(BigInt(value))
    case 'number': {
      const bytes = Buffer.alloc(8)
      bytes.writeDoubleLE(Number(value))
      return bytes
    }
    case 'bytes':
      return Buffer.from(value, 'base64')
    case 'time': {
      const fraction = /\.(\d+)/.exec(value)?.[1] ?? ''
      const seconds = Math.floor(Date.parse(value.replace(/\.\d+/, '')) / 1000)
      return messageBytes('Timestamp', { seconds, nanos: Number(fraction.padEnd(9, '0')) })
    }
    case 'text':
    case 'document':
    case 'collection':
    case 'targetDocument':
    case 'targetParent':
      return Buffer.from(value, 'utf8')
    default:
      return messageBytes(kind, value)
  }
}

/** A message on the wire, from the form a plain call has. @param {string} message @param {Record<string, any>} value @returns {Buffer} */
export function messageBytes(message, value) {
  const { byName } = formOf(message)
  /** @type {Buffer[]} */
  const parts = []
  for (const [name, inner] of Object.entries(value)) {
    const known = byName.get(name)
    if (known === undefined) throw new Error(`no number for ${name} of ${message}`)
    const { number, kind, isWrapped } = known
    if (isWrapped) {
      const own = Buffer.concat([varintOf(NUMBERS.Wrapper.value * 8 + VARINT), valueBytes(kind, inner)])
      parts.push(...bytesField(number, own))
    } else if (typeof kind === 'object' && 'map' in kind)
      for (const [key, one] of Object.entries(inner)) {
        const entry = [...bytesField(1, Buffer.from(key, 'utf8')), ...bytesField(2, valueBytes(kind.map, one))]
        parts.push(...bytesField(number, Buffer.concat(entry)))
      }
    else {
      const isList = typeof kind === 'object' && 'list' in kind
      const [one, all] = isList ? [kind.list, inner] : [kind, [inner]]
      const form = wireFormOf(one)
      if (isList && form === VARINT) parts.push(...bytesField(number, Buffer.concat(all.map(item => valueBytes(one, item)))))
      else for (const item of all) {
        const bytes = valueBytes(one, item)
        parts.push(...(form === BYTES ? bytesField(number, bytes) : [varintOf(number * 8 + form), bytes]))
      }
    }
  }
  return Buffer.concat(parts)
}
