// The messages of the Firestore API (`google.firestore.v1`, https://firestore.googleapis.com/$discovery/rest?version=v1) as far as the
// lab's calls use them, and the one reader of them, for what an app sends and for what the emulator answers. A message is read into a
// new one, field by field: what is not named here does not get through, in either direction.
import { badPayload, badRequest, invalid, notInLab } from './refusals.mjs'

/**
 * @typedef {string | { list: string } | { map: string }} Kind a plain kind of {@link PLAIN}, a word of {@link WORDS} or a message of
 *   {@link MESSAGES}; many of one; or a table of them by free names
 * @typedef {{ fields: Record<string, Kind>, oneOf: Record<string, string[]> }} Message `oneOf`: of these fields at most one may stand
 */

/** @param {string} kind */
const list = kind => ({ list: kind })
/** @param {string} kind */
const map = kind => ({ map: kind })
/** The API knows the field and the lab has nothing for it yet. */
const LATER = 'later'
/** Only the emulator says it, and it does not go on to the app. */
const DROPPED = 'dropped'

/** @param {Record<string, Kind>} fields @param {Record<string, string[]>} [oneOf] @returns {Message} */
const message = (fields, oneOf = {}) => ({ fields, oneOf })
/** A message of which only one field may stand. @param {string} name @param {Record<string, Kind>} fields */
const choice = (name, fields) => message(fields, { [name]: Object.keys(fields) })

/** @type {Record<string, Message>} */
const MESSAGES = {
  Document: message({ name: 'document', fields: map('Value'), createTime: 'time', updateTime: 'time' }),
  Value: choice('value_type', {
    nullValue: 'null', booleanValue: 'flag', integerValue: 'whole', doubleValue: 'number', timestampValue: 'time', stringValue: 'text',
    bytesValue: 'bytes', referenceValue: 'text', geoPointValue: 'LatLng', arrayValue: 'ArrayValue', mapValue: 'MapValue',
  }),
  LatLng: message({ latitude: 'number', longitude: 'number' }),
  ArrayValue: message({ values: list('Value') }),
  MapValue: message({ fields: map('Value') }),
  DocumentMask: message({ fieldPaths: list('text') }),
  Precondition: choice('condition_type', { exists: 'flag', updateTime: 'time' }),

  Write: message(
    {
      update: 'Document', delete: 'document', verify: 'document', transform: 'DocumentTransform', updateMask: 'DocumentMask',
      updateTransforms: list('FieldTransform'), currentDocument: 'Precondition',
    },
    { operation: ['update', 'delete', 'verify', 'transform'] },
  ),
  DocumentTransform: message({ document: 'document', fieldTransforms: list('FieldTransform') }),
  FieldTransform: message(
    {
      fieldPath: 'text', setToServerValue: 'ServerValue', increment: 'Value', maximum: 'Value', minimum: 'Value',
      appendMissingElements: 'ArrayValue', removeAllFromArray: 'ArrayValue',
    },
    { transform_type: ['setToServerValue', 'increment', 'maximum', 'minimum', 'appendMissingElements', 'removeAllFromArray'] },
  ),

  StructuredQuery: message({
    select: 'Projection', from: list('CollectionSelector'), where: 'Filter', orderBy: list('Order'), startAt: 'Cursor', endAt: 'Cursor',
    offset: 'small', limit: 'small', findNearest: LATER,
  }),
  Projection: message({ fields: list('FieldReference') }),
  FieldReference: message({ fieldPath: 'text' }),
  CollectionSelector: message({ collectionId: 'text', allDescendants: 'flag' }),
  Filter: choice('filter_type', { compositeFilter: 'CompositeFilter', fieldFilter: 'FieldFilter', unaryFilter: 'UnaryFilter' }),
  CompositeFilter: message({ op: 'CompositeOperator', filters: list('Filter') }),
  FieldFilter: message({ field: 'FieldReference', op: 'FieldOperator', value: 'Value' }),
  UnaryFilter: message({ op: 'UnaryOperator', field: 'FieldReference' }),
  Order: message({ field: 'FieldReference', direction: 'Direction' }),
  Cursor: message({ values: list('Value'), before: 'flag' }),
  StructuredAggregationQuery: message({ structuredQuery: 'StructuredQuery', aggregations: list('Aggregation') }),
  Aggregation: message({ alias: 'text', count: 'Count', sum: 'OfField', avg: 'OfField' }, { operator: ['count', 'sum', 'avg'] }),
  Count: message({ upTo: 'whole' }),
  OfField: message({ field: 'FieldReference' }),

  TransactionOptions: choice('mode', { readOnly: 'ReadOnly', readWrite: 'ReadWrite' }),
  ReadOnly: message({ readTime: LATER }),
  ReadWrite: message({ retryTransaction: 'bytes' }),

  BatchGetRequest: message({
    documents: list('document'), mask: 'DocumentMask', transaction: 'bytes', newTransaction: 'TransactionOptions', readTime: LATER,
  }),
  CommitRequest: message({ writes: list('Write'), transaction: 'bytes' }),
  RunQueryRequest: message({
    structuredQuery: 'StructuredQuery', transaction: 'bytes', newTransaction: 'TransactionOptions', readTime: LATER, explainOptions: LATER,
  }),
  RunAggregationQueryRequest: message({
    structuredAggregationQuery: 'StructuredAggregationQuery', transaction: 'bytes', newTransaction: 'TransactionOptions', readTime: LATER,
    explainOptions: LATER,
  }),
  BeginTransactionRequest: message({ options: 'TransactionOptions' }),
  RollbackRequest: message({ transaction: 'bytes' }),
  ListCollectionIdsRequest: message({ pageSize: 'small', pageToken: 'text', readTime: LATER }),

  Empty: message({}),
  ListDocumentsResponse: message({ documents: list('Document'), nextPageToken: 'text' }),
  BatchGetResponse: message({ found: 'Document', missing: 'document', transaction: 'bytes', readTime: 'time' }),
  CommitResponse: message({ writeResults: list('WriteResult'), commitTime: 'time' }),
  WriteResult: message({ updateTime: 'time', transformResults: list('Value') }),
  RunQueryResponse: message({ transaction: 'bytes', document: 'Document', readTime: 'time', skippedResults: 'small', done: 'flag' }),
  RunAggregationQueryResponse: message({ result: 'AggregationResult', transaction: 'bytes', readTime: 'time', done: DROPPED }),
  AggregationResult: message({ aggregateFields: map('Value') }),
  BeginTransactionResponse: message({ transaction: 'bytes' }),
  ListCollectionIdsResponse: message({ collectionIds: list('text'), nextPageToken: 'text' }),
}

/** The words a field may hold, with Google's name of the list. @type {Record<string, { type: string, words: string[] }>} */
const WORDS = {
  ServerValue: { type: 'DocumentTransform.FieldTransform.ServerValue', words: ['SERVER_VALUE_UNSPECIFIED', 'REQUEST_TIME'] },
  CompositeOperator: { type: 'StructuredQuery.CompositeFilter.Operator', words: ['OPERATOR_UNSPECIFIED', 'AND', 'OR'] },
  FieldOperator: {
    type: 'StructuredQuery.FieldFilter.Operator',
    words: [
      'OPERATOR_UNSPECIFIED', 'LESS_THAN', 'LESS_THAN_OR_EQUAL', 'GREATER_THAN', 'GREATER_THAN_OR_EQUAL', 'EQUAL', 'NOT_EQUAL',
      'ARRAY_CONTAINS', 'IN', 'ARRAY_CONTAINS_ANY', 'NOT_IN',
    ],
  },
  UnaryOperator: {
    type: 'StructuredQuery.UnaryFilter.Operator',
    words: ['OPERATOR_UNSPECIFIED', 'IS_NAN', 'IS_NULL', 'IS_NOT_NAN', 'IS_NOT_NULL'],
  },
  Direction: { type: 'StructuredQuery.Direction', words: ['DIRECTION_UNSPECIFIED', 'ASCENDING', 'DESCENDING'] },
}

const INT64 = { least: -(2n ** 63n), most: 2n ** 63n - 1n }
const INT32 = { least: -(2n ** 31n), most: 2n ** 31n - 1n }
/** A whole number, as one or as a text, or undefined. @param {unknown} value @param {{ least: bigint, most: bigint }} range */
function wholeNumber(value, { least, most }) {
  const isWhole = typeof value === 'string' ? /^-?\d+$/.test(value) : Number.isSafeInteger(value)
  if (!isWhole) return undefined
  const number = BigInt(/** @type {string | number} */ (value))
  return number >= least && number <= most ? number : undefined
}

/**
 * The plain kinds: Google's name of the type, and the value to write down, undefined for a wrong one (the JSON form of protocol
 * buffers, https://protobuf.dev/programming-guides/json/).
 * @type {Record<string, { type: string, read: (value: any) => unknown }>}
 */
const PLAIN = {
  text: { type: 'TYPE_STRING', read: value => (typeof value === 'string' ? value : undefined) },
  flag: { type: 'TYPE_BOOL', read: value => (typeof value === 'boolean' ? value : undefined) },
  null: { type: 'type.googleapis.com/google.protobuf.NullValue', read: value => (value === 'NULL_VALUE' ? null : undefined) },
  whole: { type: 'TYPE_INT64', read: value => wholeNumber(value, INT64)?.toString() },
  small: {
    type: 'TYPE_INT32',
    read: value => {
      const number = wholeNumber(value, INT32)
      return number === undefined ? undefined : Number(number)
    },
  },
  number: {
    type: 'TYPE_DOUBLE',
    read: value => {
      if (typeof value === 'number' || ['NaN', 'Infinity', '-Infinity'].includes(value)) return value
      return typeof value === 'string' && /^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(value) ? Number(value) : undefined
    },
  },
  time: {
    type: 'type.googleapis.com/google.protobuf.Timestamp',
    read: value =>
      typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?(Z|[+-]\d\d:\d\d)$/.test(value) ? value : undefined,
  },
  bytes: {
    type: 'TYPE_BYTES',
    read: value =>
      typeof value === 'string' && /^[\w+/-]*={0,2}$/.test(value) ? Buffer.from(value, 'base64').toString('base64') : undefined,
  },
}

/** @param {unknown} value @returns {value is Record<string, unknown>} */
const isObject = value => typeof value === 'object' && value !== null && !Array.isArray(value)
/** `fieldPaths` in an address and in JSON may also be written `field_paths`. @param {string} name */
export const camelCase = name => name.replace(/_([a-z])/g, (_, letter) => letter.toUpperCase())
/** @param {string} name */
const snakeCase = name => name.replace(/[A-Z]/g, letter => `_${letter.toLowerCase()}`)

/** @param {string} at @param {string} type @param {unknown} value */
const wrongKind = (at, type, value) => invalid(`Invalid value at '${at}' (${type}), ${JSON.stringify(value)}`)

/**
 * Whether these are the ids of a path below `documents`. `.` and `..` are no ids, and an address would lose them.
 * @param {string[]} ids
 */
export const areIds = ids => ids.every(id => id !== '' && id !== '.' && id !== '..' && !id.includes('/'))

/** The reader for one database. @param {string} database its full name, `projects/<id>/databases/(default)` */
export function createReader(database) {
  const documents = `${database}/documents/`

  /** The full name of a document of this database, or a refusal. @param {unknown} value @param {string} at */
  function documentName(value, at) {
    if (typeof value !== 'string') throw wrongKind(at, 'TYPE_STRING', value)
    const ids = value.startsWith(documents) ? value.slice(documents.length).split('/') : []
    if (ids.length === 0 || ids.length % 2 !== 0 || !areIds(ids)) throw badRequest()
    return value
  }

  /** @param {unknown} value @param {Kind} kind @param {string} at where it stands, in Google's words @returns {unknown} */
  function readKind(value, kind, at) {
    if (typeof kind === 'object') {
      if ('list' in kind) {
        if (!Array.isArray(value)) throw badRequest()
        return value.map((item, i) => readKind(item, kind.list, `${at}[${i}]`))
      }
      if (!isObject(value)) throw badRequest()
      const table = Object.create(null)
      for (const [i, [name, item]] of Object.entries(value).entries()) table[name] = readKind(item, kind.map, `${at}[${i}].value`)
      return table
    }
    if (kind === 'document') return documentName(value, at)
    if (Object.hasOwn(WORDS, kind)) {
      const { type, words } = WORDS[kind]
      if (typeof value === 'string' && words.includes(value)) return value
      throw wrongKind(at, `type.googleapis.com/google.firestore.v1.${type}`, value)
    }
    if (Object.hasOwn(MESSAGES, kind)) return readMessage(value, kind, at)
    const { type, read } = PLAIN[kind]
    const plain = read(value)
    if (plain === undefined) throw wrongKind(at, type, value)
    return plain
  }

  /**
   * Read a message into a new one. A field that is `null` counts as left out.
   * @param {unknown} value @param {string} name of {@link MESSAGES} @param {string} at '' for the whole request
   * @returns {Record<string, any>}
   */
  function readMessage(value, name, at) {
    const { fields, oneOf } = MESSAGES[name]
    if (!isObject(value)) {
      if (at === '') throw badPayload('Unknown name "": Root element must be a message.')
      throw wrongKind(at, `type.googleapis.com/google.firestore.v1.${name}`, value)
    }
    const out = Object.create(null)
    for (const [given, inner] of Object.entries(value)) {
      const field = camelCase(given)
      if (!Object.hasOwn(fields, field)) {
        const where = at === '' ? '' : ` at '${at}'`
        throw badPayload(`Unknown name ${JSON.stringify(given)}${where}: Cannot find field.`)
      }
      const kind = fields[field]
      if (kind === DROPPED) continue
      if (inner === null && kind !== 'null') continue
      if (kind === LATER) throw notInLab(`The field ${field}`)
      if (Object.hasOwn(out, field)) throw badRequest()
      for (const [group, members] of Object.entries(oneOf))
        if (members.includes(field) && members.some(member => Object.hasOwn(out, member)))
          throw invalid(`Invalid value at '${at}' (oneof), oneof field '${group}' is already set. Cannot set '${field}'`)
      out[field] = inner === null ? null : readKind(inner, kind, `${at === '' ? '' : `${at}.`}${snakeCase(field)}`)
    }
    return out
  }

  return { readKind, readMessage }
}
