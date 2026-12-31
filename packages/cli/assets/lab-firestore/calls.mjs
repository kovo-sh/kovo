// The calls of the lab's Firestore. {@link CALLS} is the one table of them: what is not in it does not exist. A request is read by it
// into an {@link Asked}, and the emulator gets a request written from that alone, never the one that came.
import { areIds, camelCase } from './messages.mjs'
import { badPayload, badRequest, noDatabase, notInLab, otherProject } from './refusals.mjs'

/**
 * @typedef {'document' | 'collection' | 'database' | 'parent'} Place what the address names below `documents`: a document, a
 *   collection, nothing, or either nothing or a document
 * @typedef {{ method: 'GET' | 'POST' | 'PATCH' | 'DELETE', place: Place, verb: string | null, query: Record<string, QueryKind>,
 *   body: { message: string, at: string } | null, answer: string, streams: boolean, onlyAdministrator: boolean, changes: boolean }} Call
 *   `verb`: after the colon; `body`: the message it takes, which also says what that may name (`MESSAGES` of `messages.mjs`), and where
 *   it stands in the request in Google's words; `answer`: the
 *   message that comes back; `streams`: a list of them does, and then a refusal is in a list too; `changes`: it may change data
 * @typedef {'text' | 'texts' | 'flag' | 'small' | 'time' | 'later' | 'transaction'} QueryKind `later`: the lab does not have it yet
 * @typedef {{ name: string, call: Call, project: string, database: string, ids: string[], query: URLSearchParams,
 *   inAddress: boolean }} Address `ids`: the path below `documents`; `inAddress`: a token stands in it
 * @typedef {{ name: string, call: Call, ids: string[], query: Record<string, any>, body: Record<string, any> | null }} Asked read
 *   and judged
 */

/** @param {'CreatedDocument' | 'PatchedDocument'} message */
const document = message => ({ message, at: 'document' })
/** @param {string} message */
const whole = message => ({ message, at: '' })
/** @param {Omit<Call, 'verb' | 'query' | 'streams' | 'onlyAdministrator' | 'changes' | 'body'> & Partial<Call>} call @returns {Call} */
const call = given => ({ verb: null, query: {}, body: null, streams: false, onlyAdministrator: false, changes: false, ...given })
/** @param {string} verb @param {string} answer @param {Partial<Call>} more */
const post = (verb, answer, more) => call({ method: 'POST', place: 'database', verb, answer, ...more })

const PRECONDITION = /** @type {const} */ ({ 'currentDocument.exists': 'flag', 'currentDocument.updateTime': 'time' })
const READ = /** @type {const} */ ({ 'mask.fieldPaths': 'texts', transaction: 'transaction', readTime: 'later' })

/** @type {Record<string, Call>} */
export const CALLS = {
  get: call({ method: 'GET', place: 'document', query: READ, answer: 'Document' }),
  list: call({
    method: 'GET', place: 'collection', answer: 'ListDocumentsResponse',
    query: { ...READ, pageSize: 'small', pageToken: 'text', orderBy: 'text', showMissing: 'flag' },
  }),
  createDocument: call({
    method: 'POST', place: 'collection', body: document('CreatedDocument'), answer: 'Document', changes: true,
    query: { documentId: 'text', 'mask.fieldPaths': 'texts' },
  }),
  patch: call({
    method: 'PATCH', place: 'document', body: document('PatchedDocument'), answer: 'Document', changes: true,
    query: { 'updateMask.fieldPaths': 'texts', 'mask.fieldPaths': 'texts', ...PRECONDITION },
  }),
  delete: call({ method: 'DELETE', place: 'document', query: PRECONDITION, answer: 'Empty', changes: true }),
  runQuery: post('runQuery', 'RunQueryResponse', { place: 'parent', body: whole('RunQueryRequest'), streams: true }),
  runAggregationQuery: post('runAggregationQuery', 'RunAggregationQueryResponse', {
    place: 'parent', body: whole('RunAggregationQueryRequest'), streams: true,
  }),
  batchGet: post('batchGet', 'BatchGetResponse', { body: whole('BatchGetRequest'), streams: true }),
  commit: post('commit', 'CommitResponse', { body: whole('CommitRequest'), changes: true }),
  beginTransaction: post('beginTransaction', 'BeginTransactionResponse', {
    body: whole('BeginTransactionRequest'), onlyAdministrator: true,
  }),
  rollback: post('rollback', 'Empty', { body: whole('RollbackRequest'), onlyAdministrator: true }),
  listCollectionIds: post('listCollectionIds', 'ListCollectionIdsResponse', {
    place: 'parent', body: whole('ListCollectionIdsRequest'), onlyAdministrator: true,
  }),
}

/** What only the administrator may name in a call: the real service gives a user no transaction, so there is none to go on with. */
const OF_TRANSACTIONS = ['transaction', 'newTransaction']

/** Words that every Google API knows in an address (https://cloud.google.com/apis/docs/system-parameters). `none`: changes nothing. */
const SYSTEM_WORDS = {
  key: 'none', prettyPrint: 'none', quotaUser: 'none', uploadType: 'none', upload_protocol: 'none', '.xgafv': 'none', alt: 'alt',
  fields: 'later', callback: 'later', access_token: 'token', oauth_token: 'token',
}

/** Whether a token stands in an address. @param {URLSearchParams} query */
export const hasToken = query => [...query.keys()].some(word => SYSTEM_WORDS[word.replace(/^\$/, '')] === 'token')

/** `alt`: the answer in JSON. The second is what Google's libraries send with `preferRest`: words as numbers, and no answer has a word. */
const IN_JSON = ['json', 'json;enum-encoding=int']

/** @param {Place} place @param {number} count of ids */
function fits(place, count) {
  switch (place) {
    case 'document':
      return count > 0 && count % 2 === 0
    case 'collection':
      return count % 2 === 1
    case 'database':
      return count === 0
    case 'parent':
      return true
    default:
      throw new Error(`unexpected place ${place}`)
  }
}

/** One part of a path as Google reads it, or null. @param {string} part */
function decoded(part) {
  try {
    return decodeURIComponent(part)
  } catch (error) {
    if (error instanceof URIError) return null
    throw error
  }
}

/**
 * The call an address asks for, or null: there is none. A malformed or unknown word in it is a refusal.
 * @param {string} method @param {string} target the path and query of the request, as they came @returns {Address | null}
 */
export function readAddress(method, target) {
  const mark = target.indexOf('?')
  const path = mark < 0 ? target : target.slice(0, mark)
  const [root, version, projects, project, databases, database, documents, ...rest] = path.split('/').map(decoded)
  if (root !== '' || version !== 'v1' || projects !== 'projects' || databases !== 'databases') return null
  if (!project || !database || documents === null || documents === undefined) return null
  const ids = [documents, ...rest]
  if (ids.some(id => id === null)) throw badRequest()
  // Only a POST has a word after a colon; elsewhere the colon belongs to an id.
  const last = String(ids.at(-1))
  const colon = method === 'POST' ? last.lastIndexOf(':') : -1
  const verb = colon < 0 ? null : last.slice(colon + 1)
  if (colon >= 0) ids[ids.length - 1] = last.slice(0, colon)
  if (ids.shift() !== 'documents') return null
  const found = Object.entries(CALLS).find(([, { method: its, place, verb: word }]) =>
    its === method && word === verb && fits(place, ids.length))
  if (found === undefined) return null
  const [name, call] = found
  if (!areIds(/** @type {string[]} */ (ids)) || (call.place === 'parent' && ids.length % 2 !== 0)) throw badRequest()
  const query = new URLSearchParams(mark < 0 ? '' : target.slice(mark + 1))
  return { name, call, project, database, ids: /** @type {string[]} */ (ids), query, inAddress: hasToken(query) }
}

/** The names in an address, judged. @param {{ project: string, database: string }} address @param {string} project the lab's */
export function checkNames({ project: asked, database }, project) {
  if (asked !== project) throw otherProject()
  if (database !== '(default)') throw noDatabase(database, project)
}

/** @param {QueryKind} kind @param {string[]} values @param {string} at @param {ReturnType<import('./messages.mjs').createReader>} reader */
function readWord(kind, values, at, reader) {
  if (kind === 'texts') return values
  if (values.length !== 1) throw badRequest()
  const [value] = values
  if (kind === 'flag') return reader.readKind(value === 'true' ? true : value === 'false' ? false : value, 'flag', at)
  return reader.readKind(value, kind === 'transaction' ? 'bytes' : kind, at)
}

/**
 * What stands after the question mark, by the call's own words. @param {Address} address
 * @param {ReturnType<import('./messages.mjs').createReader>} reader
 */
function readQuery({ call, query }, reader) {
  const out = Object.create(null)
  for (const word of new Set(query.keys())) {
    const system = word.replace(/^\$/, '')
    if (Object.hasOwn(SYSTEM_WORDS, system)) {
      const isPlain = SYSTEM_WORDS[system] === 'alt' && query.getAll(word).every(value => IN_JSON.includes(value))
      if (SYSTEM_WORDS[system] === 'later' || (SYSTEM_WORDS[system] === 'alt' && !isPlain)) throw notInLab(`"${system}" in an address`)
      continue
    }
    const name = camelCase(word)
    if (!Object.hasOwn(call.query, name)) {
      const asked = JSON.stringify(word)
      throw badPayload(
        `Unknown name ${asked}: Cannot bind query parameter. Field '${word}' could not be found in request message.`,
      )
    }
    const kind = call.query[name]
    if (kind === 'later') throw notInLab(`The field ${name}`)
    if (Object.hasOwn(out, name)) throw badRequest()
    out[name] = readWord(kind, query.getAll(word), word, reader)
  }
  if (out['currentDocument.exists'] !== undefined && out['currentDocument.updateTime'] !== undefined) throw badRequest()
  if (out.documentId !== undefined && !areIds([out.documentId])) throw badRequest()
  return out
}

/** @param {string} text the body, whatever the request calls its kind: the browser library says `text/plain` */
export function json(text) {
  if (text === '') return {}
  try {
    return JSON.parse(text)
  } catch (error) {
    const isCut = /** @type {Error} */ (error).message.startsWith('Unexpected end of JSON input')
    throw badPayload(isCut ? 'Unexpected end of string. Expected a value.\n\n^' : 'Unexpected token.')
  }
}

/**
 * A whole request, read into what the emulator is asked. The names in the address are judged before ({@link checkNames}).
 * @param {Address} address @param {string} body @param {ReturnType<import('./messages.mjs').createReader>} reader @returns {Asked}
 */
export function readAsked(address, body, reader) {
  const { name, call, ids } = address
  const query = readQuery(address, reader)
  if (call.body === null) return { name, call, ids, query, body: null }
  const { message, at } = call.body
  return { name, call, ids, query, body: reader.readMessage(json(body), message, at) }
}

/** @param {Asked} asked */
export const isInTransaction = ({ query, body }) =>
  OF_TRANSACTIONS.some(name => Object.hasOwn(query, name) || Object.hasOwn(body ?? {}, name))
/** Whether only the administrator may ask this. @param {Asked} asked */
export const isForAdministrator = asked => asked.call.onlyAdministrator || isInTransaction(asked)

/** The documents a request may change. @param {Asked} asked @param {string} database @returns {string[]} their full names */
export function changedDocuments({ name, ids, query, body }, database) {
  const path = `${database}/documents/${ids.join('/')}`
  if (name === 'createDocument') return query.documentId === undefined ? [] : [`${path}/${query.documentId}`]
  if (name === 'commit')
    return (body?.writes ?? []).flatMap(write => write.update?.name ?? write.delete ?? write.verify ?? write.transform?.document ?? [])
  return [path]
}
