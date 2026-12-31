// The second spelling of the calls: gRPC, which Google's libraries for servers speak (https://github.com/grpc/grpc/blob/master/doc/
// PROTOCOL-HTTP2.md). A call becomes the plain call it stands for, address and all, so `calls.mjs` reads it and nothing is judged here.
// Every answer has the HTTP status 200; what became of the call stands in `grpc-status`.
//
// The two libraries send the calls of {@link CALL_OF}. What sends another one: `onSnapshot` (Listen), `BulkWriter` and `recursiveDelete`
// (BatchWrite), `getPartitions` (PartitionQuery) and pipelines (ExecutePipeline).
import { CALLS, checkNames, readAddress, readAsked } from './calls.mjs'
import { readMessageBody } from '../lab-firebase/read-message.mjs'
import { messageBytes, readMessage } from './protobuf.mjs'
import { badRequest, notInLab } from './refusals.mjs'

/** The plain call of {@link CALLS} for each of Google's names. */
const CALL_OF = new Map(
  Object.entries({
    GetDocument: 'get',
    ListDocuments: 'list',
    BatchGetDocuments: 'batchGet',
    RunQuery: 'runQuery',
    RunAggregationQuery: 'runAggregationQuery',
    Commit: 'commit',
    BeginTransaction: 'beginTransaction',
    Rollback: 'rollback',
    ListCollectionIds: 'listCollectionIds',
  }),
)

/**
 * The numbers of the codes in `refusals.mjs` (https://github.com/grpc/grpc/blob/master/doc/statuscodes.md).
 * @type {Record<string, number>}
 */
const NUMBER_OF = {
  INVALID_ARGUMENT: 3, NOT_FOUND: 5, ALREADY_EXISTS: 6, PERMISSION_DENIED: 7, FAILED_PRECONDITION: 9, ABORTED: 10, UNIMPLEMENTED: 12,
  INTERNAL: 13, UNAUTHENTICATED: 16,
}

/** @param {import('./server.mjs').Req} req */
export const isGrpc = ({ httpVersionMajor, method, headers }) =>
  httpVersionMajor === 2 && method === 'POST' && /^application\/grpc(\+proto)?\s*(;|$)/i.test(headers['content-type'] ?? '')

/** The one message in a body: a byte that says whether it is compressed, its length in 4 bytes, and the message. @param {Buffer} body */
function messageIn(body) {
  if (body.length < 5) throw badRequest()
  if (body[0] !== 0) throw notInLab('A compressed message')
  if (body.readUInt32BE(1) !== body.length - 5) throw badRequest()
  return body.subarray(5)
}
/** @param {Buffer} message */
function framed(message) {
  const head = Buffer.alloc(5)
  head.writeUInt32BE(message.length, 1)
  return Buffer.concat([head, message])
}

/** @param {string[]} names */
const pathOf = names => `/v1/${names.map(encodeURIComponent).join('/')}`
/** Fields that a plain call has after the question mark. An empty mask, which asks for the name alone, has no other form there. */
const wordsOf = fields =>
  Object.entries(fields).flatMap(([name, value]) => {
    if (name !== 'mask') return [[name, String(value)]]
    const { fieldPaths = ['__name__'] } = value
    return fieldPaths.map(path => ['mask.fieldPaths', path])
  })

/** The address and the body of the plain call. @param {string} name of {@link CALLS} @param {Buffer} bytes */
function plainCall(name, bytes) {
  const { method, verb, body } = CALLS[name]
  if (body !== null) {
    const { database, parent, ...rest } = readMessage(body.message, bytes)
    const names = CALLS[name].place === 'database' ? [...String(database ?? '').split('/'), 'documents'] : String(parent ?? '').split('/')
    return { method, target: `${pathOf(names)}:${verb}`, text: JSON.stringify(rest) }
  }
  const isList = name === 'list'
  const { name: document = '', parent = '', collectionId = '', ...rest } = readMessage(isList ? 'ListRequest' : 'GetRequest', bytes)
  const names = isList ? [...parent.split('/'), collectionId] : document.split('/')
  return { method, target: `${pathOf(names)}?${new URLSearchParams(wordsOf(rest))}`, text: '' }
}

/**
 * A call of the libraries, as far as its headers say what it is.
 * @param {import('./server.mjs').Req} req
 * @param {{ project: string, reader: ReturnType<typeof import('./messages.mjs').createReader> }} lab
 * @returns {import('./server.mjs').Request}
 */
export function grpcRequest(req, { project, reader }) {
  const method = /^\/google\.firestore\.v1\.Firestore\/(\w+)$/.exec(String(req.url))?.[1] ?? 'unknown'
  const name = CALL_OF.get(method)
  if (name === undefined)
    return { call: method, streams: false, inAddress: false, asked: () => Promise.reject(notInLab(`The call ${method}`)), write: String }
  const { answer, streams } = CALLS[name]
  return {
    call: name,
    streams,
    inAddress: false,
    async asked() {
      const { method, target, text } = plainCall(name, messageIn(await readMessageBody(req)))
      const address = readAddress(method, target)
      // A name of another form, such as a collection where a document belongs, would be another call.
      if (address?.name !== name) throw badRequest()
      checkNames(address, project)
      return readAsked(address, text, reader)
    },
    write: said => Buffer.concat((streams ? said : [said]).map(one => framed(messageBytes(answer, one)))),
  }
}

/** Words in a header: what is not plain ASCII, and `%`, as `%` and two digits. @param {string} words */
const inHeader = words =>
  Array.from(Buffer.from(words, 'utf8'), byte => {
    const isPlain = byte >= 32 && byte <= 126 && byte !== 37
    return isPlain ? String.fromCharCode(byte) : `%${byte.toString(16).toUpperCase().padStart(2, '0')}`
  }).join('')

/** @param {import('./server.mjs').Res} res @param {import('./server.mjs').Outcome} outcome */
export function sendGrpc(res, outcome) {
  if (outcome.kind === 'nothing_here') throw new Error('a call of the libraries always has an answer')
  const [code, message, body] =
    outcome.kind === 'said' ? [0, '', outcome.body] : [NUMBER_OF[outcome.refusal.code], outcome.refusal.message, '']
  res.writeHead(200, { 'content-type': 'application/grpc' })
  res.addTrailers({ 'grpc-status': String(code), ...(message === '' ? {} : { 'grpc-message': inHeader(message) }) })
  res.end(body)
}
