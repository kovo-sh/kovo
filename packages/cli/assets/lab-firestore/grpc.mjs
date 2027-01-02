// The second spelling of the calls: gRPC, which Google's libraries for servers speak (https://github.com/grpc/grpc/blob/master/doc/
// PROTOCOL-HTTP2.md). A call becomes the plain call it stands for, address and all, so `calls.mjs` reads it and nothing is judged here.
// Every answer has the HTTP status 200; what became of the call stands in `grpc-status`. The two calls that last: `grpc-streams.mjs`.
//
// The two libraries send the calls of {@link CALL_OF}. What sends another one: `BulkWriter` and `recursiveDelete` (BatchWrite),
// `getPartitions` (PartitionQuery) and pipelines (ExecutePipeline).
import { CALLS, checkNames, readAddress, readAsked } from './calls.mjs'
import { readMessageBody } from '../lab-sign-in/read-message.mjs'
import { messageBytes, readMessage } from './protobuf.mjs'
import { badRequest, notInLab, REQUEST_BYTES, tooLarge } from './refusals.mjs'
import { writeInParts } from './write-in-parts.mjs'

/** @typedef {import('./refusals.mjs').Refusal} Refusal */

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

/** @param {import('./server.mjs').Req} req */
export const isGrpc = ({ httpVersionMajor, method, headers }) =>
  httpVersionMajor === 2 && method === 'POST' && /^application\/grpc(\+proto)?\s*(;|$)/i.test(headers['content-type'] ?? '')

/** Before each message: a byte that says whether it is compressed, and the length in 4 bytes. */
const HEAD_BYTES = 5
/**
 * Cuts the messages out of what comes, wherever that is cut on its way. Only one that lies in several pieces is copied.
 * @param {AsyncIterable<Buffer> | Iterable<Buffer>} pieces @returns {AsyncGenerator<Buffer>}
 */
export async function* messagesOf(pieces) {
  /** What has come of the next message. @type {Buffer[]} */
  let parts = []
  let length = 0
  let wanted = HEAD_BYTES
  for await (const piece of pieces) {
    parts.push(piece)
    length += piece.length
    if (length < wanted) continue
    let rest = parts.length === 1 ? piece : Buffer.concat(parts)
    wanted = HEAD_BYTES
    while (rest.length >= wanted) {
      if (rest[0] !== 0) throw notInLab('A compressed message')
      const bytes = rest.readUInt32BE(1)
      if (bytes > REQUEST_BYTES) throw tooLarge()
      const end = HEAD_BYTES + bytes
      if (rest.length < end) wanted = end
      else {
        yield rest.subarray(HEAD_BYTES, end)
        rest = rest.subarray(end)
      }
    }
    parts = [rest]
    length = rest.length
  }
  if (length > 0) throw badRequest()
}
/** The one message in a body. @param {Buffer} body */
async function messageIn(body) {
  let found = null
  for await (const message of messagesOf([body])) {
    if (found !== null) throw badRequest()
    found = message
  }
  if (found === null) throw badRequest()
  return found
}
const CALL_END = { most: HEAD_BYTES + REQUEST_BYTES, onMore: tooLarge }
/** @param {Buffer} message */
export function framed(message) {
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
    return { call: method, streams: false, inAddress: false, asked: () => Promise.reject(notInLab(`The call ${method}`)), write: Buffer.from }
  const { answer, streams } = CALLS[name]
  return {
    call: name,
    streams,
    inAddress: false,
    async asked() {
      const { method, target, text } = plainCall(name, await messageIn(await readMessageBody(req, CALL_END)))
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

/** @param {import('./server.mjs').Res} res */
export const beginGrpc = res => res.writeHead(200, { 'content-type': 'application/grpc' })
/**
 * What became of the call, after everything else.
 * @param {import('./server.mjs').Res} res @param {Refusal | null} refusal null: it is done
 */
export function endGrpc(res, refusal) {
  const { code, message } = refusal === null ? { code: 0, message: '' } : refusal.cause()
  res.addTrailers({ 'grpc-status': String(code), ...(message === '' ? {} : { 'grpc-message': inHeader(message) }) })
  res.end()
}

/** @param {import('./server.mjs').Res} res @param {import('./server.mjs').Outcome} outcome */
export async function sendGrpc(res, outcome) {
  if (outcome.kind === 'nothing_here') throw new Error('a call of the libraries always has an answer')
  beginGrpc(res)
  if (outcome.kind === 'said') await writeInParts(res, outcome.body)
  endGrpc(res, outcome.kind === 'said' ? null : outcome.refusal)
}
