/**
 * A few calls in the form of Google's server libraries: gRPC over HTTP/2. The numbers of the fields are those of the published
 * `google/firestore/v1/{firestore,document,write,query}.proto`. An answer is noted as its gRPC status, its words, and how many messages came.
 */
import type { ClientHttp2Session, IncomingHttpHeaders } from 'node:http2'
import type { Calls, Who } from './lab.ts'

const varint = (value: number): Buffer => {
  const bytes: number[] = []
  let rest = value
  do {
    bytes.push((rest & 127) | (rest > 127 ? 128 : 0))
    rest = Math.floor(rest / 128)
  } while (rest > 0)
  return Buffer.from(bytes)
}
/** A field that holds a text or another message. */
const part = (number: number, content: string | Buffer): Buffer => {
  const bytes = Buffer.from(content)
  return Buffer.concat([varint(number * 8 + 2), varint(bytes.length), bytes])
}

export interface GrpcCall {
  readonly method: string
  readonly message: Buffer
}

/** A call of the libraries, open and without a message yet. */
export async function openCall(
  { place, DB, tokenOf }: Calls,
  session: ClientHttp2Session,
  method: string,
  who: Who,
) {
  const token = await tokenOf(who)
  return session.request({
    ':method': 'POST',
    ':path': `/google.firestore.v1.Firestore/${method}`,
    'content-type': 'application/grpc',
    te: 'trailers',
    'google-cloud-resource-prefix': DB,
    'x-goog-request-params': `project_id=${place.project}`,
    ...(token === null ? {} : { authorization: `Bearer ${token}` }),
  })
}
/** A message with what stands before it: that it is not compressed, and its length. */
export function framed(message: Buffer): Buffer {
  const head = Buffer.alloc(5)
  head.writeUInt32BE(message.length, 1)
  return Buffer.concat([head, message])
}

export function createGrpc(calls: Calls) {
  const { place, DB, DOCS, clean, nameOf } = calls
  const messages = {
    get: (path: string): GrpcCall => ({ method: 'GetDocument', message: part(1, nameOf(path)) }),
    batchGet: (paths: string[]): GrpcCall => ({
      method: 'BatchGetDocuments',
      message: Buffer.concat([part(1, DB), ...paths.map(path => part(2, nameOf(path)))]),
    }),
    /** Sets a document with one text in it. */
    set(path: string, name: string, text: string): GrpcCall {
      const field = part(2, Buffer.concat([part(1, name), part(2, part(17, text))]))
      const write = part(1, Buffer.concat([part(1, nameOf(path)), field]))
      return { method: 'Commit', message: Buffer.concat([part(1, DB), part(2, write)]) }
    },
    all: (collection: string): GrpcCall => ({
      method: 'RunQuery',
      message: Buffer.concat([part(1, DOCS), part(2, part(2, part(2, collection)))]),
    }),
  }

  async function grpc({ method, message }: GrpcCall, who: Who) {
    const session = place.connect()
    try {
      const call = await openCall(calls, session, method, who)
      return await new Promise<{ status: number; facts: Record<string, unknown> }>((done, fail) => {
        session.on('error', fail)
        const parts: Buffer[] = []
        let status = 0
        let end: IncomingHttpHeaders = {}
        call.on('response', headers => {
          status = headers[':status'] ?? 0
          if (headers['grpc-status'] !== undefined) end = headers
        })
        call.on('trailers', headers => (end = headers))
        call.on('data', (piece: Buffer) => parts.push(piece))
        call.on('error', fail)
        call.on('close', () => {
          const all = Buffer.concat(parts)
          let answers = 0
          for (let at = 0; at + 5 <= all.length; at += 5 + all.readUInt32BE(at + 1)) answers++
          const words = decodeURIComponent(String(end['grpc-message'] ?? ''))
          const grpcStatus = Number(end['grpc-status'])
          done({ status, facts: { grpcStatus, grpcMessage: clean(words), answers } })
        })
        call.end(framed(message))
      })
    } finally {
      session.close()
    }
  }
  return { grpc, messages }
}
export type Grpc = ReturnType<typeof createGrpc>
