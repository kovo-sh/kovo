/**
 * `Listen` and `Write` as the libraries send them from a server: one gRPC stream in both directions, over a connection of its own. What
 * is heard is noted in the words of a page's channel; the status at the end is its error. The messages are written by Kovo's own table of
 * their fields, which `tests/lab-firestore-server-libraries.test.ts` holds against Google's encoder.
 */
import type { ClientHttp2Session, ClientHttp2Stream, IncomingHttpHeaders } from 'node:http2'
import { framed, openCall } from './grpc.ts'
import { Heard } from './heard.ts'
import type { Calls, Who } from './lab.ts'

const { messageBytes, readMessage }: any = await import(
  '../../../packages/cli/assets/lab-firestore/protobuf.mjs' as string
)

/** Google's names of the numbers a stream may end with (`google.rpc.Code`). */
const CODES = [
  ...['OK', 'CANCELLED', 'UNKNOWN', 'INVALID_ARGUMENT', 'DEADLINE_EXCEEDED', 'NOT_FOUND'],
  ...['ALREADY_EXISTS', 'PERMISSION_DENIED', 'RESOURCE_EXHAUSTED', 'FAILED_PRECONDITION'],
  ...['ABORTED', 'OUT_OF_RANGE', 'UNIMPLEMENTED', 'INTERNAL', 'UNAVAILABLE', 'DATA_LOSS'],
  'UNAUTHENTICATED',
]

export function createGrpcStream(calls: Calls) {
  class GrpcStream extends Heard {
    readonly #kind: 'Listen' | 'Write'
    readonly #who: Who
    #session: ClientHttp2Session | null = null
    #call: ClientHttp2Stream | null = null

    constructor(kind: 'Listen' | 'Write', who: Who) {
      super(calls.clean)
      this.#kind = kind
      this.#who = who
    }

    async open(first: object): Promise<void> {
      const session = calls.place.connect()
      this.#session = session
      const call = await openCall(calls, session, this.#kind, this.#who)
      this.#call = call
      const answered = new Promise<IncomingHttpHeaders>((done, fail) => {
        session.on('error', fail)
        call.on('error', fail).on('response', done)
      })
      let rest = Buffer.alloc(0)
      call.on('data', (piece: Buffer) => {
        rest = Buffer.concat([rest, piece])
        while (rest.length >= 5 && rest.length >= 5 + rest.readUInt32BE(1)) {
          const end = 5 + rest.readUInt32BE(1)
          this.events.push(
            ...this.told(readMessage(`${this.#kind}Response`, rest.subarray(5, end))),
          )
          rest = rest.subarray(end)
        }
      })
      call.on('trailers', headers => {
        const status = CODES[Number(headers['grpc-status'])] ?? 'no status'
        const message = decodeURIComponent(String(headers['grpc-message'] ?? ''))
        if (status !== 'OK') this.events.push(...this.told({ error: { status, message } }))
        this.events.push('channel closed')
        this.ended = true
      })
      await this.send(first)
      this.opened = { status: Number((await answered)[':status'] ?? 0), text: '' }
    }

    async send(...messages: readonly object[]): Promise<void> {
      for (const message of messages)
        this.#call?.write(
          framed(messageBytes(`${this.#kind}Request`, JSON.parse(JSON.stringify(message)))),
        )
    }

    /** Leaves as the browser library does in Node: it says nothing more, and the service ends the stream. */
    async close(): Promise<void> {
      const [call, isOpen] = [this.#call, !this.ended]
      this.ended = true
      if (call !== null && isOpen) {
        const over = new Promise(done => call.once('close', done))
        const length = this.events.length
        call.end()
        await over
        // What came of leaving is no answer to a question.
        this.events.length = length
      }
      this.#session?.close()
    }
  }
  return (kind: 'Listen' | 'Write', who: Who): Heard => new GrpcStream(kind, who)
}
