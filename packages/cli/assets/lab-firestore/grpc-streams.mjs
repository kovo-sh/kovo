// `Listen` and `Write` as gRPC streams in both directions: `onSnapshot` of Google's libraries for servers (`firebase-admin`,
// `google-cloud-firestore`), and everything of the browser library where it runs in Node, such as in a page that is built on the server.
// What is said in a stream is that of a page's channel (`streams.mjs`); here it is only cut out of its frames and written into them
// (`grpc.mjs`, `protobuf.mjs`).
//
// How a stream ends. The record has gRPC for single calls alone (N8 to N15), so this is Google's published description: what ends a stream
// is its status, a number and words in the last headers; and a target that is refused is a message in it (`TargetChange` with its
// `cause`), after which the stream goes on. The words are taken over from the channels of a page, as recorded there: a refused target
// (J3 to J5, J8, J10, J15 to J17), a refused change (K2, K3, K5, K6), a token that ends (U5) and one that had ended before (U6).
// Not recorded in any form: a side that has said everything gets the status 0 once it has heard the answers to that.
import { beginGrpc, endGrpc, framed, isGrpc, messagesOf } from './grpc.mjs'
import { messageBytes, readMessage } from './protobuf.mjs'
import { checkDatabase } from './streams.mjs'
import { authorizationsOf } from './who.mjs'

const PATH = /^\/google\.firestore\.v1\.Firestore\/(Listen|Write)$/

/** @typedef {import('./streams.mjs').StreamKind} StreamKind */

/**
 * The server's side of a stream. A message that the other side has no room for waits in Node's buffer, and {@link whenFree} says when that
 * is written, so nobody writes many of them (RFC 9113 5.2: each stream has a window of its own, whose size the reader names).
 * @param {import('node:http2').Http2ServerResponse} res @param {string} answer the message that is told @param {() => void} onOver
 */
function createGrpcLine(res, answer, onOver) {
  const { stream } = res
  let hasEnded = false
  const isOver = () => hasEnded || stream.closed || stream.destroyed
  /** @param {import('./refusals.mjs').Refusal | null} refusal */
  function finish(refusal) {
    if (isOver()) return
    hasEnded = true
    endGrpc(res, refusal)
    onOver()
  }
  res.once('close', onOver)
  return {
    /** @param {object} message */
    tell(message) {
      if (!isOver()) res.write(framed(messageBytes(answer, message)))
    },
    end: finish,
    isOver,
    /** @returns {Promise<void>} */
    whenFree: () =>
      new Promise(done => {
        if (!stream.writableNeedDrain) return done()
        const go = () => {
          stream.off('drain', go).off('close', go)
          done()
        }
        stream.on('drain', go).on('close', go)
      }),
  }
}

/** @param {{ project: string, streams: ReturnType<typeof import('./streams.mjs').createStreams> }} lab */
export function createGrpcStreams({ project, streams }) {
  /**
   * Answers one of the two, until it ends. @param {import('./server.mjs').Req} req @param {import('./server.mjs').Res} res
   * @returns {Promise<boolean>} false: it is none
   */
  async function answer(req, res) {
    const kind = /** @type {StreamKind | undefined} */ (isGrpc(req) ? PATH.exec(String(req.url))?.[1] : undefined)
    if (kind === undefined) return false
    beginGrpc(res)
    const line = createGrpcLine(/** @type {import('node:http2').Http2ServerResponse} */ (res), `${kind}Response`, () => stream.over())
    const stream = streams.open(kind, { authorization: authorizationsOf(req), inAddress: false }, line)
    stream.begin(() => {})
    let isFirst = true
    /** The names that a page has in the address of its channel stand in the first message. @param {Buffer} bytes */
    const read = bytes => {
      const message = readMessage(`${kind}Request`, bytes)
      if (isFirst) checkDatabase(message.database, project)
      isFirst = false
      return message
    }
    try {
      // The next message is read when the one before is answered and the other side has room for more. Whatever is wrong with one, the
      // stream stays until its status is sent.
      for await (const bytes of messagesOf(req.iterator({ destroyOnReturn: false }))) {
        await stream.receive(() => read(bytes))
        await line.whenFree()
      }
      line.end(null)
    } catch (error) {
      // Whoever went away in the middle hears no more of it.
      stream.endOver(error)
    }
    return true
  }
  return { answer }
}
