// The whole body of a request or an answer, for whoever has decided that it is worth reading.

/**
 * @typedef {{ most: number, onMore: () => Error }} End the most bytes that the real service takes, and how it refuses more
 * @param {import('node:http').IncomingMessage | import('node:http2').Http2ServerRequest} message
 * @param {End | null} end null: the body is of a program of the lab's own, or the real service names no size
 * @returns {Promise<Buffer>}
 */
export async function readMessageBody(message, end) {
  const chunks = []
  let length = 0
  // Whoever is refused in the middle still gets an answer, so leaving here must not end the connection.
  for await (const chunk of message.iterator({ destroyOnReturn: false })) {
    length += chunk.length
    if (end !== null && length > end.most) throw end.onMore()
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}
