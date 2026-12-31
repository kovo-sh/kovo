// How every answer of this server that may be long is written. What waits in an answer waits in the memory that Node counts for its whole
// HTTP/2 connection, on which a browser has all tabs of an app: over 10 MB of it, Node refuses every other call there.

/** The most that HTTP/2 puts into one frame unless a side asks for more (RFC 9113 4.2). */
const PART_BYTES = 16_384

/** Until what was written is taken, or nobody takes it any more. @param {import('node:stream').Writable} stream @returns {Promise<void>} */
const untilTaken = stream =>
  new Promise(done => {
    const go = () => {
      stream.off('drain', go).off('close', go)
      done()
    }
    stream.on('drain', go).on('close', go)
  })

/**
 * Writes no faster than the reader takes it, and stops when the answer has ended or its reader is gone. One call at a time for an answer.
 * @param {import('./server.mjs').Res} res its head is written @param {Buffer} bytes
 */
export async function writeInParts(res, bytes) {
  const stream = /** @type {import('node:stream').Writable} */ ('stream' in res ? res.stream : res)
  const isOver = () => res.writableEnded || stream.destroyed || stream.closed
  for (let at = 0; at < bytes.length && !isOver(); at += PART_BYTES)
    if (!res.write(bytes.subarray(at, at + PART_BYTES)) && !isOver()) await untilTaken(stream)
}
