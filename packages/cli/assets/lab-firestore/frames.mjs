// How the channels of Google's browser library are written on the wire (WebChannel, version 8): numbered messages in pieces of
// `<length>\n<JSON>`, where the JSON is a list of `[number, content]`. The library counts a length as JavaScript does (UTF-16).

/** What both sides announce: this long at most without a sign of life. */
export const SIGN_OF_LIFE_MS = 30_000

/** One piece. @param {string[]} messages each the JSON of `[number, content]` */
export function pieceOf(messages) {
  const text = `[${messages.join(',')}]`
  return `${text.length}\n${text}`
}

/**
 * Reads pieces, wherever they are cut on their way. @param {(number: number, content: unknown) => void} onMessage hears a message only
 * when its whole piece is there
 * @returns {(bytes: Uint8Array) => void} takes the next bytes; throws a `SyntaxError` for what is no piece
 */
export function createPieceReader(onMessage) {
  const decoder = new TextDecoder()
  /** How long the next piece is; null: that is still to come. @type {number | null} */
  let length = null
  /** What has come of the length, or of the piece, cut as it came. @type {string[]} */
  let parts = []
  let have = 0
  /** @param {string} end */
  const joined = end => {
    const whole = parts.join('') + end
    parts = []
    have = 0
    return whole
  }
  return bytes => {
    let text = decoder.decode(bytes, { stream: true })
    for (;;) {
      const end = length === null ? text.indexOf('\n') : length - have
      if (end < 0 || end > text.length) {
        parts.push(text)
        have += text.length
        return
      }
      const whole = joined(text.slice(0, end))
      if (length === null) {
        if (!/^\d+$/.test(whole)) throw new SyntaxError('a piece without its length')
        length = Number(whole)
        text = text.slice(end + 1)
        continue
      }
      length = null
      text = text.slice(end)
      for (const [number, content] of JSON.parse(whole)) onMessage(number, content)
    }
  }
}
