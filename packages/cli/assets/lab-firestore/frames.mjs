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
  let rest = ''
  return bytes => {
    rest += decoder.decode(bytes, { stream: true })
    for (;;) {
      const line = rest.indexOf('\n')
      if (line < 0) return
      const length = rest.slice(0, line)
      if (!/^\d+$/.test(length)) throw new SyntaxError('a piece without its length')
      const end = line + 1 + Number(length)
      if (rest.length < end) return
      const messages = JSON.parse(rest.slice(line + 1, end))
      rest = rest.slice(end)
      for (const [number, content] of messages) onMessage(number, content)
    }
  }
}
