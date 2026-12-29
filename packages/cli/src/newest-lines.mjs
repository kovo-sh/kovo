// The newest lines of an output that can be longer than one text (V8 ends the program beyond 512 MiB): only as many as were asked
// for are held while it is read.

/** @typedef {{ add: (chunk: string) => void, text: () => string }} Capture what a runner keeps of one output stream */

/**
 * @param {number} count how many lines to keep @param {number} lineChars what is kept of one line, from its start
 * @returns {Capture}
 */
export function newestLines(count, lineChars) {
  /** The last `count` whole lines; once full, `oldest` is the one the next line replaces. @type {string[]} */
  const lines = []
  let oldest = 0
  /** The line still being written. */
  let open = ''
  const extend = (/** @type {string} */ part) => {
    if (open.length < lineChars) open += part.slice(0, lineChars - open.length)
  }
  const close = () => {
    if (lines.length < count) lines.push(open)
    else if (count > 0) {
      lines[oldest] = open
      oldest = (oldest + 1) % count
    }
    open = ''
  }
  return {
    add(chunk) {
      let from = 0
      for (let end = chunk.indexOf('\n'); end !== -1; end = chunk.indexOf('\n', from)) {
        extend(chunk.slice(from, end))
        close()
        from = end + 1
      }
      extend(chunk.slice(from))
    },
    text() {
      if (count === 0) return ''
      const inOrder = [...lines.slice(oldest), ...lines.slice(0, oldest)]
      if (open === '') return inOrder.map(line => `${line}\n`).join('')
      // The unfinished last line is one of them.
      return [...inOrder.slice(inOrder.length === count ? 1 : 0), open].join('\n')
    },
  }
}
