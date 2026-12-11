/**
 * Linear-time quoted-literal / block-comment masking shared by the policy walkers.
 *
 * Replaces the backtracking `/(["'`])(?:\\.|(?!\1).)*\1/g` string matcher: its two alternatives both consume a
 * backslash, so an unterminated quote followed by a backslash run (an inline RFC-5322 email regex literal, an
 * escaped JSON blob) explores Fibonacci(run) paths. V8's linear fallback engine cannot take that pattern (back-reference
 * + lookahead), so one such source line pinned the run's event loop inside the synchronous session static surface and
 * no deadline timer or abort could ever fire. This scanner keeps the regex's pairing (single-line literals, escape-aware,
 * an unterminated quote stays plain text) in one pass per line.
 */

const QUOTES = new Set(['"', "'", '`'])
/** Characters JS `.` never matches: a literal (and an escape pair) stops at any of them. */
const LINE_TERMINATORS = new Set(['\n', '\r', '\u2028', '\u2029'])

/**
 * Closing-quote index of the literal opened at `open`, or -1. The escape-aware close wins; with none, the last
 * escaped quote of the scan closes it (the backtracking regex's first success), else the quote is plain text.
 */
function literalClose(text: string, open: number): number {
  const q = text[open]!
  let escapedQuote = -1
  for (let i = open + 1; i < text.length; i += 1) {
    const c = text[i]!
    if (LINE_TERMINATORS.has(c)) break
    if (c === q) return i
    if (c === '\\') {
      const n = text[i + 1]
      if (n === undefined || LINE_TERMINATORS.has(n)) break
      if (n === q) escapedQuote = i + 1
      i += 1
    }
  }
  return escapedQuote
}

/**
 * `text.replace(/(["'`])(?:\\.|(?!\1).)*\1/g, fn)` in linear time: every single-line quoted literal (quotes included)
 * is replaced by `fn(literal)`. A failed opener means no same-quote closer remains on its line, so each quote kind fails
 * at most once per line and every scanned span is disjoint.
 */
export function replaceQuotedLiterals(text: string, fn: (literal: string) => string): string {
  let out = ''
  let from = 0
  const dead = new Map<string, number>() // quote -> line-start index after which it has no closer on that line
  let lineStart = 0
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i]!
    if (LINE_TERMINATORS.has(c)) {
      lineStart = i + 1
      continue
    }
    if (!QUOTES.has(c) || dead.get(c) === lineStart) continue
    const close = literalClose(text, i)
    if (close < 0) {
      dead.set(c, lineStart)
      continue
    }
    out += text.slice(from, i) + fn(text.slice(i, close + 1))
    from = close + 1
    i = close
  }
  return from === 0 ? text : out + text.slice(from)
}

/**
 * `text.replace(/\/\*[\s\S]*?\*\//g, blank)` in linear time: same-length blanking (newlines kept) of every closed
 * `/* ... *\/` span. An unterminated opener stays plain text, and once no closer remains no later opener can close.
 */
export function maskBlockComments(text: string): string {
  let out = ''
  let from = 0
  for (let open = text.indexOf('/*'); open >= 0; open = text.indexOf('/*', from)) {
    const end = text.indexOf('*/', open + 2)
    if (end < 0) break
    out += text.slice(from, open) + text.slice(open, end + 2).replace(/[^\n]/g, ' ')
    from = end + 2
  }
  return from === 0 ? text : out + text.slice(from)
}
