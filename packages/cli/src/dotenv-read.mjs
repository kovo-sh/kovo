// Reads an env file as compose does (compose-go's `dotenv/parser.go`): `NAME=value` or `NAME: value`, an optional `export`,
// ` #` comments, and quoted values that may span lines. No variable expansion (`$NAME` stays as written) and no command
// execution. A line compose would refuse is skipped: compose itself says what is wrong with it.

/** Everything before the value, on one line. */
const ASSIGNMENT = /[^\S\n]*(?:export[^\S\n]+)?([\w.[\]-]+)[^\S\n]*[=:][^\S\n]*/y
/** The escapes compose replaces in a double-quoted value. */
const ESCAPE = /\\(?:0([0-7]{3})|([abfnrtv$"\\]))/g
const ESCAPED = Object.freeze({ a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', $: '$', '"': '"', '\\': '\\' })

/**
 * Every assignment in file order, empty values included, with its place in the text (`end`: just after the value).
 * @param {string} text @returns {{ name: string, value: string, start: number, end: number }[]}
 */
export function dotenvEntries(text) {
  const entries = []
  let at = 0
  while (at < text.length) {
    const newline = text.indexOf('\n', at)
    const lineEnd = newline === -1 ? text.length : newline
    ASSIGNMENT.lastIndex = at
    const match = ASSIGNMENT.exec(text)
    if (match === null) {
      at = lineEnd + 1
      continue
    }
    const from = ASSIGNMENT.lastIndex
    const quoted = readQuoted(text, from)
    const read = quoted ?? { value: unquoted(text.slice(from, lineEnd)), end: lineEnd }
    entries.push({ name: match[1], value: read.value, start: at, end: read.end })
    at = quoted === null ? lineEnd + 1 : read.end
  }
  return entries
}

/** The names and values of {@link dotenvEntries}. @param {string} text @returns {{ name: string, value: string }[]} */
export const parseDotenv = text => dotenvEntries(text).map(({ name, value }) => ({ name, value }))

/** The quoted value that starts at `from`, or null when there is none or its quote is never closed. */
function readQuoted(text, from) {
  const quote = text[from]
  if (quote !== '"' && quote !== "'") return null
  for (let i = from + 1; i < text.length; i++) {
    if (text[i] === '\\') i++
    else if (text[i] === quote) return { value: unescaped(text.slice(from + 1, i), quote), end: i + 1 }
  }
  return null
}

function unescaped(raw, quote) {
  if (quote === "'") return raw.replaceAll("\\'", "'")
  return raw.replace(ESCAPE, (_all, octal, char) => (octal === undefined ? ESCAPED[char] : String.fromCharCode(parseInt(octal, 8))))
}

/** A value without quotes ends at ` #`. One whose quote is never closed is its first line, as compose names it. */
function unquoted(raw) {
  const value = /^["']/.test(raw) ? raw.slice(1) : raw
  return value.split(' #')[0].trimEnd()
}
