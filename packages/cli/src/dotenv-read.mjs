// Reads an env file as compose does (compose-go's `dotenv/parser.go`): `NAME=value` or `NAME: value`, an optional `export`,
// a bare `NAME`, ` #` comments, and quoted values that may span lines. No variable expansion (`$NAME` stays as written) and
// no command execution. Where compose would refuse the file, the reading says so (`refusal`) and goes on with the next line.
//
// A quote that is never closed can still read as a value of several lines: it ends at the next quote, whatever line that is
// on, and compose accepts the file when the rest of that line happens to read as a name (`SIZE=5"`, `URL="http://app"`).
// Compose itself reads those like a private key, so `mayHoldOtherLines` doubts every value of several lines that does not prove
// itself whole, and never judges what one of its lines looks like.

/** @typedef {{ name: string, value: string, start: number, end: number }} DotenvEntry `start` / `end`: its place in the text,
 *   from its name (or `export`) to just after its value */
/**
 * @typedef {{ why: 'open_quote', line: number } | { why: 'after_quote', line: number, closed: number }
 *   | { why: 'not_a_setting', line: number } | { why: 'other_lines', line: number, closed: number }} DotenvProblem
 *   `line`: 1-based, where the quote opens (or the unreadable line); `closed`: the line it closes on
 */

/** What compose skips inside a statement (it never crosses a line). */
const BLANK = '\\t\\v\\f\\r \\x85\\xa0'
const BLANKS = new RegExp(`[${BLANK}]*`, 'y')
/** What compose skips between statements, and drops at the end of a value. */
const SPACE = '\\t-\\r \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000'
const BETWEEN = new RegExp(`(?:[${SPACE}]|#[^\\n]*)*`, 'y')
const TRAILING = new RegExp(`[${SPACE}]+$`)
const EXPORT = /export(?=[\t\n\f\r ])/y
const NAME = new RegExp(`[\\p{L}\\p{N}_.[\\]${BLANK}-]*`, 'uy')
/** The escapes compose replaces in a double-quoted value. */
const ESCAPE = /\\(?:0([0-7]{3})|([abfnrtv$"\\]))/g
const ESCAPED = Object.freeze({ a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', $: '$', '"': '"', '\\': '\\' })
/** One PEM block and nothing else: its label and its base64. */
const KEY_BLOCK = /^-----BEGIN ([A-Z0-9 ]+)-----\s([A-Za-z0-9+/=\s]+)\s-----END \1-----$/
const BOM = '\ufeff'

/** @param {RegExp} pattern sticky @param {string} text @param {number} from @returns {number} where the match ends */
function skip(pattern, text, from) {
  pattern.lastIndex = from
  return pattern.test(text) ? pattern.lastIndex : from
}

const lineAt = (text, at) => text.slice(0, at).split('\n').length
const lineStartOf = (text, at) => Math.max(text.startsWith(BOM) ? BOM.length : 0, text.lastIndexOf('\n', at - 1) + 1)
function lineEndOf(text, at) {
  const newline = text.indexOf('\n', at)
  return newline === -1 ? text.length : newline
}

/**
 * Every assignment in file order, empty values included, and the first thing compose refuses the file for (null: nothing).
 * @param {string} text @returns {{ entries: DotenvEntry[], refusal: DotenvProblem | null }}
 */
export function readDotenv(text) {
  /** @type {DotenvEntry[]} */
  const entries = []
  /** @type {DotenvProblem | null} */
  let refusal = null
  /** The quoted value just read, while still on the line it closes on. @type {DotenvEntry | null} */
  let quotedBefore = null
  let at = text.startsWith(BOM) ? BOM.length : 0
  for (;;) {
    const start = skip(BETWEEN, text, at)
    if (start >= text.length) return { entries, refusal }
    if (quotedBefore !== null && text.slice(quotedBefore.end, start).includes('\n')) quotedBefore = null
    const exported = skip(EXPORT, text, start)
    const from = exported === start ? start : skip(BLANKS, text, exported)
    const nameEnd = skip(NAME, text, from)
    const name = text.slice(from, nameEnd).replace(TRAILING, '')
    const next = text[nameEnd]
    if (name === '' || (name.includes(' ') && next !== undefined) || ![undefined, '\n', '=', ':'].includes(next)) {
      refusal ??= quotedBefore === null
        ? { why: 'not_a_setting', line: lineAt(text, start) }
        : { why: 'after_quote', line: lineAt(text, quotedBefore.start), closed: lineAt(text, quotedBefore.end) }
      quotedBefore = null
      at = lineEndOf(text, start)
      continue
    }
    if (next === undefined || next === '\n') {
      at = nameEnd
      continue
    }
    const valueAt = skip(BLANKS, text, nameEnd + 1)
    const lineEnd = lineEndOf(text, valueAt)
    const quoted = readQuoted(text, valueAt)
    if (quoted.kind === 'closed') {
      quotedBefore = { name, value: quoted.value, start, end: quoted.end }
      entries.push(quotedBefore)
      at = quoted.end
      continue
    }
    if (quoted.kind === 'open') refusal ??= { why: 'open_quote', line: lineAt(text, start) }
    // One whose quote is never closed counts as its first line here.
    const value = text.slice(valueAt, lineEnd).split(' #')[0].replace(TRAILING, '')
    entries.push({ name, value: quoted.kind === 'open' ? value.slice(1) : value, start, end: valueAt + value.length })
    quotedBefore = null
    at = lineEnd
  }
}

/** The entries of {@link readDotenv}. @param {string} text @returns {DotenvEntry[]} */
export const dotenvEntries = text => readDotenv(text).entries

/** The names and values of {@link readDotenv}. @param {string} text @returns {{ name: string, value: string }[]} */
export const parseDotenv = text => dotenvEntries(text).map(({ name, value }) => ({ name, value }))

/** @param {string} text @param {number} from @returns {{ kind: 'none' } | { kind: 'open' } | { kind: 'closed', value: string, end: number }} */
function readQuoted(text, from) {
  const quote = text[from]
  if (quote !== '"' && quote !== "'") return { kind: 'none' }
  for (let i = from + 1; i < text.length; i++) {
    if (text[i] === '\\') i++
    else if (text[i] === quote) return { kind: 'closed', value: unescaped(text.slice(from + 1, i), quote), end: i + 1 }
  }
  return { kind: 'open' }
}

function unescaped(raw, quote) {
  if (quote === "'") return raw.replaceAll("\\'", "'")
  return raw.replace(ESCAPE, (_all, octal, char) => (octal === undefined ? ESCAPED[char] : String.fromCharCode(parseInt(octal, 8))))
}

/**
 * Whether a value may have taken in other lines, as one does whose own closing quote is missing: it has several lines and is
 * neither a complete key block nor complete JSON, which have no room for a line that is not theirs.
 * @param {string} text @param {DotenvEntry} entry
 */
function mayHoldOtherLines(text, { value, start, end }) {
  return text.slice(start, end).includes('\n') && !isKeyBlock(value) && !isJson(value)
}

/** A PEM block whose content (DER) is exactly as long as it says, so no line is missing and none was added. @param {string} value */
function isKeyBlock(value) {
  const base64 = KEY_BLOCK.exec(value.trim())?.[2].replace(/\s/g, '')
  if (base64 === undefined) return false
  const der = Buffer.from(base64, 'base64')
  if (der.toString('base64') !== base64 || der.length < 2 || der[0] !== 0x30) return false
  // Below 0x80 the second byte is the length itself, above it the number of bytes that hold the length.
  if (der[1] < 0x80) return der.length === 2 + der[1]
  const size = der[1] - 0x80
  return size >= 1 && size <= 4 && der.length > 2 + size && der.length === 2 + size + der.readUIntBE(2, size)
}

/** A whole JSON object or list. @param {string} value */
function isJson(value) {
  try {
    const parsed = JSON.parse(value)
    return typeof parsed === 'object' && parsed !== null
  } catch (error) {
    if (error instanceof SyntaxError) return false
    throw error
  }
}

/**
 * Every value to hide where Kovo shows what the lab printed. Where a missing quote leaves open what the values are (compose
 * refuses the file, or a value may have taken in other lines), each line in question also counts on its own.
 * @param {string} text @returns {{ name: string, value: string }[]}
 */
export function dotenvValuesToHide(text) {
  const { entries, refusal } = readDotenv(text)
  const doubtful = refusal === null ? entries.filter(entry => mayHoldOtherLines(text, entry)) : [{ name: null, start: 0, end: text.length }]
  const alone = doubtful.flatMap(({ name, start, end }) => {
    const first = lineAt(text, start)
    const lines = text.slice(lineStartOf(text, start), lineEndOf(text, end)).split('\n')
    return lines.flatMap((line, i) => valuesOfLine(line, name ?? `line ${first + i}`))
  })
  const all = [...entries.map(({ name, value }) => ({ name, value })), ...alone]
  return all.filter(({ value }, i) => value !== '' && all.findIndex(other => other.value === value) === i)
}

/** What a line may hold when read on its own: its value as compose reads it, and all that stands after the name. */
function valuesOfLine(line, unnamed) {
  if (/^\s*#/.test(line)) return []
  const read = parseDotenv(line)
  const written = line.replace(/^[^=:]*[=:]/, '').trim().replace(/^["']|["']$/g, '')
  // Brackets and the like alone are no secret, and are everywhere in a log.
  return [...read, { name: read[0]?.name ?? unnamed, value: written }].filter(({ value }) => /[\p{L}\p{N}]/u.test(value))
}

/**
 * The text with `NAME=value` set and nothing else changed: an earlier value goes with all its lines, and the new one stands at
 * the end, or in the place of the earlier one when another value refers to it (`${NAME}` only finds what is set above it).
 * An earlier value that may have taken in other lines is refused, not replaced.
 * The result is read back before it is given out, so a text that lost or changed anything else is never written.
 * @param {string} text @param {string} name @param {string} value
 * @returns {{ kind: 'next', text: string } | { kind: 'refused', problem: DotenvProblem | { why: 'reads_back_differently' } }}
 */
export function withDotenvValue(text, name, value) {
  const { entries, refusal } = readDotenv(text)
  if (refusal !== null) return { kind: 'refused', problem: refusal }
  const own = entries.filter(entry => entry.name === name)
  const torn = own.find(entry => mayHoldOtherLines(text, entry))
  if (torn !== undefined)
    return { kind: 'refused', problem: { why: 'other_lines', line: lineAt(text, torn.start), closed: lineAt(text, torn.end) } }
  const line = `${name}=${value}`
  const referred = [...text.matchAll(/\$\{?(\w+)/g)].some(match => match[1] === name)
  let next
  if (referred && own.length > 0) {
    const [first, ...later] = own
    const space = /^#/.test(text.slice(first.end)) ? ' ' : ''
    next = `${text.slice(0, first.start)}${line}${space}${cutOut(text, later).slice(first.end)}`
  } else {
    const kept = cutOut(text, own)
    const eol = /\r\n[^\n]*$/.test(text) ? '\r\n' : '\n'
    next = `${kept}${kept === '' || kept === BOM || kept.endsWith('\n') ? '' : eol}${line}${eol}`
  }
  return onlySets(text, next, name, value) ? { kind: 'next', text: next } : { kind: 'refused', problem: { why: 'reads_back_differently' } }
}

/** The text without these entries: a line that held nothing else goes, a comment behind the value stays. */
function cutOut(text, entries) {
  // From the last one up, so the places of the others stay right.
  for (const { start, end } of [...entries].reverse()) {
    const lineStart = lineStartOf(text, start)
    const lineEnd = lineEndOf(text, end)
    const alone = text.slice(lineStart, start).trim() === ''
    const rest = text.slice(end, lineEnd)
    if (alone && rest.trim() === '') text = text.slice(0, lineStart) + text.slice(lineEnd + 1)
    else if (alone) text = text.slice(0, lineStart) + rest.trimStart() + text.slice(lineEnd)
    else text = text.slice(0, start) + text.slice(end)
  }
  return text
}

/** Whether `after` is `before` with only this variable set: read again from the text, not from how it was put together. */
function onlySets(before, after, name, value) {
  const read = readDotenv(after)
  const own = read.entries.filter(entry => entry.name === name)
  if (read.refusal !== null || own.length !== 1 || own[0].value !== value) return false
  const others = parseDotenv(before).filter(entry => entry.name !== name)
  const kept = read.entries.filter(entry => entry.name !== name)
  if (others.length !== kept.length || others.some((o, i) => o.name !== kept[i].name || o.value !== kept[i].value)) return false
  // Comments, blank lines and line endings; the last line may have got the line ending it lacked.
  const rest = cutOut(before, dotenvEntries(before).filter(entry => entry.name === name))
  const left = cutOut(after, own)
  return left === rest || (!rest.endsWith('\n') && left.replace(/\r?\n$/, '') === rest)
}

/** What is wrong and what to do about it, for the user; never a value. @param {DotenvProblem} problem @param {string} file */
export function dotenvProblemText(problem, file) {
  switch (problem.why) {
    case 'open_quote':
      return `line ${problem.line} of ${file} opens a quote that is never closed. Close it`
    case 'after_quote':
      return problem.closed === problem.line
        ? `line ${problem.line} of ${file} has more text after its closing quote. Fix that line`
        : `line ${problem.line} of ${file} opens a quote that is not closed there, so it runs on to line ${problem.closed}. Close it on line ${problem.line}`
    case 'other_lines':
      return (
        `line ${problem.line} of ${file} opens a quote that closes only on line ${problem.closed}, so the lines up to there may be other settings. ` +
        `Close it on line ${problem.line}, or delete that value if all of those lines belong to it`
      )
    case 'not_a_setting':
      return `line ${problem.line} of ${file} is no NAME=value line, and Docker Compose refuses the whole file for it. Fix that line`
    default:
      throw new Error(`unexpected env file problem ${JSON.stringify(problem)}`)
  }
}
