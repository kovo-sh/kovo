/**
 * Which value a lab fork's answer showed could have been issued there. Every fork is a copy of one target, so dates,
 * numbered names, phrases, slugs and small numbers stand on all of them, and a read that sends one proves no handover. A
 * value counts when it clears the kernel's issued-capability floor (`isWireCapabilityToken`) or is a shorter code that is
 * no word; a long run of letters that can be spoken (`workspaces`) is a word. Pure, shape only: no field name and no
 * wordlist decides.
 */
import { isWordIdentifierChain } from '../../core/text/word-chain.ts'
import { CAPABILITY_FLOOR_CHARS } from '../../kernel/support/tenancy-visibility-helpers.ts'
import { isWireCapabilityToken } from '../../kernel/support/wire-capability-tokens.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { jsonScalarsIn } from './json-scalars.ts'

const DATE_RE =
  // @syntactic-regex: rfc RFC 3339 5.6 / ISO 8601 — a calendar date (extended, basic or day-first), with its time and offset
  /(?<![a-z\d])(?:(?:19|20)\d\d([-/.]?)(?:0?[1-9]|1[0-2])\1(?:0?[1-9]|[12]\d|3[01])|\d{1,2}([-/.])\d{1,2}\2(?:19|20)\d\d)(?:t\d\d:?\d\d(?::?\d\d(?:[.,]\d+)?)?(?:z|[+-]\d\d:?\d\d)?)?(?![a-z\d])/g
const TIME_RE =
  // @syntactic-regex: rfc RFC 3339 5.6 — a time of day, with its offset
  /(?<![a-z\d])(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:[.,]\d+)?)?(?:z|[+-]\d\d:?\d\d)?(?![a-z\d])/g

/** The kernel's digit-code floor (`isWireCapabilityToken`): fewer digits are a counter or an enumerable id. */
const CODE_DIGITS = 6
/** Letters and digits mixed over fewer characters are an abbreviation (`mp3`, `b2b`), never a code (`zq81`). */
const MIXED_CODE_CHARS = 4

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
const isLetter = (ch: string): boolean => ch >= 'a' && ch <= 'z'

/** The segments of a slug, a path, or a dotted or underscored name. */
const segmentsOf = (word: string): string[] =>
  ['_', '.', '/', ':']
    .reduce((w, mark) => w.replaceAll(mark, '-'), word)
    .split('-')
    .filter(Boolean)

/** The letter runs and digit runs of one segment, in order; none when it holds any other character. */
function runsOf(segment: string): readonly string[] {
  const runs: string[] = []
  let last = ''
  for (const ch of segment) {
    if (!isDigit(ch) && !isLetter(ch)) return []
    if (last !== '' && isDigit(ch) === isDigit(last)) runs.push(`${runs.pop()}${ch}`)
    else runs.push(ch)
    last = ch
  }
  return runs
}

/** Letters that can be spoken: a vowel among them, and never more than this many other letters in a row. */
const SPOKEN_CLUSTER_CHARS = 4
function isWord(run: string): boolean {
  const clusters = ['e', 'i', 'o', 'u', 'y'].reduce((r, v) => r.replaceAll(v, 'a'), run).split('a')
  return (
    clusters.length > 1 &&
    clusters.every(c => c.length <= SPOKEN_CLUSTER_CHARS) &&
    isWordIdentifierChain(run)
  )
}

/** A number, a word, or a word beside its number (`alice42`, `10min`). */
const isPlainRuns = (runs: readonly string[]): boolean =>
  (runs.length === 1 || runs.length === 2) && runs.every(r => isDigit(r[0]!) || isWord(r))

/** Words, names and small numbers alone, once the dates and times are taken out (`alice.smith`, `/docs/42`, `2026-01-01`). */
function isPlain(word: string): boolean {
  // @syntactic-regex: rfc RFC 3339 5.6 — the two grammars above
  const rest = word.replace(DATE_RE, '').replace(TIME_RE, '')
  const digits = [...rest].filter(isDigit).length
  return digits < CODE_DIGITS && segmentsOf(rest).every(s => isPlainRuns(runsOf(s)))
}

/** One segment mixes letters and digits, and not as a word beside its number, or is a long run of letters that is no word. */
const isCode = (word: string): boolean =>
  segmentsOf(word).some(s => {
    const runs = runsOf(s)
    if (runs.length === 0 || isPlainRuns(runs)) return false
    return s.length >= (runs.length > 1 ? MIXED_CODE_CHARS : CAPABILITY_FLOOR_CHARS)
  })

/** RFC 4648 3.2: base64 ends in at most two `=` of padding, which say nothing about what it encodes. */
const withoutPadding = (word: string): string =>
  word.endsWith('==') ? word.slice(0, -2) : word.endsWith('=') ? word.slice(0, -1) : word

const isIssuedWord = (word: string): boolean =>
  !isPlain(word) && (isWireCapabilityToken(word, CAPABILITY_FLOOR_CHARS) || isCode(word))

/**
 * The case-folded `value` may have been minted by a server: it is no date, numbered name, phrase, slug or small number. A
 * padded base64 token reads as its unpadded spelling does.
 */
export const readsAsIssued = (value: string): boolean =>
  value.split(/\s+/).some(w => isIssuedWord(w) || isIssuedWord(withoutPadding(w)))

/** Every whole string of a JSON answer that a server may have issued as a capability: an export id, a code, a token. */
export function capabilityStringsOf(body: unknown): readonly string[] {
  const parsed = typeof body === 'string' ? parseJsonSafe(body) : { ok: true as const, value: body }
  if (!parsed.ok) return []
  const strings = jsonScalarsIn(parsed.value, null, () => null).flatMap(([, v]) =>
    typeof v === 'string' && isCapabilityString(v) ? [v] : [],
  )
  return [...new Set(strings)]
}

const isCapabilityString = (value: string): boolean =>
  value.length >= CAPABILITY_FLOOR_CHARS &&
  isWireCapabilityToken(value, CAPABILITY_FLOOR_CHARS) &&
  readsAsIssued(value.toLowerCase())
