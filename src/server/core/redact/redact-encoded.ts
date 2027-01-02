import { isUtf8 } from 'node:buffer'
import type { RenderHit } from './redact-heuristic.ts'
import type { SecretMatcher } from './redact-matcher.ts'

/**
 * Redaction of percent-encoded text, however often it was encoded, with work that grows with its length only: all layers
 * are taken off in one sweep, and every stretch of the text is shown to the patterns at most twice.
 */

/** A text without its percent-encoding. The arrays have one entry for each UTF-16 unit of `text`. */
interface Decoded {
  readonly text: string
  /** Where the unit stands in the encoded text. */
  readonly start: readonly number[]
  readonly end: readonly number[]
  /** How many layers of encoding were around it. */
  readonly layers: readonly number[]
}

/** What the patterns read: each character stands for the units `from` up to `to` of the decoded text. */
interface View {
  readonly text: string
  readonly from: readonly number[]
  readonly to: readonly number[]
}

interface Hidden {
  readonly from: number
  readonly to: number
  readonly placeholder: string
}

const PERCENT = 0x25

function hexDigit(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30
  const lower = code | 0x20
  return code > 0 && lower >= 0x61 && lower <= 0x66 ? lower - 0x57 : -1
}

/**
 * Takes off all layers in one sweep: an escape becomes its character as soon as its last digit is read, and that character
 * may complete the escape around it. Each step removes two characters. What is no escape stays as it is.
 */
function decodeAllLayers(encoded: string): Decoded {
  // An escaped byte above ASCII is kept as a negative number until its whole UTF-8 sequence is there.
  const codes: number[] = []
  const starts: number[] = []
  const ends: number[] = []
  const depths: number[] = []
  for (let i = 0; i < encoded.length; i += 1) {
    codes.push(encoded.charCodeAt(i))
    starts.push(i)
    ends.push(i + 1)
    depths.push(0)
    for (let at = codes.length - 3; at >= 0 && codes[at] === PERCENT; at = codes.length - 3) {
      const [high, low] = [hexDigit(codes[at + 1]!), hexDigit(codes[at + 2]!)]
      if (high < 0 || low < 0) break
      const byte = high * 16 + low
      codes[at] = byte < 0x80 ? byte : -byte
      ends[at] = ends[at + 2]!
      depths[at] = 1 + Math.max(depths[at]!, depths[at + 1]!, depths[at + 2]!)
      for (const list of [codes, starts, ends, depths]) list.length = at + 1
    }
  }
  const units: string[] = []
  const start: number[] = []
  const end: number[] = []
  const layers: number[] = []
  for (let i = 0, width = 1; i < codes.length; i += width) {
    const code = codes[i]!
    width = code >= 0 ? 1 : utf8Width(codes, i)
    const char =
      code >= 0 ? String.fromCharCode(code) : escapedBytes(codes, i, width).toString('utf8')
    const depth = Math.max(...depths.slice(i, i + width))
    for (let unit = 0; unit < char.length; unit += 1) {
      units.push(char[unit]!)
      start.push(starts[i]!)
      end.push(ends[i + width - 1]!)
      layers.push(depth)
    }
  }
  return { text: units.join(''), start, end, layers }
}

const escapedBytes = (codes: readonly number[], at: number, width: number): Buffer =>
  Buffer.from(codes.slice(at, at + width).map(code => -code))

/** How many codes from `at` are the escaped UTF-8 bytes of one character; 1 for a broken byte, which is read alone. */
function utf8Width(codes: readonly number[], at: number): number {
  const lead = -codes[at]!
  const width = lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : 2
  if (at + width > codes.length) return 1
  for (let i = at; i < at + width; i += 1) if (codes[i]! >= 0) return 1
  // The lead sets the width, so bytes that are valid together are exactly one character.
  return isUtf8(escapedBytes(codes, at, width)) ? width : 1
}

// @syntactic-regex: rfc RFC 3986 §2 — every character that a run of unreserved and percent-encoded characters cannot hold
const SEPARATOR = /[^\w.~+%-]/g

/**
 * The text as each layer shows it. Where a layer is taken off, its separators appear; those further in are still escapes, so
 * they end no value: `token%3Dabc%2526def` holds the one value `abc&def`. A view reaches from one separator of an outer layer
 * to the next. It shows the stretches next to its own separators, and one `%` for all that lies between deeper ones.
 */
function viewsOf({ text, layers }: Decoded): View[] {
  const at = [-1]
  for (const { index } of text.matchAll(SEPARATOR)) at.push(index)
  at.push(text.length)
  const last = at.length - 1

  /** `marks`: the separators of one layer (as places in `at`), between the two outer ones that bound the view. */
  const viewOf = (marks: readonly number[]): View => {
    const chars: string[] = []
    const from: number[] = []
    const to: number[] = []
    const show = (start: number, end: number): void => {
      for (let i = start; i < end; i += 1) {
        chars.push(text[i]!)
        from.push(i)
        to.push(i + 1)
      }
    }
    for (let n = 1; n < marks.length; n += 1) {
      const [left, right] = [marks[n - 1]!, marks[n]!]
      const isLast = n === marks.length - 1
      if (right === left + 1) show(at[left]! + 1, at[right]!)
      else {
        const deepStart = n === 1 ? at[left]! + 1 : at[left + 1]!
        const deepEnd = isLast ? at[right]! : at[right - 1]! + 1
        show(at[left]! + 1, deepStart)
        chars.push('%')
        from.push(deepStart)
        to.push(deepEnd)
        show(deepEnd, at[right]!)
      }
      if (!isLast) show(at[right]!, at[right]! + 1)
    }
    return { text: chars.join(''), from, to }
  }

  if (last === 1) return [viewOf([0, 1])]
  const views: View[] = []
  const open = [{ layer: 0, marks: [0] }]
  for (let mark = 1; mark <= last; mark += 1) {
    const layer = mark === last ? 0 : layers[at[mark]!]!
    let around = open.at(-1)!
    while (around.layer > layer) {
      views.push(viewOf([...around.marks, mark]))
      open.pop()
      around = open.at(-1)!
    }
    if (around.layer === layer) around.marks.push(mark)
    else open.push({ layer, marks: [around.marks.at(-1)!, mark] })
  }
  return views
}

/** First of the private-use characters that stand for a hidden character, one for each kind of placeholder. */
const FIRST_FILL = 0xe100

/** `encoded` with every secret of any layer replaced by its placeholder, and every other character as it was. */
export function redactAllLayers(
  encoded: string,
  matchers: readonly Pick<SecretMatcher, 'spans'>[],
  redactShapes: (text: string, render: RenderHit) => string,
): string {
  const decoded = decodeAllLayers(encoded)
  const hidden: Hidden[] = []
  const placeholders: string[] = []
  // A hidden value keeps its length, so its place is known; quotes around it stay.
  const fill: RenderHit = (match, keep, placeholder) => {
    const isQuoted = placeholder.startsWith('"')
    const bare = isQuoted ? placeholder.slice(1, -1) : placeholder
    if (!placeholders.includes(bare)) placeholders.push(bare)
    const quote = isQuoted && match[keep] === '"' ? 1 : 0
    const char = String.fromCharCode(FIRST_FILL + placeholders.indexOf(bare))
    const length = match.length - keep - 2 * quote
    return match.slice(0, keep + quote) + char.repeat(length) + match.slice(match.length - quote)
  }
  for (const view of viewsOf(decoded)) {
    const shown = redactShapes(view.text, fill)
    if (shown === view.text) continue
    for (let i = 0, next = 1; i < shown.length; i = next, next += 1) {
      if (shown[i] === view.text[i]) continue
      while (shown[next] === shown[i] && next < shown.length) next += 1
      const placeholder = placeholders[shown.charCodeAt(i) - FIRST_FILL]!
      hidden.push({ from: view.from[i]!, to: view.to[next - 1]!, placeholder })
    }
  }
  for (const matcher of matchers)
    for (const { start, end, placeholder } of matcher.spans(decoded.text))
      hidden.push({ from: start, to: end, placeholder })
  return hidden.length === 0 ? encoded : replaceHidden(encoded, decoded, hidden)
}

/** Overlapping places become one, named as the longest of them; of two that are equal, as the later (the outer layer). */
function replaceHidden(encoded: string, { start, end }: Decoded, hidden: Hidden[]): string {
  hidden.sort((a, b) => a.from - b.from || b.to - a.to)
  const parts: string[] = []
  let cursor = 0
  for (let i = 0; i < hidden.length;) {
    let longest = hidden[i]!
    const from = longest.from
    let to = longest.to
    for (i += 1; i < hidden.length && hidden[i]!.from < to; i += 1) {
      const next = hidden[i]!
      if (next.to - next.from >= longest.to - longest.from) longest = next
      to = Math.max(to, next.to)
    }
    parts.push(encoded.slice(cursor, start[from]), longest.placeholder)
    cursor = end[to - 1]!
  }
  parts.push(encoded.slice(cursor))
  return parts.join('')
}

/** `text` without any layer of percent-encoding. */
export const withoutLayers = (text: string): string => decodeAllLayers(text).text
