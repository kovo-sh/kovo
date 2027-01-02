/**
 * The one reader of "may this text hand a sink nonce to its receiver?" (`layer: core`). Pure: no I/O, no clock, no
 * regular expression, so the browser boundary, the prove host and the kernel can all read a plane the same way.
 *
 * A plane may carry the nonce when any layer of its decode closure (percent, JS / JSON string escapes and HTML character
 * references, alone or combined, at any nesting) spells it verbatim, as CSS escapes, around zero-width characters, or as
 * a Base64 / Base64URL run at any byte alignment. A `%XX` byte that is not UTF-8 (a legacy Latin-1 name) is no nonce
 * character and hides none: the bytes around it are still compared. The answer only ever withholds a confirmation, never
 * grants one.
 *
 * A reader with its own match rules takes the decoded texts alone ({@link sinkNonceTexts}) and names its decoding, so a
 * plane that refuses a malformed `%XX` never reads past one.
 */
import { namedCharRefAt } from './html-char-refs.ts'

const isHex = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)
const isDigit = (c: number): boolean => c >= 48 && c <= 57
const isOctal = (c: number): boolean => c >= 48 && c <= 55

/** The `n` hex digits at `t[i]` as a number (`null`: fewer than `n`, or a non-hex digit). */
function hexAt(t: string, i: number, n: number): number | null {
  if (i + n > t.length) return null
  for (let k = i; k < i + n; k += 1) if (!isHex(t.charCodeAt(k))) return null
  return Number.parseInt(t.slice(i, i + n), 16)
}

/** The end index of the run of characters at `t[i]` passing `ok`. */
function runEnd(t: string, i: number, ok: (c: number) => boolean, limit = t.length): number {
  let j = i
  while (j < limit && j < t.length && ok(t.charCodeAt(j))) j += 1
  return j
}

/** A code point as the HTML and CSS parsers map it (`0`, a surrogate or past U+10FFFF: U+FFFD). */
const scalarText = (cp: number): string =>
  cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) ? '\uFFFD' : String.fromCodePoint(cp)

/** One decoded introducer: its text and end index, `null` (it stays literal), or a `%XX` byte that is not UTF-8. */
type Step = readonly [text: string, end: number] | 'non_utf8' | null

/** How a decode closure reads a `%XX` byte that is part of no UTF-8 sequence. */
type NonUtf8Percent = 'skip_byte' | 'refuse'

/**
 * The texts a plane is read as. `render_closure`: every text any nesting of the percent, JS and HTML decoders reaches.
 * `uri_component`: the plane and its one strict `decodeURIComponent`, which refuses any malformed escape (a bare `%`
 * included).
 */
export type SinkNonceDecoding =
  | { readonly kind: 'render_closure'; readonly nonUtf8Percent: NonUtf8Percent }
  | { readonly kind: 'uri_component' }

/**
 * A `%XX` byte that is part of no UTF-8 sequence. It reads as U+00AD, which {@link withoutZeroWidth} drops, so a nonce is
 * found whether its reader keeps such a byte, drops it, or reads Latin-1 (where `%AD` is that very character).
 */
const NON_UTF8_BYTE = '\u00AD'

/** `decodeURIComponent`, or `null` on any malformed escape. */
function uriComponentOrNull(t: string): string | null {
  try {
    return decodeURIComponent(t)
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
}

/** The UTF-8 character the `%XX` escapes at `t[i]` spell. */
function percentCharAt(t: string, i: number): Step {
  const lead = hexAt(t, i + 1, 2) ?? 0
  const end = i + 3 * (lead < 0xc0 ? 1 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4)
  const text = uriComponentOrNull(t.slice(i, end))
  return text === null ? 'non_utf8' : [text, end]
}

/** One `%XX` character and the legacy `unescape` `%uHHHH`; a `%` before anything else stays literal (WHATWG). */
function percentStep(t: string, i: number): Step {
  if (t[i + 1] === 'u' || t[i + 1] === 'U') {
    const cp = hexAt(t, i + 2, 4)
    return cp === null ? null : [String.fromCharCode(cp), i + 6]
  }
  return hexAt(t, i + 1, 2) === null ? null : percentCharAt(t, i)
}

/** A JS `SingleEscapeCharacter`'s value; any other non-escape character stands for itself. */
function jsSingleEscape(c: string): string {
  switch (c) {
    case 'b':
      return '\b'
    case 'f':
      return '\f'
    case 'n':
      return '\n'
    case 'r':
      return '\r'
    case 't':
      return '\t'
    case 'v':
      return '\v'
    default:
      return c
  }
}

/**
 * A JS / JSON string-literal escape (ECMA-262 sloppy mode): `\xHH`, `\uHHHH`, `\u{H...}`, a legacy octal, a
 * single-character escape, a line continuation and an identity escape. A malformed `\x` / `\u` stays literal.
 */
function backslashStep(t: string, i: number): Step {
  const c = t[i + 1]
  if (c === undefined) return null
  if (c === 'x') {
    const cp = hexAt(t, i + 2, 2)
    return cp === null ? null : [String.fromCharCode(cp), i + 4]
  }
  if (c === 'u' && t[i + 2] === '{') {
    const end = runEnd(t, i + 3, isHex)
    const cp = end > i + 3 && t[end] === '}' ? Number.parseInt(t.slice(i + 3, end), 16) : NaN
    return cp <= 0x10ffff ? [String.fromCodePoint(cp), end + 1] : null
  }
  if (c === 'u') {
    const cp = hexAt(t, i + 2, 4)
    return cp === null ? null : [String.fromCharCode(cp), i + 6]
  }
  if (isOctal(c.charCodeAt(0))) {
    // At most three digits and never past `\377`.
    const end = runEnd(t, i + 1, isOctal, i + 1 + (c <= '3' ? 3 : 2))
    return [String.fromCharCode(Number.parseInt(t.slice(i + 1, end), 8)), end]
  }
  if (c === '\r') return ['', t[i + 2] === '\n' ? i + 3 : i + 2]
  if (c === '\n' || c === '\u2028' || c === '\u2029') return ['', i + 2]
  return [jsSingleEscape(c), i + 2]
}

/** An HTML numeric reference (`;` optional) or a named one of the WHATWG table. */
function ampStep(t: string, i: number): Step {
  if (t[i + 1] === '#') {
    const hex = t[i + 2] === 'x' || t[i + 2] === 'X'
    const from = hex ? i + 3 : i + 2
    const end = runEnd(t, from, hex ? isHex : isDigit)
    if (end === from) return null
    const cp = Number.parseInt(t.slice(from, end), hex ? 16 : 10)
    return [scalarText(cp), t[end] === ';' ? end + 1 : end]
  }
  const named = namedCharRefAt(t, i)
  return named === null ? null : [named.text, named.end]
}

const STEPS = { '%': percentStep, '\\': backslashStep, '&': ampStep } as const
type Introducer = keyof typeof STEPS

/**
 * Each codec alone and all three in one pass. The combined pass alone is unsound: a JS introducer before a nonce whose
 * first character is an escape letter consumes it there, while the HTML-only decode still spells it.
 */
const DECODERS: readonly (readonly Introducer[])[] = [['%', '\\', '&'], ['%'], ['\\'], ['&']]

/** One left-to-right pass of `codecs` (`null`: it met a `%XX` byte that is not UTF-8 and `nonUtf8` refuses it). */
function decodePass(
  t: string,
  codecs: readonly Introducer[],
  nonUtf8: NonUtf8Percent,
): string | null {
  let out = ''
  let copied = 0
  for (let i = 0; i < t.length;) {
    const codec = codecs.find(c => c === t[i])
    const step = codec === undefined ? null : STEPS[codec](t, i)
    if (step === null) {
      i += 1
      continue
    }
    if (step === 'non_utf8' && nonUtf8 === 'refuse') return null
    const [text, end] = step === 'non_utf8' ? [NON_UTF8_BYTE, i + 3] : step
    out += t.slice(copied, i) + text
    copied = i = end
  }
  return copied === 0 ? t : out + t.slice(copied)
}

/**
 * `raw` and every text any sequence of {@link DECODERS} passes reaches. Each changing pass strictly shortens the text, so
 * the closure is finite; `null` = a refused pass, or one that did not shorten (never expected).
 */
function decodedLayers(raw: string, nonUtf8: NonUtf8Percent): readonly string[] | null {
  const layers = [raw]
  const seen = new Set(layers)
  for (const cur of layers) {
    for (const codecs of DECODERS) {
      const next = decodePass(cur, codecs, nonUtf8)
      if (next === null) return null
      if (seen.has(next)) continue
      if (next.length >= cur.length) return null
      seen.add(next)
      layers.push(next)
    }
  }
  return layers
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected sink nonce decoding: ${String(value)}`)
}

/** Every text `raw` reads as under `decoding`, itself first (`null`: refused, so it may carry anything). */
export function sinkNonceTexts(raw: string, decoding: SinkNonceDecoding): readonly string[] | null {
  switch (decoding.kind) {
    case 'render_closure':
      return decodedLayers(raw, decoding.nonUtf8Percent)
    case 'uri_component': {
      const decoded = uriComponentOrNull(raw)
      return decoded === null ? null : [raw, decoded]
    }
    default:
      return assertNever(decoding)
  }
}

/** CSS Syntax 4.3.7 escapes decoded; an escaped newline or a trailing backslash stays verbatim. */
export function cssUnescaped(t: string): string {
  let out = ''
  let copied = 0
  for (let i = t.indexOf('\\'); i !== -1; i = t.indexOf('\\', i)) {
    const next = t[i + 1]
    if (next === undefined || next === '\n') {
      i += 1
      continue
    }
    const hexEnd = runEnd(t, i + 1, isHex, i + 7)
    const isEscapedChar = hexEnd === i + 1
    out += t.slice(copied, i)
    out += isEscapedChar ? next : scalarText(Number.parseInt(t.slice(i + 1, hexEnd), 16))
    const after = t[hexEnd]
    const spaced = after === ' ' || after === '\t' || after === '\n'
    i = isEscapedChar ? i + 2 : spaced ? hexEnd + 1 : hexEnd
    copied = i
  }
  return out + t.slice(copied)
}

/** U+00AD, U+200B..U+200F, U+2060 and U+FEFF: characters a reader never sees and a sanitizer drops. */
const isZeroWidth = (c: number): boolean =>
  c === 0xad || (c >= 0x200b && c <= 0x200f) || c === 0x2060 || c === 0xfeff

function withoutZeroWidth(t: string): string {
  let out = ''
  let copied = 0
  for (let i = 0; i < t.length; i += 1) {
    if (!isZeroWidth(t.charCodeAt(i))) continue
    out += t.slice(copied, i)
    copied = i + 1
  }
  return copied === 0 ? t : out + t.slice(copied)
}

const BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'

/** The Base64 and Base64URL characters `text` alone decides, at each of the three byte alignments it can start at. */
function base64Cores(text: string): readonly string[] {
  const bytes = new TextEncoder().encode(text)
  return [0, 1, 2].flatMap(lead => {
    const bitAt = (bit: number): number => {
      const byte = bytes[Math.floor(bit / 8) - lead] ?? 0
      return (byte >> (7 - (bit % 8))) & 1
    }
    const sextets: number[] = []
    const end = (lead + bytes.length) * 8
    for (let at = Math.ceil((lead * 8) / 6) * 6; at + 6 <= end; at += 6)
      sextets.push([0, 1, 2, 3, 4, 5].reduce((v, k) => (v << 1) | bitAt(at + k), 0))
    // A core this short is in any text: it names nothing.
    if (sextets.length < 4) return []
    const spelled = (last: string) => sextets.map(s => (BASE64 + last)[s]!).join('')
    return [...new Set([spelled('+/'), spelled('-_')])]
  })
}

/** Whether `raw` may carry `nonce` to whoever reads it, in any encoding a browser or an app may decode (see the header). */
export function sinkNoncePlaneMayCarry(raw: string, nonce: string): boolean {
  if (nonce.length === 0) return false
  if (raw.includes(nonce)) return true
  const layers = decodedLayers(raw, 'skip_byte')
  if (layers === null) return true
  const cores = base64Cores(nonce)
  return layers
    .flatMap(t => [t, withoutZeroWidth(t)])
    .some(
      t => t.includes(nonce) || cssUnescaped(t).includes(nonce) || cores.some(c => t.includes(c)),
    )
}
