/**
 * Decoded request-plane view (FIX-QA-08B119959).
 *
 * One kernel reading of request-plane keys and text. Urlencoded planes (query string, form body) decode through the
 * one `core/http/decoded-param-plane.ts` `DecodedParamPlane` (ADT-C Part 2), keys compare case-folded, and a key the
 * request carries more than once is an explicit `ambiguous_duplicate` reading: never first-wins, last-wins, a silent `null`, or a
 * fallback to another plane (servers disagree on which duplicate they read). Absence searches run the polarity-typed
 * `plane-decode` search over each raw plane and its form `+` view with a case-folded match, so a percent-encoded,
 * double-encoded, `+`-spaced or case variant of a needle never witnesses absence.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import {
  type DecodedParamPlaneParse,
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../../core/http/decoded-param-plane.ts'
import { type PlaneRunFloor, planesWitnessAbsence } from './plane-decode.ts'

/** One key's reading on the decoded request plane (`unreadable`: a plane that may carry the key could not be read). */
export type DecodedKeyReading =
  | { readonly kind: 'single'; readonly value: string }
  | { readonly kind: 'ambiguous_duplicate'; readonly values: readonly string[] }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unreadable' }

/** One decoded `(key, value)` pair in wire order. */
export type DecodedPair = readonly [key: string, value: string]

const fold = (s: string): string => s.toLowerCase()
const ABSENT: DecodedKeyReading = Object.freeze({ kind: 'absent' })
/** The reading of a plane that may carry the key but cannot be read whole (fail closed: never `absent`). */
export const UNREADABLE_KEY: DecodedKeyReading = Object.freeze({ kind: 'unreadable' })

/** Every value a key carries (wire order) as one reading: none `absent`, one `single`, more `ambiguous_duplicate`. */
export function readingOfValues(values: readonly string[]): DecodedKeyReading {
  if (values.length === 0) return ABSENT
  if (values.length === 1) return Object.freeze({ kind: 'single', value: values[0]! })
  return Object.freeze({ kind: 'ambiguous_duplicate', values: Object.freeze([...values]) })
}

/**
 * A urlencoded plane read through the one `DecodedParamPlane`: `pairs` (wire order, repeated keys kept) or `unreadable`
 * (a malformed `%` escape or invalid UTF-8; never its raw spelling as a reading). `segmentPairs` is each `&` segment read
 * alone (decoded when it decodes, its raw spelling otherwise): never a single-key reading or an exemption. A confirm-side
 * digest bound through it stays decorative (echo-exclusion and ablation reads count the plane as lost).
 */
export type UrlencodedPlaneReading =
  | { readonly kind: 'pairs'; readonly pairs: readonly DecodedPair[] }
  | { readonly kind: 'unreadable'; readonly segmentPairs: readonly DecodedPair[] }

/** `form`: WHATWG `+` is a space; `literal`: RFC 3986 `+` stays literal. */
export type UrlencodedPlusReading = 'form' | 'literal'

const parsePlane = (text: string, plus: UrlencodedPlusReading): DecodedParamPlaneParse => {
  const t = text.startsWith('?') ? `%3F${text.slice(1)}` : text
  return plus === 'form' ? parseDecodedFormUrlEncodedPlane(t) : parseDecodedQueryPlane(t)
}
const planeEntries = (p: DecodedParamPlaneParse): readonly DecodedPair[] | null => {
  switch (p.kind) {
    case 'malformed_percent_encoding':
      return null
    case 'unique':
    case 'ambiguous_duplicate_key':
      return p.entries
    default:
      throw new TypeError(`decoded-request-plane: unhandled param plane ${JSON.stringify(p)}`)
  }
}

const hexNibble = (code: number): number =>
  code >= 48 && code <= 57
    ? code - 48
    : code >= 65 && code <= 70
      ? code - 55
      : code >= 97 && code <= 102
        ? code - 87
        : -1

/**
 * Lenient decode of one URL part (path, segment or `segmentPairs` half), as a server that keeps broken escapes reads it:
 * strict `DecodedParamPlane` decode first; if malformed, decodes `+` (in `form` mode) and valid `%XX` UTF-8 runs while
 * preserving malformed `%` and invalid UTF-8 substrings literally.
 */
export function decodePartLenient(raw: string, plus: UrlencodedPlusReading): string {
  if (raw.length === 0) return ''
  const alone = planeEntries(parsePlane(raw.replaceAll('=', '%3D'), plus))
  if (alone?.length === 1) return alone[0]![0]
  const s = plus === 'form' ? raw.replaceAll('+', ' ') : raw
  const decoder = new TextDecoder('utf-8', { fatal: true })
  let out = ''
  for (let i = 0; i < s.length;) {
    if (s.charCodeAt(i) === 37 && i + 2 < s.length) {
      const hi = hexNibble(s.charCodeAt(i + 1)),
        lo = hexNibble(s.charCodeAt(i + 2))
      if (hi >= 0 && lo >= 0) {
        const b = (hi << 4) | lo
        if (b < 0x80) {
          out += String.fromCharCode(b)
          i += 3
          continue
        }
        const start = i
        const bytes: number[] = []
        while (i + 2 < s.length && s.charCodeAt(i) === 37) {
          const h = hexNibble(s.charCodeAt(i + 1)),
            l = hexNibble(s.charCodeAt(i + 2))
          if (h < 0 || l < 0) break
          const v = (h << 4) | l
          if (v < 0x80) break
          bytes.push(v)
          i += 3
        }
        try {
          out += decoder.decode(new Uint8Array(bytes))
        } catch {
          out += s.slice(start, i)
        }
        continue
      }
    }
    out += s[i]!
    i += 1
  }
  return out
}

/** `%uXXXX` units (IIS / ASP.NET, JS `unescape`) decoded; every other character is kept. */
function decodeUnicodeUnits(s: string): string {
  const [head, ...rest] = s.split('%u')
  const unit = (p: string): string => {
    const hex = [0, 1, 2, 3].map(i => hexNibble(p.charCodeAt(i)))
    return hex.every(h => h >= 0)
      ? String.fromCharCode(hex.reduce((n, h) => n * 16 + h, 0)) + p.slice(4)
      : `%u${p}`
  }
  return head! + rest.map(unit).join('')
}

/**
 * Every reading a server may give one URL part, for a check that must find a second spelling: one when all its escapes
 * decode; else the good escapes alone, the raw text (a server that falls back whole), and `%uXXXX` units decoded too.
 */
export function partReadings(
  raw: string,
  plus: UrlencodedPlusReading,
): readonly [kept: string, ...others: string[]] {
  const kept = decodePartLenient(raw, plus)
  return decodeUrlencodedPlane(raw, plus).kind === 'pairs'
    ? [kept]
    : [kept, raw, decodeUnicodeUnits(kept)]
}

/**
 * Urlencoded text (query string without its `?` delimiter, or form body) decoded through the shared `DecodedParamPlane`
 * under `plus`. A leading `?` in the text stays part of the first key (never stripped as a delimiter).
 */
export function decodeUrlencodedPlane(
  text: string,
  plus: UrlencodedPlusReading,
): UrlencodedPlaneReading {
  const pairs = planeEntries(parsePlane(text, plus))
  if (pairs) return { kind: 'pairs', pairs }
  const segmentPairs = text
    .split('&')
    .filter(seg => seg.length > 0)
    .map((seg): DecodedPair => {
      const eq = seg.indexOf('=')
      if (eq === -1) return [decodePartLenient(seg, plus), '']
      return [decodePartLenient(seg.slice(0, eq), plus), decodePartLenient(seg.slice(eq + 1), plus)]
    })
  return { kind: 'unreadable', segmentPairs }
}

/** Every value `pairs` carry for `key` (case-folded key match) as one reading. */
export function readDecodedKey(pairs: Iterable<DecodedPair>, key: string): DecodedKeyReading {
  const k = fold(key),
    values: string[] = []
  for (const [pk, v] of pairs) if (fold(pk) === k) values.push(v)
  return readingOfValues(values)
}

/** Every distinct key spelling of `pairs` (first-seen order) with its case-folded reading over all of `pairs`. */
export function decodedKeyReadings(
  pairs: readonly DecodedPair[],
): ReadonlyMap<string, DecodedKeyReading> {
  const byFold = new Map<string, string[]>()
  for (const [k, v] of pairs) {
    const vs = byFold.get(fold(k))
    if (vs) vs.push(v)
    else byFold.set(fold(k), [v])
  }
  const out = new Map<string, DecodedKeyReading>()
  for (const [k] of pairs) if (!out.has(k)) out.set(k, readingOfValues(byFold.get(fold(k))!))
  return out
}

/** One key's readings on several planes merged: any `unreadable` plane is unreadable, values add up across planes. */
export function mergeDecodedReadings(readings: readonly DecodedKeyReading[]): DecodedKeyReading {
  const values: string[] = []
  for (const r of readings) {
    switch (r.kind) {
      case 'unreadable':
        return UNREADABLE_KEY
      case 'single':
        values.push(r.value)
        break
      case 'ambiguous_duplicate':
        values.push(...r.values)
        break
      case 'absent':
        break
      default:
        return assertNeverReading(r)
    }
  }
  return readingOfValues(values)
}

function assertNeverReading(r: never): never {
  throw new TypeError(`decoded-request-plane: unhandled reading ${JSON.stringify(r)}`)
}

/** Reconstruct UTF-8 from contiguous latin1 high-byte runs (`plane-decode` decodes `%XX` / base64 / hex as latin1). */
function latin1RunsToUtf8(s: string): string {
  let hasHigh = false
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i)
    if (c >= 0x80 && c <= 0xff) {
      hasHigh = true
      break
    }
  }
  if (!hasHigh) return s
  const decoder = new TextDecoder('utf-8', { fatal: true })
  let out = ''
  let i = 0
  while (i < s.length) {
    const c = s.charCodeAt(i)
    if (c < 0x80 || c > 0xff) {
      out += s[i]!
      i += 1
      continue
    }
    let end = i + 1
    while (end < s.length) {
      const nc = s.charCodeAt(end)
      if (nc < 0x80 || nc > 0xff) break
      end += 1
    }
    const bytes = new Uint8Array(end - i)
    for (let k = i; k < end; k += 1) bytes[k - i] = s.charCodeAt(k)
    try {
      out += decoder.decode(bytes)
    } catch {
      out += s.slice(i, end)
    }
    i = end
  }
  return out
}

/**
 * Every raw request plane provably carries none of `needles` in any decoded view (`%XX` layers, UTF-8 byte runs, form
 * `+` spaces, JSON / XML escapes, encoded runs) under case folding. A hit or a decode search a registered ceiling cut
 * short fails closed.
 */
export function requestPlanesWitnessAbsence(
  planes: readonly string[],
  needles: readonly string[],
): boolean {
  const folded = needles.map(fold).filter(n => n.length > 0)
  if (folded.length === 0) return true
  return requestPlaneViewsWitnessAbsence(planes, 'secret', text => {
    const f = fold(text)
    return folded.some(n => f.includes(n))
  })
}

/**
 * Every raw request plane provably has no decoded view `hit` accepts: each `plane-decode` view (encoded runs per
 * `floor`) is read raw, with form `+` as spaces, and with its latin1 byte runs rebuilt as UTF-8. A hit or a decode
 * search a registered ceiling cut short fails closed.
 */
export function requestPlaneViewsWitnessAbsence(
  planes: readonly string[],
  floor: PlaneRunFloor,
  hit: (view: string) => boolean,
): boolean {
  const views = planes.flatMap(p => [p, p.replaceAll('+', ' ')])
  return planesWitnessAbsence(
    views,
    view => {
      if (hit(view)) return true
      if (view.includes('+') && hit(view.replaceAll('+', ' '))) return true
      const utf8 = latin1RunsToUtf8(view)
      return utf8 !== view && (hit(utf8) || (utf8.includes('+') && hit(utf8.replaceAll('+', ' '))))
    },
    floor,
  )
}
