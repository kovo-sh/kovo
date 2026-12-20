/**
 * PGI W1.9 Stream A (R3-05 confirmation kernel): the issuer haystacks of the bearer handle-flow cone
 * (`./handle-flow.ts`). Every reading here only ever ADDS a veto (issuer side) or a sighting (alias first sight): none
 * credits a value's absence except {@link decodedSighting}, which is absence-polarity and fails closed on a decode
 * ceiling.
 *
 *  - R4 / W1.7 readings: decoded `value` + `key` roles (never `raw` source text), each with its iterative lenient
 *    percent-decoded readings; `served` stays verbatim (the R7 haystack, so decoding only ever adds a veto).
 *  - W1.9 issued arguments ({@link issuedArgText}): a non-refused issuer's own decoded `request_body` values. A 201
 *    upload or a GraphQL 403 with surviving `data` acted on what it was sent, so a handle-shaped value it was sent is
 *    issued like one it served. Never the `args:` mirror, path, query, headers, cookies or `raw` text, and never
 *    RFC 7578 file content (a `filename` part is opaque client bytes).
 *  - W1.9 decoded sighting ({@link decodedSighting}): an id another exchange showed only inside an encoded run (a
 *    base64-wrapped JSON state blob) was on the wire before the anchor: no first-sight mint.
 *  - W1.10 issued hay ({@link IssuerHay.issuedAll}): a `Date` / `Expires` / `Last-Modified` / `Retry-After` response
 *    header whose whole value strictly parses as an RFC 9110 §5.6.7 HTTP-date ({@link isHttpDate}) is a host clock
 *    stamp, not a handed-over handle, so it issues nothing (its year never ties a probe's `2026`). Any other value of
 *    those fields (`Expires: tok_...`, `Retry-After: 86400`) and every other header stay issued; first sight, earlier
 *    sightings and naive controls keep reading the full `all` hay.
 *  - W1.11 Fix D: a `Content-Type` response header that is only RFC 9110 framing ({@link isFramingContentType}: an exact
 *    codec-named media type with optional `charset` parameters, the request-side R8 rule) issues nothing either, so its
 *    `application` / `json` words never tie a probe value. Vendor / `+json` types, `boundary`, quoted or listed values
 *    stay issued; `all` / `served` are unchanged.
 *  - W1.11 Fix A′ (`issuedOpaque`): a presented field name that is not handle-shaped matches only an issuer's opaque
 *    (unparsed, `key === ''`) body text, never a structured response value (a JSON / form / table value or a header).
 *  - W1.11 Fix C ({@link isCalendarDatePhrase}): an exact `D[D] Month YYYY` phrase naming a real Gregorian day is a date,
 *    not a handle, so the cone never matches it against an issuer's own request `args`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import { planesWitnessAbsence } from '../support/plane-decode.ts'
import { occursHandle } from './handle-flow-cone.ts'
import {
  codecNamedMediaType,
  type WirePlaneValue,
  type WireSidePlanes,
} from './wire-value-planes.ts'

/** Issuer haystacks: every decoded value and key (R4) with its W1.7 percent readings (`all`: sightings only); the same
 * minus W1.10 HTTP-date and W1.11 framing `Content-Type` stamps as issued hay (`issuedValues`: decoded values only,
 * matched by handle-shaped field names; `issuedOpaque`: the opaque body values among them, matched by any field name;
 * `issuedAll`: values and keys); `served` (verbatim, no percent readings: the R7 haystack, so decoding only ever adds
 * a veto), and `args` (W1.9: the issuer's own request body values, empty for a clean denial). */
export interface IssuerHay {
  readonly blind: boolean
  readonly issuedValues: string
  readonly issuedOpaque: string
  readonly issuedAll: string
  readonly all: string
  readonly served: string
  readonly args: string
}

const SEP = '\u0000'

const isHex = (c: string | undefined): boolean =>
  c !== undefined && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
/** A strict one-pass percent decode (`null` on a malformed escape: the raw text is then the only reading). */
export function percentDecodedOnce(raw: string): string | null {
  try {
    return decodeURIComponent(raw)
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
}

/** One lenient pass: every maximal `%XX` run that decodes as UTF-8 is decoded; any other text stays verbatim. */
function percentStep(s: string): string {
  let out = ''
  for (let i = 0, j = 0; i < s.length; i = Math.max(j, i + 1)) {
    for (j = i; s[j] === '%' && isHex(s[j + 1]) && isHex(s[j + 2]);) j += 3
    out += j === i ? s[i] : (percentDecodedOnce(s.slice(i, j)) ?? s.slice(i, j))
  }
  return out
}

/** W1.7: iterative percent-decoding steps of one issuer value (a redirect-wrapped double-encoded handle). */
const PCT_DECODE_DEPTH = 4
/** `value` plus up to {@link PCT_DECODE_DEPTH} successive lenient percent-decoded readings (none without a `%XX`). */
function readings(value: string): readonly string[] {
  const out = [value]
  for (let cur = value, next = percentStep(cur); next !== cur && out.length <= PCT_DECODE_DEPTH;) {
    out.push(next)
    cur = next
    next = percentStep(cur)
  }
  return out
}

/** RFC 9110 §5.6.7 grammar tokens (case-sensitive): `day-name`, `day-name-l` (Sunday first) and `month`. */
const DAY_NAMES: readonly string[] = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']
const DAY_NAMES_L: readonly string[] = [
  'Sunday',
  'Monday',
  'Tuesday',
  'Wednesday',
  'Thursday',
  'Friday',
  'Saturday',
]
const MONTHS: readonly string[] = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
]
/** Gregorian month names in full (W1.11 Fix C; `MONTHS` holds the 3-letter forms). */
const MONTHS_L: readonly string[] = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
]
/** RFC 9110 fields whose value is an HTTP-date (`Retry-After` also allows delay-seconds, which stays issued). */
const HTTP_DATE_FIELDS: readonly string[] = ['date', 'expires', 'last-modified', 'retry-after']

/** Exactly `n` ASCII digits as a number, else `null`. */
function digits(s: string | undefined, n: number): number | null {
  if (s === undefined || s.length !== n) return null
  for (const c of s) if (c < '0' || c > '9') return null
  return Number(s)
}

/** `time-of-day = hour ":" minute ":" second` (`second` 60 is a leap second). */
function isTimeOfDay(s: string | undefined): boolean {
  if (s === undefined || s.length !== 8 || s[2] !== ':' || s[5] !== ':') return false
  const [h, m, sec] = [digits(s.slice(0, 2), 2), digits(s.slice(3, 5), 2), digits(s.slice(6), 2)]
  return h !== null && m !== null && sec !== null && h <= 23 && m <= 59 && sec <= 60
}

/** `day` of `month` (0-based) is a real Gregorian calendar day of `year` (month lengths and leap years). */
function isGregorianDay(year: number, month: number, day: number): boolean {
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month]
  return days !== undefined && day >= 1 && day <= days
}

/** A real Gregorian calendar day (`month` 0-based) falling on `weekday` (0 = Sunday; Sakamoto's method). */
function isCalendarDay(year: number, month: number, day: number, weekday: number): boolean {
  if (!isGregorianDay(year, month, day)) return false
  const y = month < 2 ? year - 1 : year
  const offset = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4][month]!
  return (
    (y + Math.floor(y / 4) - Math.floor(y / 100) + Math.floor(y / 400) + offset + day) % 7 ===
    weekday
  )
}

/** `day-name ","` / `day-name-l ","`: the weekday index, else -1. */
const commaDay = (s: string | undefined, names: readonly string[]): number =>
  s !== undefined && s.endsWith(',') ? names.indexOf(s.slice(0, -1)) : -1

/**
 * W1.10: `value` is exactly one RFC 9110 §5.6.7 HTTP-date: IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`), obsolete RFC
 * 850 (`Sunday, 06-Nov-94 08:49:37 GMT`, two-digit years read 70-99 as 19xx and 00-69 as 20xx) or asctime
 * (`Sun Nov  6 08:49:37 1994`), each with a valid time of day and a real calendar date on its named weekday. No
 * trimming, case folding or lenient forms: anything else is not a date and stays issued.
 */
function isHttpDate(value: string): boolean {
  const p = value.split(' ')
  if (p.length === 6 && p[5] === 'GMT' && isTimeOfDay(p[4])) {
    const [day, month, year] = [digits(p[1], 2), MONTHS.indexOf(p[2] ?? ''), digits(p[3], 4)]
    const wd = commaDay(p[0], DAY_NAMES)
    if (day !== null && year !== null && wd >= 0) return isCalendarDay(year, month, day, wd)
  }
  if (p.length === 4 && p[3] === 'GMT' && isTimeOfDay(p[2])) {
    const d = (p[1] ?? '').split('-')
    const [day, month, yy] = [digits(d[0], 2), MONTHS.indexOf(d[1] ?? ''), digits(d[2], 2)]
    const wd = commaDay(p[0], DAY_NAMES_L)
    if (d.length === 3 && day !== null && yy !== null && wd >= 0)
      return isCalendarDay(yy < 70 ? 2000 + yy : 1900 + yy, month, day, wd)
  }
  // asctime: `day-name SP month SP ( 2DIGIT / ( SP DIGIT ) ) SP time-of-day SP year`.
  const padded = p.length === 6 && p[2] === ''
  const a = padded ? [p[0], p[1], p[3], p[4], p[5]] : p.length === 5 ? p : null
  if (a === null) return false
  const [wd, month, year] = [
    DAY_NAMES.indexOf(a[0] ?? ''),
    MONTHS.indexOf(a[1] ?? ''),
    digits(a[4], 4),
  ]
  const day = digits(a[2], padded ? 1 : 2)
  return (
    wd >= 0 &&
    day !== null &&
    year !== null &&
    isTimeOfDay(a[3]) &&
    isCalendarDay(year, month, day, wd)
  )
}

/**
 * W1.11 Fix C: `v` is exactly `D[D] SP month SP YYYY` (a 3-letter or full Gregorian month name, case-sensitive) naming
 * a real Gregorian calendar day (`19 December 2026`, `29 Feb 2028`). No trimming, case folding or other spacing: a
 * grouped code (`4821 9930`), an impossible day (`31 Feb 2026`) or any other phrase is not a date.
 */
export function isCalendarDatePhrase(v: string): boolean {
  const p = v.split(' ')
  if (p.length !== 3) return false
  const day = digits(p[0], p[0]!.length === 1 ? 1 : 2)
  const month = Math.max(MONTHS.indexOf(p[1]!), MONTHS_L.indexOf(p[1]!))
  const year = digits(p[2], 4)
  return day !== null && year !== null && month >= 0 && isGregorianDay(year, month, day)
}

/**
 * W1.11 Fix D: a `Content-Type` value that is only framing: no quote or list comma, an exact codec-named media type
 * (`codecNamedMediaType`), and `charset=<value>` parameters only. A vendor or `+json` type, `boundary`, or any other
 * parameter is not framing and stays issued.
 */
function isFramingContentType(value: string): boolean {
  if (value.includes('"') || value.includes(',')) return false
  const [head, ...params] = value.split(';')
  return (
    codecNamedMediaType(head!) &&
    params.every(raw => {
      const eq = raw.indexOf('=')
      return (
        eq > 0 &&
        raw.slice(0, eq).trim().toLowerCase() === 'charset' &&
        raw.slice(eq + 1).trim() !== ''
      )
    })
  )
}

/** A raw response header whose whole value is a host stamp (W1.10 HTTP-date, W1.11 framing `Content-Type`). */
const isStamp = (v: WirePlaneValue): boolean =>
  v.plane === 'response_header' &&
  v.role === 'raw' &&
  ((HTTP_DATE_FIELDS.includes(v.key.toLowerCase()) && isHttpDate(v.value)) ||
    (v.key.toLowerCase() === 'content-type' && isFramingContentType(v.value)))

/** The issuer haystacks of one exchange's `response` side and its issued request `args` ({@link issuedArgText}). */
export function issuerHay(response: WireSidePlanes, args: readonly string[]): IssuerHay {
  const decoded = response.values.filter(v => v.role !== 'raw')
  // W1.10 / W1.11: a stamp field's every decoded reading leaves the issued hay iff its whole raw value is a stamp.
  const stamps = response.values.filter(isStamp).map(v => v.key)
  const issued = decoded.filter(v => v.plane !== 'response_header' || !stamps.includes(v.key))
  const valuesOf = (vs: readonly WirePlaneValue[]): string =>
    vs.flatMap(v => (v.role === 'value' ? readings(v.value) : [])).join(SEP)
  return {
    blind: response.kind === 'blind',
    issuedValues: valuesOf(issued),
    issuedOpaque: valuesOf(issued.filter(v => v.plane === 'response_body' && v.key === '')),
    issuedAll: issued.flatMap(v => readings(v.value)).join(SEP),
    all: decoded.flatMap(v => readings(v.value)).join(SEP),
    served: decoded.map(v => v.value).join(SEP),
    args: args.join(SEP),
  }
}

const mediaTypeOf = (contentType: string): string =>
  contentType.split(';', 1)[0]!.trim().toLowerCase()

/** A decoded, named request body value: never the `args:` mirror, an unnamed (opaque) body, a key, or `raw` text. */
const isBodyArg = (v: WirePlaneValue): boolean =>
  v.plane === 'request_body' && v.role === 'value' && v.key !== '' && !v.key.startsWith('args:')

/**
 * W1.9: the decoded request body values an issuer acted on. `multipart/form-data`: the named text parts of the RFC 2046
 * envelope (`filename` parts are opaque client file bytes); an envelope the shared decoder refuses cannot tell a file
 * part from a text part, so every decoded body value stays issued (veto polarity). `bodyText`: the sealed wire body
 * (`null`: none, lossy or unobserved; only what the planes read is issued).
 */
export function issuedArgText(
  request: WireSidePlanes,
  contentType: string,
  bodyText: string | null,
): readonly string[] {
  const decoded = request.values.filter(isBodyArg).map(v => v.value)
  if (mediaTypeOf(contentType) !== 'multipart/form-data' || bodyText === null) return decoded
  const env = decodeMultipartEnvelope(contentType, bodyText)
  if (env === null) return decoded
  return env.parts.flatMap(p => (p.filename === undefined && p.name ? [p.rawBody] : []))
}

/**
 * W1.9 alias first sight (absence polarity): some value of `side` (raw text included) spells `needle` (case-folded,
 * edge-bounded) in a decoded view (`%XX`, JSON / C / XML escapes, base64 / hex runs of a >= 16-byte secret). A decode
 * search a registered ceiling cut short counts as a sighting (fail closed).
 */
export function decodedSighting(side: WireSidePlanes, needle: string): boolean {
  const folded = needle.toLowerCase()
  return !planesWitnessAbsence(
    side.values.map(v => v.value),
    view => occursHandle(folded, view.toLowerCase()),
  )
}
