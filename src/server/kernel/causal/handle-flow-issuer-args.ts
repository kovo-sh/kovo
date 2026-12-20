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
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import { planesWitnessAbsence } from '../support/plane-decode.ts'
import { occursHandle } from './handle-flow-cone.ts'
import type { WirePlaneValue, WireSidePlanes } from './wire-value-planes.ts'

/** Issuer haystacks: decoded values only (matched by field names), every decoded value and key (R4), each with its W1.7
 * percent readings, `served` (verbatim, no percent readings: the R7 haystack, so decoding only ever adds a veto), and
 * `args` (W1.9: the issuer's own request body values, empty for a clean denial). */
export interface IssuerHay {
  readonly blind: boolean
  readonly values: string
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

/** The issuer haystacks of one exchange's `response` side and its issued request `args` ({@link issuedArgText}). */
export function issuerHay(response: WireSidePlanes, args: readonly string[]): IssuerHay {
  const decoded = response.values.filter(v => v.role !== 'raw')
  return {
    blind: response.kind === 'blind',
    values: decoded.flatMap(v => (v.role === 'value' ? readings(v.value) : [])).join(SEP),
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
