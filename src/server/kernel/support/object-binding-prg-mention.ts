/**
 * OB-R7-1: the wire readings `freshPrgMint` (`object-binding-controls.ts`) uses to decide whether an exchange already
 * names a PRG create's id (pure k2 support leaf; veto polarity: a reading it cannot make counts as a mention).
 *
 *   - `stripOriginAuthority`: the exchange's own origin authority (`127.0.0.1:4417`) is the server's address, never an
 *     object handle, so it is blanked before a whole-token read (a small id `1` is a token of `127.0.0.1`).
 *   - `requestRawMentionsId` / `clientSentMentionsId` (OB R8: a 3-state {@link RequestMention}): a request names the id
 *     in a decoded address slot (`mentioned`), provably does not (`absent`), or cannot be read (`unreadable`). A
 *     declared form body the slot decoder does not model (a multipart envelope, a repeated form key) no longer makes the
 *     WHOLE request undecidable: its target and headers keep their slot reading and the body alone is read as whole
 *     tokens, raw and under every one-layer ASCII decoding. Any other undecidable body (an undeclared or non-form media
 *     type, a JSON gap) reads `unreadable`. A body token, a repeated header, a lossy body, nested escapes, a
 *     transfer-encoded part, a NUL byte or a digest-only (hashed, never read) upload reads
 *     `unreadable`, never `mentioned`: a veto caller (`!== 'absent'`) and an exemption caller (`=== 'mentioned'`)
 *     both fail closed on it.
 *   - `locationReissuesId`: a `Location` names the id other than as a verbatim echo of one of its own request's query
 *     parameters (a login redirect forwarding `?next=/en/123/notes/2/` reissues nothing; a server-injected id does).
 *     The query is read losslessly (raw, echoed values blanked), never only through a pair or form parser.
 *   - `refAddresses`: a served URI reference addresses the id. Only an `&` in the reference's PATH (a character
 *     reference that can respell a separator or the id) widens the reading, to every one-layer decoding; an `&` in the
 *     query never changes which path the reference names. A reference whose decoded path still carries `&` (a named
 *     reference outside the decoder) keeps the substring reading.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { decodeRecordedBody } from '../../core/http/body-observation.ts'
import { parseDecodedQueryPlane } from '../../core/http/decoded-param-plane.ts'
import { bodyPresence } from './body-presence.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { carriesToken } from './carries-token.ts'
import { extractRequestAddressSurface } from './object-address.ts'
import type { AddressSlot } from './object-address-planes.ts'
import type { BindingExchange } from './object-binding-types.ts'
import { asciiDecodings } from './tenancy-wire-primitives.ts'

const isHostChar = (ch: string | undefined): boolean =>
  ch !== undefined &&
  ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch === '.' || ch === '-')

/**
 * `text` lower-cased with every whole occurrence of `x`'s host-recorded origin authority (`host[:port]`) blanked to one
 * space. An occurrence glued to another host character or followed by `:` (another port) is kept; an unparseable
 * origin strips nothing.
 */
export function stripOriginAuthority(text: string, x: BindingExchange): string {
  const hay = text.toLowerCase()
  const host = URL.parse(x.origin)?.host ?? ''
  if (host === '') return hay
  let out = ''
  let from = 0
  for (let at = hay.indexOf(host); at >= 0; at = hay.indexOf(host, at + 1)) {
    const end = at + host.length
    if (at < from || isHostChar(hay[at - 1]) || isHostChar(hay[end]) || hay[end] === ':') continue
    out += `${hay.slice(from, at)} `
    from = end
  }
  return out + hay.slice(from)
}

/**
 * OB R8: what a request says about an id. `mentioned`: a decoded address slot names it. `absent`: every plane was read
 * and none does. `unreadable`: some plane could not be read as slots (a body token, a repeated header, a lossy or
 * escape-nested body). A veto reads `!== 'absent'`, an exemption `=== 'mentioned'`: both fail closed on `unreadable`.
 */
export type RequestMention = 'mentioned' | 'absent' | 'unreadable'

/**
 * A body the slot decoder could not read, as whole tokens of its raw and every one-layer decoded spelling, read through
 * the one body primitive (`bodyPresence`: a digest-only or lossy leaf is `unreadable`). Never `mentioned`: a body token
 * is not a decoded slot, so it vetoes but never exempts.
 */
function bodyTokenMention(body: string, x: BindingExchange, id: string): 'absent' | 'unreadable' {
  const tokens = (text: string, key: string): boolean => {
    const decoded = asciiDecodings(text)
    return (
      decoded === null ||
      [text, ...decoded].some(t => carriesToken(stripOriginAuthority(t, x), key))
    )
  }
  return bodyPresence(decodeRecordedBody(body), id, tokens) === 'absent' ? 'absent' : 'unreadable'
}

function slotMention(
  x: BindingExchange,
  id: string,
  admit: (s: AddressSlot) => boolean,
): RequestMention {
  const req = x.request
  const key = id.toLowerCase()
  const named = (slots: readonly AddressSlot[]) => slots.some(s => s.folded === key && admit(s))
  const surface = extractRequestAddressSurface(req)
  if (surface.kind !== 'undecidable') return named(surface.slots) ? 'mentioned' : 'absent'
  if (req.headers.kind === 'duplicate_key' || typeof req.body !== 'string') return 'unreadable'
  const bare = extractRequestAddressSurface({ ...req, body: null })
  if (bare.kind === 'undecidable') return 'unreadable'
  if (named(bare.slots)) return 'mentioned'
  return declaresFormBody(req.headers.entries) ? bodyTokenMention(req.body, x, key) : 'unreadable'
}

/**
 * OB-R7-1 P0: the body declares a form media type (`multipart/form-data`, `application/x-www-form-urlencoded`; the
 * essence read exactly as the slot decoder's `bodyPlane` reads it), so its gap is a form envelope the decoder
 * recognizes but cannot slot (a multipart part it does not model, a repeated key). Any other body (an undeclared or
 * unknown media type, a JSON gap) can name an id in a spelling no ASCII token reading sees (a binary varint), so it
 * stays `unreadable`, never a token-read `absent`.
 */
function declaresFormBody(headers: ReadonlyMap<string, string>): boolean {
  const declared = headers.get('content-type')
  if (declared === undefined) return false
  const media = declared.split(';')[0]!.trim().toLowerCase()
  return media === 'multipart/form-data' || media === 'application/x-www-form-urlencoded'
}

/** `x`'s request names `id` in any decoded address slot (an unmodeled body: `unreadable` on a whole body token). */
export const requestRawMentionsId = (x: BindingExchange, id: string): RequestMention =>
  slotMention(x, id, () => true)

/** `x`'s client sent `id` as a value (a query / body slot, never its path or a header; an unmodeled body: a token). */
export const clientSentMentionsId = (x: BindingExchange, id: string): RequestMention =>
  slotMention(x, id, s => s.carrier.plane !== 'path' && s.carrier.plane !== 'header')

/**
 * OB R8: the `Location` value `loc` served to `x` reissues `id`: some whole `id` token of it (raw or under any one-layer
 * ASCII decoding; nested escapes count) is NOT a verbatim echo of one of `x`'s own request query parameters. Every
 * reading outside the query (scheme, authority, path, fragment; raw and resolved) reissues; a query key naming `id`
 * reissues; a query value naming `id` reissues unless `x`'s request sent that exact folded `[key, value]` pair, itself
 * naming `id`, as a plain query slot. OB R8 P0: the whole raw `Location` is read with only such echoed values blanked
 * ({@link blankEchoedValues}), so an id a pair split loses (a split on `=` / `&`) still reissues, and pairs are decoded
 * by the request surface's own lossless query decoder (`+` literal), never the form parser (`+` read as a space).
 * An undecidable request address plane or an unresolvable `Location` reissues (fail closed).
 */
export function locationReissuesId(x: BindingExchange, loc: string, id: string): boolean {
  const key = id.toLowerCase()
  const names = (t: string): boolean => {
    const decoded = asciiDecodings(t)
    return (
      decoded === null || [t, ...decoded].some(d => carriesToken(stripOriginAuthority(d, x), key))
    )
  }
  const raw = loc.trim()
  if (!names(raw)) return false
  const surface = extractRequestAddressSurface(x.request)
  if (surface.kind === 'undecidable') return true
  const base = URL.parse(x.request.target, x.origin)
  const url = base === null ? null : URL.parse(raw, base)
  if (url === null) return true
  const sent = new Set(
    surface.slots.flatMap(s =>
      s.carrier.plane === 'query' && !('filterKey' in s.carrier)
        ? [JSON.stringify([s.carrier.foldedKey, s.folded])]
        : [],
    ),
  )
  // The request's own lossless query decoder (`+` literal), never the form parser: one decoding on both sides.
  const pairs = (query: string) => {
    const plane = parseDecodedQueryPlane(query, { caseFoldKeys: true })
    return plane.kind === 'malformed_percent_encoding' ? null : plane.entries
  }
  const echo = ([k, v]: readonly [string, string]) =>
    names(v) && sent.has(JSON.stringify([k, v.toLowerCase()]))
  const unechoed = blankEchoedValues(raw, key, segment => pairs(segment)?.some(echo) === true)
  if ([unechoed, url.host, url.username, url.password, url.pathname, url.hash].some(names))
    return true
  const resolved = pairs(url.search)
  return resolved === null || resolved.some(p => names(p[0]) || (names(p[1]) && !echo(p)))
}

/**
 * OB R8 P0: the raw `Location` `loc` with the value of every query pair that `echoes` (a verbatim echo of a sent pair)
 * blanked, and every other byte kept, so the whole-token reading of the rest is lossless: never only through a pair
 * parser, which splits on `=` and `&` (and, as a form parser, maps `+` to a space): an id spelling one was lost.
 * A value is blanked only when no id token can straddle its edges ({@link isolatedValue}).
 */
function blankEchoedValues(loc: string, key: string, echoes: (segment: string) => boolean): string {
  const start = pathPart(loc).length
  if (loc[start] !== '?') return loc
  const hash = loc.indexOf('#', start)
  const end = hash < 0 ? loc.length : hash
  let at = start + 1
  const kept = loc
    .slice(at, end)
    .split('&')
    .map(segment => {
      const from = at
      at += segment.length + 1
      const eq = segment.indexOf('=')
      const blank =
        eq >= 0 && echoes(segment) && isolatedValue(loc, from + eq + 1, from + segment.length, key)
      return blank ? segment.slice(0, eq + 1) : segment
    })
  return `${loc.slice(0, start + 1)}${kept.join('&')}${loc.slice(end)}`
}

/**
 * `text.slice(s, e)` (a query value after its `=`) is closed to every id token outside it: `key` spells no query
 * delimiter, and under every one-layer decoding the text is the decoding of its three parts in order, the head still
 * ending `=` and the rest still starting with its raw `&` / `#` (no escape, e.g. `&#97;` or `%26` + `#97;`, consumes
 * a delimiter). So blanking the value can remove no token that reaches outside it.
 */
function isolatedValue(text: string, s: number, e: number, key: string): boolean {
  if (['=', '&', '#'].some(d => key.includes(d))) return false
  const rest = text.slice(e)
  const whole = asciiDecodings(text)
  const head = asciiDecodings(text.slice(0, s))
  const value = asciiDecodings(text.slice(s, e))
  const tail = asciiDecodings(rest)
  if (whole === null || head === null || value === null || tail === null) return false
  return whole.every(
    (w, g) =>
      head[g]!.endsWith('=') &&
      tail[g]!.startsWith(rest.slice(0, 1)) &&
      w === head[g]! + value[g]! + tail[g]!,
  )
}

/** `ref` up to its first `?` or `#` (scheme, authority and path). */
function pathPart(ref: string): string {
  let cut = 0
  while (cut < ref.length && ref[cut] !== '?' && ref[cut] !== '#') cut++
  return ref.slice(0, cut)
}

/** The URI reference `ref` addresses `id` under `addresses` (one reading per possible decoded path; see the header). */
export function refAddresses(ref: string, id: string, addresses: (r: string) => boolean): boolean {
  if (!pathPart(ref).includes('&')) return addresses(ref)
  const decoded = asciiDecodings(ref)
  if (decoded === null) return true
  if (decoded.some(d => pathPart(d).includes('&'))) return carriesCanaryBytes(ref, id)
  return [ref, ...decoded].some(addresses)
}
