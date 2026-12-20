/**
 * OB-R7-1: the wire readings `freshPrgMint` (`object-binding-controls.ts`) uses to decide whether an exchange already
 * names a PRG create's id (pure k2 support leaf; veto polarity: a reading it cannot make counts as a mention).
 *
 *   - `stripOriginAuthority`: the exchange's own origin authority (`127.0.0.1:4417`) is the server's address, never an
 *     object handle, so it is blanked before a whole-token read (a small id `1` is a token of `127.0.0.1`).
 *   - `requestRawMentionsId` / `clientSentMentionsId` (OB R8: a 3-state {@link RequestMention}): a request names the id
 *     in a decoded address slot (`mentioned`), provably does not (`absent`), or cannot be read (`unreadable`). A form
 *     body the slot decoder does not model (a multipart envelope, a repeated form key) no longer makes the WHOLE request
 *     undecidable: its target and headers keep their slot reading and the body alone is read as whole tokens, raw and
 *     under every one-layer ASCII decoding. A body token, a repeated header, a lossy body, nested escapes, a
 *     transfer-encoded part or a NUL byte reads `unreadable`, never `mentioned`: a veto caller (`!== 'absent'`) and an
 *     exemption caller (`=== 'mentioned'`) both fail closed on it.
 *   - `locationReissuesId`: a `Location` names the id other than as a verbatim echo of one of its own request's query
 *     parameters (a login redirect forwarding `?next=/en/123/notes/2/` reissues nothing; a server-injected id does).
 *   - `refAddresses`: a served URI reference addresses the id. Only an `&` in the reference's PATH (a character
 *     reference that can respell a separator or the id) widens the reading, to every one-layer decoding; an `&` in the
 *     query never changes which path the reference names. A reference whose decoded path still carries `&` (a named
 *     reference outside the decoder) keeps the substring reading.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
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
 * A body the slot decoder could not read, as whole tokens of its raw and every one-layer decoded spelling. Never
 * `mentioned`: a body token is not a decoded slot, so it vetoes but never exempts.
 */
function bodyTokenMention(body: string, x: BindingExchange, id: string): 'absent' | 'unreadable' {
  const lower = body.toLowerCase()
  if (lower.includes('content-transfer-encoding') || lower.includes('\0')) return 'unreadable'
  const decoded = asciiDecodings(body)
  return decoded === null ||
    [body, ...decoded].some(t => carriesToken(stripOriginAuthority(t, x), id))
    ? 'unreadable'
    : 'absent'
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
  return named(bare.slots) ? 'mentioned' : bodyTokenMention(req.body, x, key)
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
 * reissues; a query value naming `id` reissues unless `x`'s request sent that exact folded `[key, value]` pair as a
 * plain query slot. An undecidable request address plane or an unresolvable `Location` reissues (fail closed).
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
  const hash = raw.indexOf('#')
  const outside = [pathPart(raw), hash < 0 ? '' : raw.slice(hash)]
  if ([...outside, url.host, url.username, url.password, url.pathname, url.hash].some(names))
    return true
  const sent = new Set(
    surface.slots.flatMap(s =>
      s.carrier.plane === 'query' && !('filterKey' in s.carrier)
        ? [JSON.stringify([s.carrier.foldedKey, s.folded])]
        : [],
    ),
  )
  return [...url.searchParams].some(
    ([k, v]) =>
      names(k) || (names(v) && !sent.has(JSON.stringify([k.toLowerCase(), v.toLowerCase()]))),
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
