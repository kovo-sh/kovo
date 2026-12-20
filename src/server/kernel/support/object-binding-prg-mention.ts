/**
 * OB-R7-1: the wire readings `freshPrgMint` (`object-binding-controls.ts`) uses to decide whether an exchange already
 * names a PRG create's id (pure k2 support leaf; veto polarity: a reading it cannot make counts as a mention).
 *
 *   - `stripOriginAuthority`: the exchange's own origin authority (`127.0.0.1:4417`) is the server's address, never an
 *     object handle, so it is blanked before a whole-token read (a small id `1` is a token of `127.0.0.1`).
 *   - `requestRawMentionsId` / `clientSentMentionsId`: a request names the id in a decoded address slot. A form body the
 *     slot decoder does not model (a multipart envelope, a repeated form key) no longer makes the WHOLE request
 *     undecidable: its target and headers keep their slot reading and the body alone is read as whole tokens, raw and
 *     under every one-layer ASCII decoding. A repeated header, a lossy body, nested escapes, a transfer-encoded part or a
 *     NUL byte stays a mention (fail closed).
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

/** A body the slot decoder could not read, as whole tokens of its raw and every one-layer decoded spelling. */
function bodyTokenMention(body: string, x: BindingExchange, id: string): boolean {
  const lower = body.toLowerCase()
  if (lower.includes('content-transfer-encoding') || lower.includes('\0')) return true
  const decoded = asciiDecodings(body)
  return (
    decoded === null || [body, ...decoded].some(t => carriesToken(stripOriginAuthority(t, x), id))
  )
}

function slotMention(x: BindingExchange, id: string, admit: (s: AddressSlot) => boolean): boolean {
  const req = x.request
  const key = id.toLowerCase()
  const named = (slots: readonly AddressSlot[]) => slots.some(s => s.folded === key && admit(s))
  const surface = extractRequestAddressSurface(req)
  if (surface.kind !== 'undecidable') return named(surface.slots)
  if (req.headers.kind === 'duplicate_key' || typeof req.body !== 'string') return true
  const bare = extractRequestAddressSurface({ ...req, body: null })
  return bare.kind === 'undecidable' || named(bare.slots) || bodyTokenMention(req.body, x, key)
}

/** `x`'s request names `id` in any decoded address slot (an unmodeled body: as a whole body token). */
export const requestRawMentionsId = (x: BindingExchange, id: string): boolean =>
  slotMention(x, id, () => true)

/** `x`'s client sent `id` as a value (a query / body slot, never its path or a header; an unmodeled body: a token). */
export const clientSentMentionsId = (x: BindingExchange, id: string): boolean =>
  slotMention(x, id, s => s.carrier.plane !== 'path' && s.carrier.plane !== 'header')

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
