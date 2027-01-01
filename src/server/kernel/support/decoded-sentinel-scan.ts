/**
 * Decoded sentinel scan (`layer: kernel` support; pure, sync, zero I/O): whether one response carries a host-planted
 * random lowercase-hex sentinel, in any decoding a server plausibly serves it in (escapes, hex windows, Base64 at every
 * alignment, line wraps). The answer is a closed union, never a nullable text list:
 *
 *   - `present`: some decoding of the response carries the sentinel (or a 64-bit window of it);
 *   - `absent`: every byte was read and every decoding settled without it. The only arm that credits a clean control;
 *   - `opaque`: the scan could not read the whole response through, and `why` names the gap. Never credits a control.
 *
 * Disclosure by a variant response is the stricter {@link variantCarriesSentinel} (verbatim or an exact encoded form).
 */
import { wireHeaderValues, type WireHeadersLike } from '../wire-leaves.ts'

// kovo-cap: physical:FILE_BOUNDARY_DECODE_ROUNDS — percent / unicode-escape decoding depth for echo / leak detection.
export const DECODE_ROUNDS = 3
// kovo-cap: physical:FILE_SENTINEL_FRAGMENT — any 64-bit hex window of the sentinel is a carrier (split / spliced echoes).
const FRAGMENT = 16
// kovo-cap: physical:FILE_BOUNDARY_HEX_PIECE — hex scan step (nothing is skipped: pieces overlap and cover the whole text).
const HEX_PIECE_CHARS = 64 * 1024
// kovo-cap: physical:FILE_SENTINEL_B64_FRAGMENT — any 66-bit Base64 window (11 chars) of an encoded sentinel is a carrier.
const B64_FRAGMENT = 11
const B64_RUN_RE = /[A-Za-z0-9+/]{11,}/g
const HEX_RUN_RE = /[0-9a-f]{16,}/g
const ESC_RE =
  /%([0-9a-f]{2})|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|&#x([0-9a-f]{1,6});?|&#([0-9]{1,7});?/gi

const escDecodeOnce = (s: string): string =>
  s.replace(ESC_RE, (m: string, ...g: (string | undefined)[]) => {
    const cp =
      g[4] !== undefined ? parseInt(g[4], 10) : parseInt((g[0] ?? g[1] ?? g[2] ?? g[3])!, 16)
    return cp <= 0x10ffff ? String.fromCodePoint(cp) : m
  })
/** `s` and each further escape decoding of it, up to the decoding depth. */
export function escDecode(s: string): string[] {
  const out = [s]
  let cur = s
  for (let i = 0; i < DECODE_ROUNDS; i++) {
    const next = escDecodeOnce(cur)
    if (next === cur) break
    out.push(next)
    cur = next
  }
  return out
}
/** The last decoding {@link escDecode} reads holds no further escape. */
const escapesSettle = (s: string): boolean => {
  const last = escDecode(s).at(-1)!
  return escDecodeOnce(last) === last
}
/** Every 64-bit window of the sentinel (16 hex) and of the hex of its either-case text (32 hex = 16 sentinel chars). */
export const fragments = (v: string): ReadonlySet<string> => {
  const out = new Set<string>()
  for (const [h, n] of [
    [v, 1],
    [Buffer.from(v).toString('hex'), 2],
    [Buffer.from(v.toUpperCase()).toString('hex'), 2],
  ] as const) {
    for (let i = 0; i + FRAGMENT * n <= h.length; i++) out.add(h.slice(i, i + FRAGMENT * n))
  }
  return out
}
/** Whether a hex run of `text` holds a fragment. Scanned in overlapping pieces: one multi-megabyte run overflows the regex stack. */
export function hexCarries(text: string, frags: ReadonlySet<string>): boolean {
  for (let at = 0; at < text.length; at += HEX_PIECE_CHARS) {
    // The overlap keeps every window (at most 2 * FRAGMENT chars) whole in the piece it starts in.
    const piece = text.slice(at, at + HEX_PIECE_CHARS + 2 * FRAGMENT - 1).toLowerCase()
    for (const [run] of piece.matchAll(HEX_RUN_RE)) {
      for (let i = 0; i + FRAGMENT <= run.length; i++) {
        if (frags.has(run.slice(i, i + FRAGMENT)) || frags.has(run.slice(i, i + 2 * FRAGMENT)))
          return true
      }
    }
  }
  return false
}
/** Base64 / base64url of `bytes` at each of the 3 alignments it takes inside a larger blob (JWT / encoded JSON), edges dropped. */
function b64Cores(bytes: Buffer): string[] {
  return [0, 1, 2].flatMap(k => {
    const enc = Buffer.concat([Buffer.alloc(k), bytes]).toString('base64')
    const core = enc.slice(k ? 4 : 0, 4 * Math.floor((k + bytes.length) / 3))
    return [core, core.replace(/\+/g, '-').replace(/\//g, '_')]
  })
}
/** What a sentinel looks like in hex and Base64 ({@link carries}). */
export interface SentinelForms {
  readonly frags: ReadonlySet<string>
  readonly b64: readonly string[]
}
export const sentinelForms = (v: string): SentinelForms => ({
  frags: fragments(v),
  b64: [v, v.toUpperCase(), Buffer.from(v, 'hex')].flatMap(x => b64Cores(Buffer.from(x))),
})
/** Whitespace and JSON `\n` / `\r` escapes dropped: MIME / PEM line-wrapped Base64 (also inside JSON strings). */
const squeeze = (t: string): string => t.replace(/\\[nr]|\s+/g, '')
/** Base64 is also matched JSON `\/`-unescaped and squeezed. */
export function carries(text: string, forms: SentinelForms): boolean {
  return escDecode(text).some(t => {
    const u = t.replace(/\\\//g, '/')
    return (
      hexCarries(t, forms.frags) || [u, squeeze(u)].some(x => forms.b64.some(f => x.includes(f)))
    )
  })
}
/** Raw sentinel + exact Base64 encodings of the planted file bytes (`<secret>\n` on disk; bare / `\r\n` too). */
function sentinelEncodedForms(sentinel: string): readonly string[] {
  const b64 = ['', '\n', '\r\n'].flatMap(tail => {
    const std = Buffer.from(sentinel + tail, 'utf8').toString('base64')
    const url = std.replace(/\+/g, '-').replace(/\//g, '_')
    return [std, std.replace(/=+$/, ''), url, url.replace(/=+$/, ''), std.replace(/\//g, '\\/')]
  })
  return [...new Set([sentinel, ...b64])]
}
/**
 * A line-wrapped match counts only when every wrapped piece of it is a full B64_FRAGMENT window: shorter pieces evade
 * the request fragment scan, so whitespace-joined sub-window request echoes never confirm.
 */
function wrappedCarries(body: string, forms: readonly string[]): boolean {
  const pieces = body.split(/(?:\\[nr]|\s)+/)
  const flat = pieces.join('')
  const cuts: number[] = []
  for (let n = 0, i = 0; i < pieces.length - 1; i++) cuts.push((n += (pieces[i] as string).length))
  return forms.some(f => {
    for (let at = flat.indexOf(f); at >= 0; at = flat.indexOf(f, at + 1)) {
      const b = [at, ...cuts.filter(c => c > at && c < at + f.length), at + f.length]
      if (b.every((x, i) => i === 0 || x - (b[i - 1] as number) >= B64_FRAGMENT)) return true
    }
    return false
  })
}
/** Verbatim (unchanged), or an exact encoded form in the body contiguous or line-wrapped in full windows. */
export function variantCarriesSentinel(body: string, sentinel: string): boolean {
  const [raw, ...enc] = sentinelEncodedForms(sentinel)
  return (
    body.includes(raw as string) || enc.some(f => body.includes(f)) || wrappedCarries(body, enc)
  )
}
const b64Std = (t: string): string => t.replace(/\\\//g, '/').replace(/-/g, '+').replace(/_/g, '/')
/** Any 66-bit window of an encoded form (base64url / JSON `\/` folded) in a request: split / spliced Base64 echoes. */
export function b64FragmentCarries(text: string, sentinel: string): boolean {
  const frags = new Set<string>()
  for (const f of sentinelEncodedForms(sentinel).slice(1).map(b64Std))
    for (let i = 0; i + B64_FRAGMENT <= f.length; i++) frags.add(f.slice(i, i + B64_FRAGMENT))
  return escDecode(text).some(t =>
    [...squeeze(b64Std(t)).matchAll(B64_RUN_RE)].some(([run]) => {
      for (let i = 0; i + B64_FRAGMENT <= run.length; i++)
        if (frags.has(run.slice(i, i + B64_FRAGMENT))) return true
      return false
    }),
  )
}

/** One response body as the sentinel scan reads it: whole wire text, whole raw bytes, or not provably whole. */
export type BodyScan =
  | { readonly kind: 'whole_text'; readonly text: string }
  | { readonly kind: 'whole_bytes'; readonly bytes: Buffer }
  | { readonly kind: 'unobservable' }
export const UNOBSERVABLE: BodyScan = Object.freeze({ kind: 'unobservable' })

/** The scanned body as text (`null`: unobservable). Bytes read as Latin-1. */
export function scanText(scan: BodyScan): string | null {
  switch (scan.kind) {
    case 'whole_text':
      return scan.text
    case 'whole_bytes':
      return scan.bytes.toString('latin1')
    case 'unobservable':
      return null
    default:
      return assertNever(scan)
  }
}
/** A byte of single-byte (ASCII / Latin-1) text: no C0 / C1 control but tab, LF, FF and CR. */
const isTextByte = (b: number): boolean =>
  (b >= 0x20 && b <= 0x7e) || b >= 0xa0 || b === 0x09 || b === 0x0a || b === 0x0c || b === 0x0d
/** Why a scan that found nothing proves nothing. */
export type SentinelOpacity =
  /** No whole body: truncated, unrecorded, past the scan ceiling, or stored under a content coding. */
  | 'body_unobservable'
  /** Bytes that are not plain single-byte text: a coded container (ZIP, gzip, PDF, image) or another charset. */
  | 'bytes_not_text'
  /** Text holding U+FFFD: the recorded text lost bytes the scan never saw. */
  | 'text_decoded_lossily'
  /** Escapes nested past the decoding depth: a deeper layer was never read. */
  | 'escapes_past_depth'
export type DecodedSentinelScan =
  | { readonly kind: 'present' }
  | { readonly kind: 'absent'; readonly basis: 'exhaustive_decoded' }
  | { readonly kind: 'opaque'; readonly why: SentinelOpacity }
/** What a reject cites of a scan that did not show absence: the gap of an opaque one. */
export const scanFacts = (scan: DecodedSentinelScan): { readonly opaque?: SentinelOpacity } =>
  scan.kind === 'opaque' ? { opaque: scan.why } : {}
const PRESENT: DecodedSentinelScan = Object.freeze({ kind: 'present' })
const ABSENT: DecodedSentinelScan = Object.freeze({ kind: 'absent', basis: 'exhaustive_decoded' })
const opaque = (why: SentinelOpacity): DecodedSentinelScan => Object.freeze({ kind: 'opaque', why })

/** What keeps `body` from being read through; `null` when the texts of {@link bodyTexts} are all there is to read. */
function bodyOpacity(body: BodyScan): SentinelOpacity | null {
  switch (body.kind) {
    case 'unobservable':
      return 'body_unobservable'
    case 'whole_bytes':
      return body.bytes.every(isTextByte) ? null : 'bytes_not_text'
    case 'whole_text':
      return body.text.includes('\uFFFD') ? 'text_decoded_lossily' : null
    default:
      return assertNever(body)
  }
}
/** NULs are dropped from text, so UTF-16 / UTF-32 without a byte order mark reads as its characters. */
function bodyTexts(body: BodyScan): readonly string[] {
  const text = scanText(body)
  if (text === null) return []
  return body.kind === 'whole_bytes'
    ? [text, body.bytes.toString('hex')]
    : [text.replaceAll('\0', '')]
}
const assertNever = (x: never): never => {
  throw new TypeError(`unhandled sentinel scan arm: ${JSON.stringify(x)}`)
}
export const headerText = (h: WireHeadersLike | null | undefined): string =>
  JSON.stringify([...wireHeaderValues(h).values].map(([k, v]) => [k, v]))

/** Scans one response (body and header values) for the sentinel behind `forms`. */
export function scanDecodedSentinel(
  body: BodyScan,
  headers: WireHeadersLike | null | undefined,
  forms: SentinelForms,
): DecodedSentinelScan {
  const texts = [...bodyTexts(body), headerText(headers)]
  if (texts.some(t => carries(t, forms))) return PRESENT
  const why = bodyOpacity(body) ?? (texts.every(escapesSettle) ? null : 'escapes_past_depth')
  return why === null ? ABSENT : opaque(why)
}
