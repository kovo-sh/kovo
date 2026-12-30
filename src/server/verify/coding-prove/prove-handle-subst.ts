/**
 * Opaque mint-handle substitution for the `kovo.*` proof sandbox (`layer: verify`): finds `__KOVO_MINT_<hex>__` handles
 * (and self-substituting formatted mints) in script-authored text and swaps them for their host plaintext on the wire
 * while keeping every other byte exactly as the script wrote it.
 */

import { hasMediaType, type HeaderBag } from '../../core/http/header-read.ts'

/** Fewest random hex chars in a handle (64 bits); a handle grows past it to match its plaintext's byte length. */
export const MINT_HANDLE_MIN_HEX = 16
const MINT_HANDLE_STEM = '__KOVO_MINT_'
/** The fixed `__KOVO_MINT_` + `__` frame around a handle's hex run. */
export const MINT_HANDLE_FRAME_CHARS = MINT_HANDLE_STEM.length + '__'.length

/** `mediaType` with its handles spelled as minted: `new Blob([...], { type })` lowercases its whole type. */
export const restoreHandleCase = (mediaType: string): string =>
  mediaType.replaceAll(MINT_HANDLE_STEM.toLowerCase(), MINT_HANDLE_STEM)

// @syntactic-regex: canary `MINT_HANDLE_RE` — host-minted secret handle grammar
const MINT_HANDLE_RE = /__KOVO_MINT_[a-f0-9]{16,}__/g

export function tryParseJson(text: string | undefined): unknown {
  if (typeof text !== 'string') return undefined
  const trimmed = text.trim()
  if (trimmed.length === 0) return undefined
  const first = trimmed[0]
  if (first !== '{' && first !== '[' && first !== '"') return undefined
  try {
    return JSON.parse(trimmed) as unknown
  } catch {
    return undefined
  }
}

declare const jsonText: unique symbol
/** One complete serialized JSON document: a plaintext spliced into it must be JSON-escaped ({@link replaceHandlesJson}). */
export type JsonText = string & { readonly [jsonText]: true }

/** `value` serialized as one JSON document. */
export const jsonTextOf = (value: unknown): JsonText => JSON.stringify(value) as JsonText

/** `text` itself when it is one JSON container or string document, else `null`; its bytes are never re-serialized. */
export const asJsonText = (text: string): JsonText | null =>
  tryParseJson(text) === undefined ? null : (text as JsonText)

/** The spelling of `plaintext` inside a JSON string literal (without the surrounding quotes). */
export const jsonStringSpelling = (plaintext: string): string =>
  JSON.stringify(plaintext).slice(1, -1)

type MintLookup = ReadonlyMap<string, { readonly plaintext: string }>

/** One wire occurrence of a mint plaintext: `[start, end)` and whether it is the percent-encoded spelling. */
interface MintWireSpan {
  readonly start: number
  readonly end: number
  readonly encoded: boolean
}

/** Does `text` hold `encoded` (an `encodeURIComponent` spelling) at `at`, `%XX` hex digits matched case-insensitively? */
function encodedSpellingAt(text: string, at: number, encoded: string): boolean {
  for (let k = 0; k < encoded.length; k += 1) {
    const want = encoded[k]!
    const got = text[at + k]
    if (got === undefined) return false
    const inEscape = encoded[k - 1] === '%' || encoded[k - 2] === '%'
    if (inEscape ? got.toLowerCase() !== want.toLowerCase() : got !== want) return false
  }
  return true
}

/**
 * Every non-overlapping wire spelling of `plaintext` in `text`, left to right: the raw bytes, and the RFC 3986
 * percent-encoded spelling a URL / form-urlencoded carrier puts on the wire (`%40` for an email's `@`, `%3A%2F%2F` for a
 * URL's `://`; `%2f` and `%2F` are one octet, as the kernel's reflection decoder reads them).
 */
function mintWireSpans(text: string, plaintext: string): MintWireSpan[] {
  if (plaintext.length === 0) return []
  const encoded = encodeURIComponent(plaintext)
  const encodedLow = encoded.toLowerCase()
  const textLow = encoded === plaintext ? '' : text.toLowerCase()
  const spans: MintWireSpan[] = []
  for (let from = 0; from < text.length;) {
    const raw = text.indexOf(plaintext, from)
    let enc = encoded === plaintext ? -1 : textLow.indexOf(encodedLow, from)
    while (enc !== -1 && !encodedSpellingAt(text, enc, encoded))
      enc = textLow.indexOf(encodedLow, enc + 1)
    if (raw === -1 && enc === -1) break
    const isRaw = raw !== -1 && (enc === -1 || raw <= enc)
    const start = isRaw ? raw : enc
    const end = start + (isRaw ? plaintext.length : encoded.length)
    spans.push({ start, end, encoded: !isRaw })
    from = end
  }
  return spans
}

/**
 * The exact wire spellings of `plaintext` a carrier can hold: raw, `encodeURIComponent` (upper-case `%XX`) and its
 * lower-case-hex twin, deduplicated (a URL-safe plaintext has one spelling). For exact-match consumers (shields).
 */
export function mintWireSpellings(plaintext: string): string[] {
  const encoded = encodeURIComponent(plaintext)
  // @syntactic-regex: rfc RFC 3986 §2.1 percent-encoded octet
  const lowerHex = encoded.replace(/%[0-9A-F]{2}/g, escape => escape.toLowerCase())
  return [...new Set([plaintext, encoded, lowerHex])]
}

/** Does `text` carry `plaintext` in any wire spelling (raw or percent-encoded; {@link mintWireSpans})? */
export const wireCarriesMint = (text: string, plaintext: string): boolean =>
  mintWireSpans(text, plaintext).length > 0

/**
 * The ONE mint swap: every wire spelling of `plaintext` in `text` becomes `replacement` in the same spelling (a raw
 * occurrence takes it raw, a percent-encoded one takes `encodeURIComponent(replacement)`); every other byte stays
 * exactly as written. Used for handle scrubs, secret blanking and PRG witness swaps alike.
 */
export function wireSwapMint(text: string, plaintext: string, replacement: string): string {
  const spans = mintWireSpans(text, plaintext)
  if (spans.length === 0) return text
  const encodedReplacement = encodeURIComponent(replacement)
  let out = ''
  let at = 0
  for (const s of spans) {
    out += text.slice(at, s.start) + (s.encoded ? encodedReplacement : replacement)
    at = s.end
  }
  return out + text.slice(at)
}

/**
 * Formatted mints (`kovo.mint('victimCanary', { format })`) are self-substituting: handle === plaintext. A
 * form-urlencoded carrier percent-encodes an email's `@`, so the encoded spelling counts as the same send.
 */
const slugHandlesIn = (text: string, mints: MintLookup): string[] =>
  [...mints].flatMap(([handle, m]) =>
    handle === m.plaintext && wireCarriesMint(text, handle) ? [handle] : [],
  )

export interface MintHandleSpan {
  readonly handle: string
  readonly start: number
  readonly end: number
}

/** Exact `[start, end)` character spans of opaque minted handles inside `text` (optionally filtered to `targetHandles`). */
export function findHandleSpans(
  text: string | undefined,
  targetHandles?: ReadonlySet<string>,
): readonly MintHandleSpan[] {
  if (typeof text !== 'string' || text.length === 0) return []
  const spans: MintHandleSpan[] = []
  // @syntactic-regex: canary `MINT_HANDLE_RE` — host-minted secret handle grammar
  MINT_HANDLE_RE.lastIndex = 0
  // @syntactic-regex: canary `MINT_HANDLE_RE` — host-minted secret handle grammar
  for (let m = MINT_HANDLE_RE.exec(text); m !== null; m = MINT_HANDLE_RE.exec(text)) {
    const handle = m[0]
    if (!targetHandles || targetHandles.has(handle)) {
      spans.push({ handle, start: m.index, end: m.index + handle.length })
    }
  }
  return spans
}

export function extractHandles(text: string | undefined, mints?: MintLookup): string[] {
  if (typeof text !== 'string' || text.length === 0) return []
  // @syntactic-regex: canary `MINT_HANDLE_RE` — host-minted secret handle grammar
  const matches = text.match(MINT_HANDLE_RE) ?? []
  return [...new Set([...matches, ...(mints ? slugHandlesIn(text, mints) : [])])]
}

export function replaceHandlesRaw(text: string, mints: MintLookup): string {
  // @syntactic-regex: canary `MINT_HANDLE_RE` — host-minted secret handle grammar
  return text.replace(MINT_HANDLE_RE, token => mints.get(token)?.plaintext ?? token)
}

/**
 * Every opaque handle of a JSON document as its JSON-escaped plaintext. A handle can only sit inside a string literal, so
 * the raw-text swap keeps every other byte (2^53+ integers, signed/HMAC whitespace, key order) exactly as written.
 */
export function replaceHandlesJson(text: JsonText, mints: MintLookup): JsonText {
  // @syntactic-regex: canary `MINT_HANDLE_RE` — host-minted secret handle grammar
  return text.replace(MINT_HANDLE_RE, token => {
    const plaintext = mints.get(token)?.plaintext
    return plaintext === undefined ? token : jsonStringSpelling(plaintext)
  }) as JsonText
}

/** Every opaque handle as its `encodeURIComponent` plaintext: one path segment, query value or form value on the wire. */
const replaceHandlesPercentEncoded = (text: string, mints: MintLookup): string =>
  // @syntactic-regex: canary `MINT_HANDLE_RE` — host-minted secret handle grammar
  text.replace(MINT_HANDLE_RE, token => {
    const plaintext = mints.get(token)?.plaintext
    return plaintext === undefined ? token : encodeURIComponent(plaintext)
  })

/**
 * Swaps the handles of `rawUrl`'s path and query, percent-encoded alike: a `%`, `/` or `?` in a path handle's plaintext
 * stays inside its own segment. Only a changed component is written back, so `?flag`, `+`, `%2e` and key order stay
 * byte-exact (no `URLSearchParams` re-serialize).
 */
export function substituteUrlHandles(
  rawUrl: string,
  targetOrigin: string,
  mints: MintLookup,
): string {
  const parsed = new URL(rawUrl, targetOrigin)
  const pathname = replaceHandlesPercentEncoded(parsed.pathname, mints)
  if (pathname !== parsed.pathname) parsed.pathname = pathname
  const search = replaceHandlesPercentEncoded(parsed.search, mints)
  if (search !== parsed.search) parsed.search = search
  return parsed.href
}

export function substituteBodyHandles(
  rawBody: string | undefined,
  headers: HeaderBag,
  mints: MintLookup,
): string | undefined {
  if (rawBody === undefined) return undefined
  // No handle => the script's exact bytes go on the wire (in-memory byte bodies are never re-serialized).
  // @syntactic-regex: canary `MINT_HANDLE_RE` — host-minted secret handle grammar
  if (rawBody.search(MINT_HANDLE_RE) === -1) return rawBody
  // A form-urlencoded body is a query string on the wire: the plaintext is percent-encoded exactly as a query-string
  // handle is, so a space/tab/`&`/`=` in it stays one field value instead of breaking the form grammar.
  if (hasMediaType(headers, 'application/x-www-form-urlencoded'))
    return replaceHandlesPercentEncoded(rawBody, mints)
  const json = asJsonText(rawBody)
  return json === null ? replaceHandlesRaw(rawBody, mints) : replaceHandlesJson(json, mints)
}
