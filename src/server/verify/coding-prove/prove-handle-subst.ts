/**
 * Opaque mint-handle substitution for the `kovo.*` proof sandbox (`layer: verify`): finds `__KOVO_MINT_<hex>__` handles
 * (and self-substituting formatted mints) in script-authored text and swaps them for their host plaintext on the wire
 * while keeping every other byte exactly as the script wrote it.
 */

/** Fewest random hex chars in a handle (64 bits); a handle grows past it to match its plaintext's byte length. */
export const MINT_HANDLE_MIN_HEX = 16
/** The fixed `__KOVO_MINT_` + `__` frame around a handle's hex run. */
export const MINT_HANDLE_FRAME_CHARS = '__KOVO_MINT_'.length + '__'.length

// @syntactic-regex: wire-grammar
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

type MintLookup = ReadonlyMap<string, { readonly plaintext: string }>

/**
 * Formatted mints (`kovo.mint('victimCanary', { format })`) are self-substituting: handle === plaintext. A
 * form-urlencoded carrier percent-encodes an email's `@`, so the encoded spelling counts as the same send.
 */
const slugHandlesIn = (text: string, mints: MintLookup): string[] =>
  [...mints].flatMap(([handle, m]) =>
    handle === m.plaintext && (text.includes(handle) || text.includes(encodeURIComponent(handle)))
      ? [handle]
      : [],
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
  // @syntactic-regex: wire-grammar
  MINT_HANDLE_RE.lastIndex = 0
  // @syntactic-regex: wire-grammar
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
  // @syntactic-regex: wire-grammar
  const matches = text.match(MINT_HANDLE_RE) ?? []
  return [...new Set([...matches, ...(mints ? slugHandlesIn(text, mints) : [])])]
}

export function replaceHandlesRaw(text: string, mints: MintLookup): string {
  // @syntactic-regex: wire-grammar
  return text.replace(MINT_HANDLE_RE, token => mints.get(token)?.plaintext ?? token)
}

export function substituteUrlHandles(
  rawUrl: string,
  targetOrigin: string,
  mints: MintLookup,
): string {
  const parsed = new URL(rawUrl, targetOrigin)
  parsed.pathname = replaceHandlesRaw(parsed.pathname, mints)
  // Raw swap of URL-safe handles only: `?flag`, `+`, `%2e`, key order stay byte-exact (no URLSearchParams re-serialize).
  // @syntactic-regex: wire-grammar
  if (parsed.search.search(MINT_HANDLE_RE) !== -1) {
    // @syntactic-regex: wire-grammar
    parsed.search = parsed.search.replace(MINT_HANDLE_RE, token => {
      const plaintext = mints.get(token)?.plaintext
      return plaintext === undefined ? token : encodeURIComponent(plaintext)
    })
  }
  return parsed.href
}

export function substituteBodyHandles(
  rawBody: string | undefined,
  mints: MintLookup,
): string | undefined {
  if (rawBody === undefined) return undefined
  // No handle => the script's exact bytes go on the wire (in-memory byte bodies are never re-serialized).
  // @syntactic-regex: wire-grammar
  if (rawBody.search(MINT_HANDLE_RE) === -1) return rawBody
  // Valid JSON: a handle can only sit inside a string literal, so a raw-text swap of the JSON-escaped plaintext keeps
  // every other byte (2^53+ integers, signed/HMAC whitespace, key order) exactly as the script wrote it.
  if (tryParseJson(rawBody) === undefined) return replaceHandlesRaw(rawBody, mints)
  // @syntactic-regex: wire-grammar
  return rawBody.replace(MINT_HANDLE_RE, token => {
    const plaintext = mints.get(token)?.plaintext
    return plaintext === undefined ? token : JSON.stringify(plaintext).slice(1, -1)
  })
}
