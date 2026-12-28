/**
 * Lossless JSON text decode + own-property path reads shared by the wire, ledger and verify layers.
 * Strictly non-kernel leaf: zero imports, pure, synchronous, zero I/O.
 */

/** Physical byte bound on any JSON text decoded here (larger texts stay opaque). */
const MAX_JSON_TEXT_BYTES = 1_048_576
const UNSAFE_INTEGER_MIN_DIGITS = 16

/** `JSON` plus the ES2025 raw-lexeme members, absent on older runtimes. */
const RAW_JSON: Pick<JSON, 'parse'> & {
  readonly rawJSON?: (text: string) => unknown
  readonly isRawJSON?: (v: unknown) => boolean
} = JSON

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'

/** A JSON integer lexeme (`-?\d+`). */
function isIntLexeme(v: string): boolean {
  const digits = v.startsWith('-') ? v.slice(1) : v
  return digits.length > 0 && [...digits].every(isDigit)
}

/** `v` holds an ASCII digit (`0`-`9`, code units 48-57) at `i`. */
const isDigitAt = (v: string, i: number): boolean => {
  const code = v.charCodeAt(i)
  return code >= 48 && code <= 57
}

/**
 * Holds a digit run long enough to be an unsafe 64-bit integer lexeme. Each window of that length is read from its end: a
 * non-digit rules out every window that covers it, so the next one starts right after it.
 */
function hasLongDigitRun(v: string): boolean {
  let start = 0
  while (start + UNSAFE_INTEGER_MIN_DIGITS <= v.length) {
    let i = start + UNSAFE_INTEGER_MIN_DIGITS - 1
    while (i >= start && isDigitAt(v, i)) i -= 1
    if (i < start) return true
    start = i + 1
  }
  return false
}

/** A plain JSON object: never an array nor a `JSON.rawJSON` lexeme standing in for a rounded `> 2^53` number. */
export function isPlainObj(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v)) && !RAW_JSON.isRawJSON?.(v)
}

export function parseJsonSafe(
  raw: string | undefined,
): { ok: true; value: unknown } | { ok: false } {
  if (raw === undefined) return { ok: false }
  const t = raw.trim()
  if (!t || t.length > MAX_JSON_TEXT_BYTES) return { ok: false }
  // Unsafe 64-bit integers (snowflakes) keep their exact source lexeme so re-serialization never rounds them.
  const keepLexeme = (_k: string, v: unknown, ctx?: { source?: string }): unknown =>
    typeof v === 'number' &&
    !Number.isSafeInteger(v) &&
    ctx?.source &&
    isIntLexeme(ctx.source) &&
    RAW_JSON.rawJSON
      ? RAW_JSON.rawJSON(ctx.source)
      : v
  try {
    return { ok: true, value: hasLongDigitRun(t) ? JSON.parse(t, keepLexeme) : JSON.parse(t) }
  } catch {
    return { ok: false }
  }
}

/** The value at `jsonPath` through own properties / in-range array indices only, else `undefined`. */
export function getJsonAtPath(root: unknown, jsonPath: readonly (string | number)[]): unknown {
  let cur: unknown = root
  for (const seg of jsonPath) {
    if (Array.isArray(cur)) {
      const idx = typeof seg === 'number' ? seg : Number(seg)
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return undefined
      cur = cur[idx]
    } else if (isPlainObj(cur)) {
      const key = String(seg)
      if (!Object.hasOwn(cur, key)) return undefined
      cur = cur[key]
    } else {
      return undefined
    }
  }
  return cur
}
