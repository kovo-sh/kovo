/**
 * Strict RFC 8259 JSON validator shared by scope policy, request admission, and durable approval leases.
 *
 * One authoritative implementation for object AND array roots: `JSON.parse` silently keeps the last
 * duplicate key, so every body classifier must go through here before trusting a parsed value.
 */
import { scanJsonNumberEnd } from './policy-text-scan.ts'

// kovo-cap: physical: JSON recursion depth for strict structure validation (stack DoS guard).
const STRICT_JSON_MAX_NESTING_DEPTH = 32
const JSON_LITERALS = ['true', 'false', 'null'] as const

interface ScannedString {
  value: string
  hasEscape: boolean
}

/**
 * Validates an object- or array-rooted JSON document, rejecting:
 *  - ANY duplicate key at any object depth (after JSON decoding),
 *  - ANY backslash-escaped or case-insensitive duplicate key in an envelope object (the root object,
 *    or each object element of a root array such as a JSON-RPC / GraphQL batch),
 *  - malformed tokens, nesting deeper than the physical ceiling, or trailing bytes.
 */
export function validateStrictJson(raw: string): boolean {
  const text = raw.trim()
  const n = text.length
  let i = 0

  const skipWs = (): void => {
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i += 1
      else break
    }
  }

  const parseString = (): ScannedString | undefined => {
    if (text[i] !== '"') return undefined
    const start = i
    i += 1
    let hasEscape = false
    while (i < n) {
      const ch = text[i]!
      if (text.charCodeAt(i) < 0x20) return undefined
      if (ch === '\\') {
        hasEscape = true
        i += 1
        if (i >= n) return undefined
        const esc = text[i]!
        if (esc === 'u') {
          if (i + 4 >= n) return undefined
          for (let k = 1; k <= 4; k += 1) {
            if (!/[0-9a-fA-F]/.test(text[i + k]!)) return undefined
          }
          i += 5
        } else if ('"\\/bfnrt'.includes(esc)) {
          i += 1
        } else {
          return undefined
        }
        continue
      }
      if (ch === '"') {
        i += 1
        try {
          const decoded = JSON.parse(text.slice(start, i)) as unknown
          return typeof decoded === 'string' ? { value: decoded, hasEscape } : undefined
        } catch {
          return undefined
        }
      }
      i += 1
    }
    return undefined
  }

  const parseArray = (depth: number): boolean => {
    const elementsAreEnvelopes = depth === 0
    i += 1
    skipWs()
    if (i < n && text[i] === ']') {
      i += 1
      return true
    }
    while (i < n) {
      if (!parseValue(depth + 1, elementsAreEnvelopes)) return false
      skipWs()
      if (i < n && text[i] === ',') {
        i += 1
        continue
      }
      if (i < n && text[i] === ']') {
        i += 1
        return true
      }
      return false
    }
    return false
  }

  const parseObject = (depth: number, envelope: boolean): boolean => {
    i += 1
    skipWs()
    if (i < n && text[i] === '}') {
      i += 1
      return true
    }
    const seenExact = new Set<string>()
    const seenLower = envelope ? new Set<string>() : undefined
    while (i < n) {
      skipWs()
      const key = parseString()
      if (!key) return false
      if (envelope && key.hasEscape) return false
      if (seenExact.has(key.value)) return false
      seenExact.add(key.value)
      if (seenLower) {
        const lower = key.value.toLowerCase()
        if (seenLower.has(lower)) return false
        seenLower.add(lower)
      }
      skipWs()
      if (i >= n || text[i] !== ':') return false
      i += 1
      if (!parseValue(depth + 1, false)) return false
      skipWs()
      if (i < n && text[i] === ',') {
        i += 1
        continue
      }
      if (i < n && text[i] === '}') {
        i += 1
        return true
      }
      return false
    }
    return false
  }

  const parseValue = (depth: number, envelope: boolean): boolean => {
    if (depth > STRICT_JSON_MAX_NESTING_DEPTH) return false
    skipWs()
    if (i >= n) return false
    const ch = text[i]!
    if (ch === '{') return parseObject(depth, envelope)
    if (ch === '[') return parseArray(depth)
    if (ch === '"') return parseString() !== undefined
    for (const literal of JSON_LITERALS) {
      if (text.startsWith(literal, i)) {
        i += literal.length
        return true
      }
    }
    const numEnd = scanJsonNumberEnd(text, i)
    if (numEnd < 0) return false
    i = numEnd
    return true
  }

  if (text[0] !== '{' && text[0] !== '[') return false
  if (!parseValue(0, true)) return false
  skipWs()
  return i === n
}

/** Strictly parses an object- or array-rooted JSON document; `undefined` on any strict-JSON rejection. */
export function parseStrictJson(raw: string): Record<string, unknown> | unknown[] | undefined {
  const text = raw.trim()
  if (!validateStrictJson(text)) return undefined
  return JSON.parse(text) as Record<string, unknown> | unknown[]
}

/** Strictly parses an object-rooted JSON document; arrays and every strict-JSON rejection yield `undefined`. */
export function parseStrictJsonObject(raw: string): Record<string, unknown> | undefined {
  const parsed = parseStrictJson(raw)
  return parsed === undefined || Array.isArray(parsed) ? undefined : parsed
}
