/**
 * Request-broker ephemeral-token extraction: bounded digesting of every scalar response leaf (header values, linear
 * compact-JWS scan, JSON string leaves) for the H-8 ephemeral caller channel, within the registered
 * `EPHEMERAL_TOKEN_SCAN_BUDGETS` (C92 M4: no key-name / header-name wordlists).
 *
 * Run/token retention and the privileged-persona gate stay in `./broker.ts`.
 */
import { createHash } from 'node:crypto'
import { bearerToken68, credentialBareForms } from '../../core/http/auth-credentials.ts'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { scanJwtCandidatesLinear } from '../auth/credential-transport.ts'

const B = EPHEMERAL_TOKEN_SCAN_BUDGETS

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/**
 * H-8 vault exclusion: digest a vault secret's full value (as stored and trimmed) plus every bare form it carries
 * under ANY RFC 9110 §11.4 scheme (`Bearer`, `Token`, `Basic`, `ApiKey`, ...), so an echoed bare credential can never
 * be admitted as an observed ephemeral bearer.
 */
export function addVaultSecretDigests(digests: Set<string>, raw: string | undefined): void {
  if (!raw || raw.length < 8) return
  digests.add(sha256Hex(raw))
  for (const form of new Set([raw.trim(), ...credentialBareForms(raw)])) {
    if (form !== raw && form.length >= 8) digests.add(sha256Hex(form))
  }
}

const isToken68CharCode = (c: number): boolean =>
  (c >= 48 && c <= 57) ||
  (c >= 65 && c <= 90) ||
  (c >= 97 && c <= 122) ||
  c === 45 || // -
  c === 46 || // .
  c === 95 || // _
  c === 126 || // ~
  c === 43 || // +
  c === 47 // /

/** RFC 7235 §2.1 `token68` (`1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`) within the leaf bounds. */
function isToken68Leaf(value: string): boolean {
  if (value.length < B.minLeafChars || value.length > B.maxLeafChars) return false
  let end = value.length
  while (end > 0 && value.charCodeAt(end - 1) === 61) end -= 1
  if (end === 0) return false
  for (let i = 0; i < end; i += 1) if (!isToken68CharCode(value.charCodeAt(i))) return false
  return true
}

const isBase64UrlSegment = (segment: string): boolean =>
  segment.length >= 8 &&
  [...segment].every(ch => {
    const c = ch.charCodeAt(0)
    return isToken68CharCode(c) && c !== 46 && c !== 126 && c !== 43 && c !== 47
  })

function isSignedJwtToken(value: string): boolean {
  if (value.length < 24 || value.length > B.maxLeafChars || !value.startsWith('eyJ')) return false
  const parts = value.split('.')
  return parts.length === 3 && parts.every(isBase64UrlSegment)
}

/** Ephemeral credential candidates of one response, and whether any registered scan bound clipped the scan. */
export interface EphemeralTokenScan {
  readonly tokens: readonly string[]
  readonly truncated: boolean
}

/**
 * Ephemeral credential candidates from a response: every scalar leaf, judged by RFC 7235 token68 syntax alone (never a
 * key-name or header-name list) — each response header value (a `<scheme> <token68>` value contributes its token68),
 * every compact JWS of a linear scan, then every JSON string leaf — within `EPHEMERAL_TOKEN_SCAN_BUDGETS`.
 */
export function extractCandidateEphemeralTokens(
  rawHeaders: HeaderBag,
  rawBody: string,
  mediaType: string,
): EphemeralTokenScan {
  const candidates = new Set<string>()
  let truncated = false
  const push = (raw: string): void => {
    const whole = raw.trim()
    const leaf = bearerToken68(whole) ?? whole
    if (!isToken68Leaf(leaf) || candidates.has(leaf)) return
    if (candidates.size >= B.maxCandidatesPerResponse) {
      truncated = true
      return
    }
    candidates.add(leaf)
  }

  for (const value of Object.values(rawHeaders ?? {})) {
    for (const v of Array.isArray(value) ? value : value === undefined ? [] : [value])
      push(String(v))
  }

  if (rawBody) {
    if (rawBody.length > B.maxTextScanBytes) truncated = true
    const sample =
      rawBody.length > B.maxTextScanBytes ? rawBody.slice(0, B.maxTextScanBytes) : rawBody
    for (const jwt of scanJwtCandidatesLinear(sample)) if (isSignedJwtToken(jwt)) push(jwt)
  }

  const trimmedBody = rawBody.trimStart()
  const jsonish =
    mediaType.toLowerCase().includes('json') ||
    trimmedBody.startsWith('{') ||
    trimmedBody.startsWith('[')
  if (rawBody && jsonish) {
    if (rawBody.length > B.maxJsonParseBytes) {
      truncated = true
    } else {
      let parsed: unknown
      try {
        parsed = JSON.parse(rawBody)
      } catch {
        parsed = undefined // not JSON: the linear JWS scan above already covered the text
      }
      let visited = 0
      const walk = (node: unknown, depth: number): void => {
        if (typeof node === 'string') return push(node)
        if (node === null || typeof node !== 'object') return
        if (depth > B.maxJsonDepth || visited >= B.maxJsonNodes) {
          truncated = true
          return
        }
        visited += 1
        for (const child of Array.isArray(node)
          ? node
          : Object.values(node as Record<string, unknown>))
          walk(child, depth + 1)
      }
      walk(parsed, 0)
    }
  }

  return { tokens: [...candidates], truncated }
}
