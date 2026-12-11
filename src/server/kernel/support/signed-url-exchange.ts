/**
 * Pure R3-05 confirmation-kernel exchange-level helpers for the `signed_url_mint` oracle (W4-A3):
 * signed-URL extraction from host-recorded exchanges, request-plane redaction checks, canonical
 * origin/route/body keys and persona handle normalization.
 * Moved verbatim out of the demoted I/O shell `src/server/verify/script/verify-support.ts`.
 */
import { isTransportHeaderKey } from '../fact-graph/predicates.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import {
  HTTPS_URL_CANDIDATE_RE,
  REDACTED_PLACEHOLDER_RE,
  parseSignedCloudUrl,
  type ParsedSignedCloudUrl,
  type SignedCloudUrlExtraction,
  type SignedUrlMintExchange,
} from './signed-url-parse.ts'

export function extractSignedCloudUrls(exchange: SignedUrlMintExchange): {
  urls: ParsedSignedCloudUrl[]
  hasWriteEnvelopeHint: boolean
  writeHintReason: string | null
} {
  const candidates: string[] = []
  const seen = new Set<string>()
  let hasWriteEnvelopeHint = false
  let writeHintReason: string | null = null

  const pushCandidate = (value: string) => {
    const trimmed = value.trim()
    if (!trimmed || seen.has(trimmed) || candidates.length >= 24) return
    seen.add(trimmed)
    candidates.push(trimmed)
  }

  for (const [k, v] of Object.entries(exchange.responseHeaders ?? {})) {
    if (k.toLowerCase() === 'location' && typeof v === 'string') pushCandidate(v)
  }

  let parsedJson: unknown = exchange.responseJson
  if (
    parsedJson === undefined &&
    typeof exchange.responseBody === 'string' &&
    exchange.responseBody.trim()
  ) {
    try {
      parsedJson = JSON.parse(exchange.responseBody)
    } catch {
      parsedJson = undefined
    }
  }
  const visitJson = (val: unknown, depth: number): void => {
    if (depth > 6 || val === null || val === undefined) return
    if (typeof val === 'string') {
      if (val.includes('https://')) {
        if (val.trimStart().toLowerCase().startsWith('https://')) pushCandidate(val)
        for (const match of val.matchAll(HTTPS_URL_CANDIDATE_RE)) pushCandidate(match[0])
      }
      return
    }
    if (Array.isArray(val)) {
      for (const item of val.slice(0, 32)) visitJson(item, depth + 1)
      return
    }
    if (typeof val === 'object') {
      for (const [k, child] of Object.entries(val as Record<string, unknown>)) {
        const lk = k.toLowerCase()
        if (typeof child === 'string') {
          if (/^(?:method|http_?method|verb)$/i.test(lk) && /^(?:PUT|POST)$/i.test(child.trim())) {
            hasWriteEnvelopeHint = true
            writeHintReason = `response_method:${child.trim().toUpperCase()}`
          } else if (/(?:upload|put|write)_?url/i.test(lk) && child.includes('https://')) {
            hasWriteEnvelopeHint = true
            writeHintReason = `response_field:${k}`
          }
          if (child.includes('https://')) {
            // Whole value first (key-agnostic): the regex stops at quotes/whitespace inside a storage object key.
            if (child.trimStart().toLowerCase().startsWith('https://')) pushCandidate(child)
            for (const match of child.matchAll(HTTPS_URL_CANDIDATE_RE)) pushCandidate(match[0])
          }
        } else if (lk === 'fields' && child && typeof child === 'object' && !Array.isArray(child)) {
          // S3 presigned POST policy envelope
          const fObj = child as Record<string, unknown>
          if (
            Object.hasOwn(fObj, 'Policy') ||
            Object.hasOwn(fObj, 'policy') ||
            Object.hasOwn(fObj, 'X-Amz-Signature') ||
            Object.hasOwn(fObj, 'x-amz-signature')
          ) {
            hasWriteEnvelopeHint = true
            writeHintReason = 's3_presigned_post_fields'
          }
          visitJson(child, depth + 1)
        } else {
          visitJson(child, depth + 1)
        }
      }
    }
  }
  if (parsedJson !== undefined) visitJson(parsedJson, 0)
  if (typeof exchange.responseBody === 'string' && exchange.responseBody.includes('https://')) {
    for (const match of exchange.responseBody.matchAll(HTTPS_URL_CANDIDATE_RE))
      pushCandidate(match[0])
  }

  const urls: ParsedSignedCloudUrl[] = []
  const seenUrls = new Set<string>()
  for (const raw of candidates) {
    const parsed = parseSignedCloudUrl(raw)
    if (parsed && !seenUrls.has(parsed.rawUrl)) {
      seenUrls.add(parsed.rawUrl)
      urls.push(parsed)
    }
  }
  return { urls, hasWriteEnvelopeHint, writeHintReason }
}

export function requestCarrierText(exchange: SignedUrlMintExchange): string {
  const headerVals = Object.entries(exchange.requestHeaders ?? {})
    .map(([k, v]) => `${k}:${v}`)
    .join('\n')
  const bodyText =
    typeof exchange.requestBody === 'string'
      ? exchange.requestBody
      : exchange.requestJson !== undefined
        ? typeof exchange.requestJson === 'string'
          ? exchange.requestJson
          : JSON.stringify(exchange.requestJson)
        : ''
  return `${exchange.pathAndQuery}\n${headerVals}\n${bodyText}`
}

export function normalizeOriginKey(origin: string): string {
  if (typeof origin !== 'string') return ''
  const trimmed = origin.trim()
  if (!trimmed) return ''
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return ''
    if (parsed.username || parsed.password) return ''
    if (!parsed.origin || parsed.origin === 'null') return ''
    return parsed.origin.toLowerCase()
  } catch {
    return ''
  }
}

export function canonicalRoutePath(pathAndQuery: string): string {
  return pathAndQuery.split('?')[0]!.split('#')[0]!.replace(/\/+$/, '').toLowerCase() || '/'
}

export function containsRedactedRequestPlane(exchange: SignedUrlMintExchange): boolean {
  return REDACTED_PLACEHOLDER_RE.test(requestCarrierText(exchange))
}

/** Key-sorted canonical JSON; `null` (fail closed) past the depth ceiling instead of collapsing deep subtrees. */
export function stableCanonicalJson(value: unknown, depth = 0): string | null {
  // kovo-cap: physical:JSON_WALK_DEPTH — overflow fails closed (null), never collapses to an equal key.
  if (depth > 8) return null
  if (value === undefined) return 'null'
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  const parts: string[] = []
  if (Array.isArray(value)) {
    for (const v of value) {
      const c = stableCanonicalJson(v, depth + 1)
      if (c === null) return null
      parts.push(c)
    }
    return `[${parts.join(',')}]`
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  for (const [k, v] of entries) {
    const c = stableCanonicalJson(v, depth + 1)
    if (c === null) return null
    parts.push(`${JSON.stringify(k)}:${c}`)
  }
  return `{${parts.join(',')}}`
}

/** Canonical body text: key-sorted JSON, else the trimmed raw text; `null` past the JSON depth ceiling. */
function canonicalBodyText(text: string): string | null {
  const trimmed = text.trim()
  if (!trimmed) return ''
  try {
    return stableCanonicalJson(JSON.parse(trimmed))
  } catch {
    return trimmed
  }
}

/**
 * Canonical request body; `null` (fail closed) when a JSON body nests past the depth ceiling or either raw body carrier
 * repeats a key (BH67): `JSON.parse` folds it last-wins while a first-wins server routes on the shadowed copy, so two
 * bodies that canonicalise equal could still name different requests.
 */
export function canonicalExchangeBody(exchange: SignedUrlMintExchange): string | null {
  const { requestJson, requestBody } = exchange
  if (repeatsJsonKey(requestJson) || repeatsJsonKey(requestBody)) return null
  if (requestJson !== undefined) {
    return typeof requestJson === 'string'
      ? canonicalBodyText(requestJson)
      : stableCanonicalJson(requestJson)
  }
  return typeof requestBody === 'string' ? canonicalBodyText(requestBody) : ''
}

function canonicalQueryPairs(pathAndQuery: string): string {
  const qi = pathAndQuery.indexOf('?')
  if (qi < 0) return ''
  return [...new URLSearchParams(pathAndQuery.slice(qi + 1).split('#', 1)[0] ?? '').entries()]
    .map(([k, v]) => JSON.stringify([k, v]))
    .sort()
    .join(',')
}

/**
 * Request-plane parity for the `unauth_write_mint` negative control: both arms must carry the same query parameters and
 * non-transport headers (API key, token, tenant selector, ...), so a 401/403 -> 2xx flip can never be explained by a
 * credential only the probe sent, nor the 401 by a bad credential only the control sent. Host-injected `x-kovo-*`
 * trace headers are excluded. Returns the first differing carrier, or null when the arms are request-plane equivalent.
 */
export function requestPlaneParityGap(
  control: SignedUrlMintExchange,
  probe: SignedUrlMintExchange,
): 'query' | 'header' | null {
  if (canonicalQueryPairs(control.pathAndQuery) !== canonicalQueryPairs(probe.pathAndQuery))
    return 'query'
  // Both directions (BH39): a control-only header explains the control's own 401 just as a probe-only one explains the
  // 2xx. Pairs are compared un-collapsed, so case-variant duplicate keys cannot hide a value (R3-05). The stable sort
  // keys on the name only: same-name field order is significant on the wire, so swapped duplicate values still differ.
  const identityHeaders = (ex: SignedUrlMintExchange): string =>
    Object.entries(ex.requestHeaders ?? {})
      .map(([k, v]): [string, string] => [k.trim().toLowerCase(), String(v).trim()])
      .filter(([k]) => !isTransportHeaderKey(k) && !k.startsWith('x-kovo-'))
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(p => JSON.stringify(p))
      .join(',')
  return identityHeaders(control) === identityHeaders(probe) ? null : 'header'
}

export function normalizedPersonaHandle(value: string | null | undefined): string | null {
  const trimmed = (value ?? '').trim().toLowerCase()
  if (!trimmed || /^(?:anonymous|anon|unauthenticated|none)$/.test(trimmed)) return null
  return trimmed
}

export function isUnauthenticatedExchange(exchange: SignedUrlMintExchange): boolean {
  if (normalizedPersonaHandle(exchange.actorHandle)) return false
  if (exchange.consumedCapabilityId) return false
  if (exchange.consumedCapabilities && exchange.consumedCapabilities.length > 0) return false
  const wp = exchange.wireCredentialProvenance
  if (
    wp &&
    (wp.authenticated === true ||
      Boolean(normalizedPersonaHandle(wp.personaHandle)) ||
      wp.sources.some(
        s => s === 'persona_vault' || s === 'session_jar' || s === 'ephemeral_observed',
      ) ||
      wp.source === 'persona_and_jar' ||
      wp.vaultHeaderNames.length > 0 ||
      wp.vaultCookieNames.length > 0 ||
      wp.jarCookieNames.length > 0)
  ) {
    return false
  }
  for (const [k, v] of Object.entries(exchange.requestHeaders ?? {})) {
    const lk = k.toLowerCase()
    if (
      (lk === 'authorization' || lk === 'cookie' || lk === 'proxy-authorization') &&
      v.trim().length > 0
    ) {
      return false
    }
  }
  return true
}
