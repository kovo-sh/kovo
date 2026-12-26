/**
 * Framework-agnostic credential provenance over captured login traffic.
 *
 * `traceCredentialProvenance(exchanges)` links every credential a request carried — the `Authorization`
 * value, each `Cookie` pair, and any other request header — back to the exact earlier response that minted
 * it: a JSON body path, a response header, or a `Set-Cookie`. Linking is by exact value equality of
 * credential-shaped values (JWT or high-entropy opaque, in the grammar of the carrier that minted them), so there
 * are no framework token paths, header-name lists, or cookie-name lists anywhere.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import { setCookieLines } from '../../core/http/html-wire-codec.ts'
import {
  bearerCredentialShape,
  cookieCredentialShape,
  discoverLoginTokenCandidates,
} from './persona-token-discovery.ts'

/** What the capture knows of a request's body: none was sent, its complete text, or that it could not be read. */
export type CapturedRequestBody =
  | { readonly kind: 'empty' }
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'unobserved'; readonly why: 'over_budget' | 'unread' }

/** One observed request/response pair, in response-arrival order. */
export interface CapturedExchange {
  readonly method: string
  readonly url: string
  /** Playwright `request.resourceType()`; `undefined` when the capture did not say. */
  readonly resourceType?: string | undefined
  /** The request header plane as captured (present on every exchange; may be empty). */
  readonly requestHeaders: NonNullable<HeaderBag>
  readonly status?: number | undefined
  /** `set-cookie` may be an array, `\n`-joined (Playwright `allHeaders()`), or comma-folded (RFC 9110 §5.3). */
  readonly responseHeaders: Readonly<Record<string, string | readonly string[]>>
  /** Complete response text; `undefined` when unread or over budget. */
  readonly responseBody?: string | undefined
  readonly requestBody: CapturedRequestBody
}

export type CredentialSink =
  | { readonly kind: 'authorization'; readonly headerName: string }
  | { readonly kind: 'cookie'; readonly cookieName: string }
  | { readonly kind: 'header'; readonly headerName: string }

export type CredentialSource =
  | { readonly kind: 'json_path'; readonly path: string }
  | { readonly kind: 'response_header'; readonly headerName: string }
  | { readonly kind: 'set_cookie'; readonly cookieName: string }

export interface CredentialEndpoint {
  readonly exchangeIndex: number
  readonly origin: string
  readonly method: string
  readonly path: string
}

export interface CredentialProvenance {
  readonly sink: CredentialSink
  readonly consumer: CredentialEndpoint
  readonly minter: CredentialEndpoint
  readonly source: CredentialSource
  readonly shape: 'jwt' | 'opaque'
  /** The credential value itself (in-memory only; never persisted by the custody manifest). */
  readonly value: string
}

export interface CredentialProvenanceTrace {
  readonly links: CredentialProvenance[]
  /** A JSON body walk hit `PERSONA_TOKEN_DISCOVERY_BUDGET`. */
  readonly truncated: boolean
}

interface Mint {
  readonly minter: CredentialEndpoint
  readonly source: CredentialSource
  readonly shape: 'jwt' | 'opaque'
}

function endpointOf(exchange: CapturedExchange, exchangeIndex: number): CredentialEndpoint | null {
  if (!URL.canParse(exchange.url)) return null
  const url = new URL(exchange.url)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  return {
    exchangeIndex,
    origin: url.origin,
    method: (exchange.method || 'GET').toUpperCase(),
    path: url.pathname,
  }
}

/** Credential shape of one scalar value outside a cookie, via the shared login-token shape classifier. */
export function credentialShape(value: string): 'jwt' | 'opaque' | null {
  return bearerCredentialShape(value.trim())
}

/** Values of a response header other than `Set-Cookie` (whose one splitter is `setCookieLines`). */
function headerValues(value: string | readonly string[]): string[] {
  return (typeof value === 'string' ? value.split('\n') : [...value])
    .map(v => v.trim())
    .filter(Boolean)
}

function parseCookiePairs(raw: string): Array<[string, string]> {
  return raw.split(';').flatMap(part => {
    const eq = part.indexOf('=')
    if (eq <= 0) return []
    return [[part.slice(0, eq).trim(), part.slice(eq + 1).trim()] as [string, string]]
  })
}

/** Request-side credential slots: `[sink, candidate values]`. */
function requestSlots(
  headers: Readonly<Record<string, string>>,
): Array<[CredentialSink, string[]]> {
  const slots: Array<[CredentialSink, string[]]> = []
  for (const [rawName, rawValue] of Object.entries(headers)) {
    const value = typeof rawValue === 'string' ? rawValue.trim() : ''
    if (!value) continue
    const name = rawName.toLowerCase()
    if (name === 'cookie') {
      for (const [cookieName, cookieValue] of parseCookiePairs(value))
        slots.push([{ kind: 'cookie', cookieName }, [cookieValue]])
    } else if (name === 'authorization') {
      // `<scheme> <credentials>` (RFC 9110 §11.4): the credentials part is what an earlier response minted.
      const space = value.indexOf(' ')
      slots.push([
        { kind: 'authorization', headerName: rawName },
        space > 0 ? [value.slice(space + 1).trim(), value] : [value],
      ])
    } else {
      slots.push([{ kind: 'header', headerName: rawName }, [value]])
    }
  }
  return slots
}

/** One credential-shaped value an exchange's response minted, and where in the response it rode. */
export interface ExchangeCredentialMint {
  readonly value: string
  readonly source: CredentialSource
  readonly shape: 'jwt' | 'opaque'
}

/**
 * Every credential-shaped value one response minted (`Set-Cookie` pairs, other response header values, JSON body
 * leaves), in response order; `truncated` when the JSON body walk hit `PERSONA_TOKEN_DISCOVERY_BUDGET`.
 */
export function exchangeCredentialMints(exchange: CapturedExchange): {
  readonly mints: ExchangeCredentialMint[]
  readonly truncated: boolean
} {
  const mints: ExchangeCredentialMint[] = []
  const put = (value: string, source: CredentialSource) => {
    const shape =
      source.kind === 'set_cookie' ? cookieCredentialShape(value) : credentialShape(value)
    if (shape) mints.push({ value, source, shape })
  }
  for (const [rawName, rawValue] of Object.entries(exchange.responseHeaders)) {
    if (rawName.toLowerCase() === 'set-cookie') {
      const fields = typeof rawValue === 'string' ? [rawValue] : rawValue
      for (const line of fields.flatMap(setCookieLines)) {
        const [pair] = parseCookiePairs(line.split(';')[0] ?? '')
        if (pair) put(pair[1], { kind: 'set_cookie', cookieName: pair[0] })
      }
      continue
    }
    for (const value of headerValues(rawValue))
      put(value, { kind: 'response_header', headerName: rawName })
  }
  const body = exchange.responseBody?.trimStart()
  if (!body || (body[0] !== '{' && body[0] !== '[')) return { mints, truncated: false }
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return { mints, truncated: false } // not JSON: header and Set-Cookie mints above still count
  }
  const discovery = discoverLoginTokenCandidates(parsed)
  for (const candidate of discovery.candidates) {
    mints.push({
      value: candidate.value,
      source: { kind: 'json_path', path: candidate.path },
      shape: candidate.shape,
    })
  }
  return { mints, truncated: discovery.truncated }
}

function recordMints(
  mints: Map<string, Mint>,
  exchange: CapturedExchange,
  minter: CredentialEndpoint,
): boolean {
  const minted = exchangeCredentialMints(exchange)
  for (const { value, source, shape } of minted.mints) mints.set(value, { minter, source, shape })
  return minted.truncated
}

/**
 * Trace each request credential to the most recent earlier response that minted the same value. A request
 * is matched before its own response is indexed, so an exchange never mints its own credential.
 */
export function traceCredentialProvenance(
  exchanges: readonly CapturedExchange[],
): CredentialProvenanceTrace {
  const mints = new Map<string, Mint>()
  const links: CredentialProvenance[] = []
  const seen = new Set<string>()
  let truncated = false
  exchanges.forEach((exchange, index) => {
    const endpoint = endpointOf(exchange, index)
    if (!endpoint) return
    for (const [sink, candidates] of requestSlots(exchange.requestHeaders)) {
      const hit = candidates
        .map(value => [value, mints.get(value)] as const)
        .find(([, mint]) => mint !== undefined)
      if (!hit || !hit[1]) continue
      const [value, mint] = hit
      const key = JSON.stringify([sink, endpoint.origin, mint.minter.exchangeIndex, value.length])
      if (seen.has(key)) continue
      seen.add(key)
      links.push({
        sink,
        consumer: endpoint,
        minter: mint.minter,
        source: mint.source,
        shape: mint.shape,
        value,
      })
    }
    if (recordMints(mints, exchange, endpoint)) truncated = true
  })
  return { links, truncated }
}
