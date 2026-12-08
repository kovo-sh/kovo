/**
 * Forgiving, self-documenting `kovo.*` sandbox API helpers for `CodingProveHost` (`layer: verify`).
 *
 * Normalizes every accepted `kovo.http` call shape into one request, frames crash-proof frozen responses,
 * and owns opaque mint-handle substitution. Misuse raises `ProveSandboxApiMisuseError` carrying the exact
 * usage signature so the host classifies it as `sandbox_api_misuse` instead of an opaque `script_error`.
 */

export const MINT_HANDLE_RE = /__KOVO_MINT_[a-f0-9]{16}__/g

export const KOVO_HTTP_USAGE =
  'kovo.http(persona, url | { url, method?, headers?, body?, json?, skipOrigin?, role? }) or kovo.http({ persona, url, method?, headers?, body?, json?, skipOrigin?, role? })'
export const KOVO_DEFER_USAGE = 'kovo.defer(fn: () => unknown | Promise<unknown>)'

export function kovoMintUsage(kinds: Iterable<string>): string {
  return `kovo.mint(kind, opts?) with kind one of: [${[...kinds].join(', ')}]`
}

/** A `kovo.*` call-shape error; the host maps it to `reasonCode: 'sandbox_api_misuse'`. */
export class ProveSandboxApiMisuseError extends TypeError {
  constructor(problem: string, usage: string) {
    super(`${problem}. Usage: ${usage}`)
    this.name = 'ProveSandboxApiMisuseError'
  }
}

export interface ProveHttpRequest {
  readonly method?: string | undefined
  readonly url: string
  readonly headers?: Readonly<Record<string, string>> | undefined
  readonly body?: string | undefined
  readonly json?: unknown
  readonly skipOrigin?: boolean | undefined
  readonly role?: string | undefined
}

export interface NormalizedProveHttpCall {
  readonly persona: string
  readonly req: ProveHttpRequest
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val)
}

function misuse(problem: string): ProveSandboxApiMisuseError {
  return new ProveSandboxApiMisuseError(`kovo.http: ${problem}`, KOVO_HTTP_USAGE)
}

function optionalString(raw: Record<string, unknown>, key: string): string | undefined {
  const val = raw[key]
  if (val === undefined || val === null) return undefined
  if (typeof val !== 'string') throw misuse(`"${key}" must be a string`)
  return val
}

/** Object `body` is auto-serialized as JSON (setting `content-type` when absent); strings pass through. */
function normalizeBody(
  raw: Record<string, unknown>,
  headers: Record<string, string>,
): string | undefined {
  const body = raw['body']
  if (body === undefined || body === null) return undefined
  if (typeof body === 'string') return body
  if (typeof body === 'number' || typeof body === 'boolean') return String(body)
  if (typeof body !== 'object')
    throw misuse('"body" must be a string or a JSON-serializable object')
  const hasContentType = Object.keys(headers).some(k => k.toLowerCase() === 'content-type')
  if (!hasContentType) headers['content-type'] = 'application/json'
  return JSON.stringify(body)
}

/** Accept `kovo.http(persona, urlOrReq)` and `kovo.http({ persona, url, ... })`; throw usage on misuse. */
export function normalizeProveHttpCall(first: unknown, second: unknown): NormalizedProveHttpCall {
  let persona: unknown
  let raw: Record<string, unknown>
  if (typeof first === 'string') {
    persona = first
    if (typeof second === 'string') raw = { url: second }
    else if (isPlainObject(second)) raw = second
    else throw misuse('second argument must be a url string or a request object')
  } else if (isPlainObject(first) && second === undefined) {
    persona = first['persona']
    raw = first
  } else {
    throw misuse('expected (persona, req) or a single request object with persona')
  }
  if (typeof persona !== 'string' || persona.trim().length === 0) {
    throw misuse('persona must be a non-empty string')
  }
  const url = raw['url']
  if (typeof url !== 'string' || url.trim().length === 0)
    throw misuse('url must be a non-empty string')
  const rawHeaders = raw['headers']
  if (rawHeaders !== undefined && rawHeaders !== null && !isPlainObject(rawHeaders)) {
    throw misuse('"headers" must be a plain object')
  }
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(rawHeaders ?? {})) headers[k] = String(v)
  const body = normalizeBody(raw, headers)
  const method = optionalString(raw, 'method')
  const role = optionalString(raw, 'role')
  const skipOrigin = raw['skipOrigin']
  return {
    persona,
    req: {
      url,
      headers,
      ...(method !== undefined ? { method } : {}),
      ...(body !== undefined ? { body } : {}),
      ...(raw['json'] !== undefined ? { json: raw['json'] } : {}),
      ...(typeof skipOrigin === 'boolean' ? { skipOrigin } : {}),
      ...(role !== undefined ? { role } : {}),
    },
  }
}

/** Frozen script-facing response; `text` is a read-only alias of `body` (empty string on 204 / HEAD). */
export function frameProveHttpResponse(
  rec: {
    readonly status: number
    readonly responseHeaders: Readonly<Record<string, string>> | undefined
    readonly exchangeId: string
  },
  scrubbedBody: string,
) {
  return Object.freeze({
    status: rec.status,
    headers: Object.freeze({ ...(rec.responseHeaders ?? {}) }),
    body: scrubbedBody,
    text: scrubbedBody,
    exchangeId: rec.exchangeId,
    json: () => tryParseJson(scrubbedBody),
  })
}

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

export function extractHandles(text: string | undefined): string[] {
  if (typeof text !== 'string' || text.length === 0) return []
  const matches = text.match(MINT_HANDLE_RE)
  return matches ? [...new Set(matches)] : []
}

type MintLookup = ReadonlyMap<string, { readonly plaintext: string }>

export function replaceHandlesRaw(text: string, mints: MintLookup): string {
  return text.replace(MINT_HANDLE_RE, token => mints.get(token)?.plaintext ?? token)
}

function replaceHandlesInJsonValue(val: unknown, mints: MintLookup): unknown {
  if (typeof val === 'string') return replaceHandlesRaw(val, mints)
  if (Array.isArray(val)) return val.map(v => replaceHandlesInJsonValue(v, mints))
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      out[replaceHandlesRaw(k, mints)] = replaceHandlesInJsonValue(v, mints)
    }
    return out
  }
  return val
}

export function substituteUrlHandles(
  rawUrl: string,
  targetOrigin: string,
  mints: MintLookup,
): string {
  const parsed = new URL(rawUrl, targetOrigin)
  parsed.pathname = replaceHandlesRaw(parsed.pathname, mints)
  if (parsed.search.length > 0) {
    const nextParams = new URLSearchParams()
    for (const [k, v] of parsed.searchParams.entries()) {
      nextParams.append(replaceHandlesRaw(k, mints), replaceHandlesRaw(v, mints))
    }
    const qs = nextParams.toString()
    parsed.search = qs.length > 0 ? `?${qs}` : ''
  }
  return parsed.href
}

export function substituteBodyHandles(
  rawBody: string | undefined,
  mints: MintLookup,
): string | undefined {
  if (rawBody === undefined) return undefined
  const parsed = tryParseJson(rawBody)
  if (parsed !== undefined) {
    return JSON.stringify(replaceHandlesInJsonValue(parsed, mints))
  }
  return replaceHandlesRaw(rawBody, mints)
}
