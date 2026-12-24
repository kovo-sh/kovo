/**
 * The error answers a browser sign-in got to what it typed: every captured `xhr` / `fetch` exchange whose request
 * body carried a value the driver typed (identifier, password or one-time code, by exact slot equality, the same
 * value flow as `observed-sign-in-operation.ts`) and whose response was an HTTP error from the app's own origins or a
 * registered identity provider. Each is reported with the responder, `origin + pathname`, the status and the
 * provider's own error code(s) and message, read from the standard JSON error envelopes (OAuth 2.0 RFC 6749 §5.2
 * `error` / `error_description`, RFC 9457 problem details `title` / `detail`, `errors[]` arrays, `{ error: {…} }`
 * objects and flat `{ code, message }`). Never a header, cookie, query or typed value: every vault secret is redacted
 * out of the provider's words before they leave this module.
 */
import type { CapturedExchange } from './credential-provenance.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'

/** Who answered: one of the persona's own app origins, or a registered lab sign-in identity provider. */
export type SignInResponder = 'app' | 'identity_provider'

export interface SignInErrorResponse {
  readonly responder: SignInResponder
  readonly method: string
  /** `origin + pathname` of the request; null when it was not an http(s) URL. */
  readonly url: string | null
  readonly status: number
  /** The provider's error identifiers (envelope `code` / `kind` / `error` / `reason`), in body order, distinct. */
  readonly codes: readonly string[]
  /** The provider's human-readable error message; null when the body carries none (or is not JSON). */
  readonly message: string | null
}

/** Identifier keys of a JSON error object (and of its direct child objects, e.g. `meta` / `extensions`). */
const CODE_KEYS = ['code', 'kind', 'error', 'reason'] as const
/** Message keys of a JSON error object, most descriptive first. */
const MESSAGE_KEYS = ['long_message', 'error_description', 'detail', 'message', 'title'] as const

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** The error object of a JSON error body: the first of `errors[]`, a nested `error` object, else the body itself. */
function errorObject(body: unknown): Record<string, unknown> | null {
  if (!isRecord(body)) return null
  const errors = body.errors
  if (Array.isArray(errors) && isRecord(errors[0])) return errors[0]
  return isRecord(body.error) ? body.error : body
}

export function parseJson(text: string | undefined): unknown {
  const trimmed = text?.trimStart() ?? ''
  if (trimmed[0] !== '{' && trimmed[0] !== '[') return undefined
  try {
    return JSON.parse(trimmed)
  } catch {
    return undefined // a truncated or malformed error body: the status alone is still reported
  }
}

function identifiersOf(record: Record<string, unknown>): string[] {
  return CODE_KEYS.flatMap(key => {
    const value = record[key]
    return typeof value === 'string' && value
      ? [value]
      : typeof value === 'number' && Number.isInteger(value)
        ? [String(value)]
        : []
  })
}

export function providerWords(body: unknown): { codes: string[]; message: string | null } {
  const error = errorObject(body)
  if (error === null) return { codes: [], message: null }
  const nested = Object.values(error).filter(isRecord)
  const codes = [...new Set([...identifiersOf(error), ...nested.flatMap(identifiersOf)])]
  const message = MESSAGE_KEYS.map(key => error[key]).find(
    (value): value is string => typeof value === 'string' && value.length > 0,
  )
  return { codes, message: message ?? null }
}

/** The app's or provider's words with every one of `secrets` redacted. */
export function withoutSecrets(text: string, secrets: readonly string[]): string {
  return secrets
    .filter(secret => secret.length > 0)
    .reduce((out, secret) => out.replaceAll(secret, '[redacted]'), text)
}

/**
 * The HTTP error answers (status >= 400) to requests that carried a typed sign-in value, in wire order. `responderOf`
 * names the app or identity-provider owner of a request origin, or null for any other origin (never reported).
 */
export function signInErrorResponses(input: {
  readonly exchanges: readonly CapturedExchange[]
  readonly typed: readonly string[]
  readonly responderOf: (origin: string) => SignInResponder | null
  readonly secrets: readonly string[]
}): SignInErrorResponse[] {
  const typed = new Set(input.typed.filter(value => value.length > 0))
  const redact = (text: string): string => withoutSecrets(text, input.secrets)
  const out: SignInErrorResponse[] = []
  for (const exchange of input.exchanges) {
    if (exchange.status === undefined || exchange.status < 400) continue
    if (!URL.canParse(exchange.url)) continue
    const responder = input.responderOf(new URL(exchange.url).origin)
    if (responder === null) continue
    if (!requestBodySlots(exchange).some(([, value]) => typed.has(value))) continue
    const words = providerWords(parseJson(exchange.responseBody))
    out.push({
      responder,
      method: exchange.method,
      url: sanitizedOriginPath(exchange.url),
      status: exchange.status,
      codes: words.codes.map(redact),
      message: words.message === null ? null : redact(words.message),
    })
  }
  return out
}
