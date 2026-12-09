/**
 * Typed provider failure errors plus the HTTP/body helpers that build them (quota bodies,
 * Retry-After parsing, local request-mutation 400 diagnostics). Classification lives in `provider.ts`.
 */
import type { ProviderFailureKind, UsageCallback, UsageEvent } from '../../core/ports/llm-judge.ts'
import type { NamedSecret } from '../../redact.ts'
import { failureKindPolicy, type FailureStatusRule } from './failure-policy.ts'
import { redactProviderText } from './provider-stream.ts'

export interface ProviderFailureOptions {
  kind: ProviderFailureKind
  status?: number
  retryAfterMs?: number
  emitted?: boolean
  retryable?: boolean
  hard?: boolean
  profileId?: string
  cause?: unknown
}

export class ProviderFailureError extends Error {
  readonly kind: ProviderFailureKind
  readonly status?: number
  readonly retryAfterMs?: number
  readonly emitted: boolean
  readonly retryable: boolean
  readonly hard: boolean
  readonly profileId?: string

  constructor(message: string, opts: ProviderFailureOptions) {
    super(message, opts.cause !== undefined ? { cause: opts.cause } : undefined)
    this.name = 'ProviderFailureError'
    this.kind = opts.kind
    this.status = opts.status
    this.retryAfterMs = opts.retryAfterMs
    this.emitted = Boolean(opts.emitted)
    this.hard = opts.hard ?? failureKindPolicy(opts.kind).hard
    this.retryable = opts.retryable ?? failureKindPolicy(opts.kind).retryable
    this.profileId = opts.profileId
  }
}

export class QuotaExhaustedError extends ProviderFailureError {
  override readonly status = 402
  constructor(
    message: string,
    opts: Omit<ProviderFailureOptions, 'kind' | 'status' | 'hard' | 'retryable'> = {},
  ) {
    super(message, { ...opts, kind: 'quota', status: 402, hard: true, retryable: false })
    this.name = 'QuotaExhaustedError'
  }
}

export class BudgetExceededError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'BudgetExceededError'
  }
}

export class ProviderRequestMutationError extends Error {
  readonly status = 400
  constructor(message: string) {
    super(message)
    this.name = 'ProviderRequestMutationError'
  }
}

const LOCAL_MUTATION_400_PLACEHOLDER_RE = /\[persona:[^\]]+\]|\[redacted(?::[^\]]+)?\]/

const LOCAL_MUTATION_400_SCHEMA_RE =
  /(?:invalid_value|invalid_request_error|invalid enum|expected one of|must be one of|unknown (?:role|type|variant|field)|unrecognized|not valid json|\brole\b|\btool_choice\b|\breasoning(?:\.(?:effort|summary))?\b|\binput_text\b|\boutput_text\b)/i

export function extractConciseProviderErrorDetail(
  errText: string,
  key: string,
  secrets: readonly NamedSecret[],
): string {
  let detail = ''
  if (errText) {
    try {
      const parsed = JSON.parse(errText) as {
        error?: { message?: unknown } | string
        message?: unknown
      }
      if (parsed && typeof parsed === 'object') {
        if (
          parsed.error &&
          typeof parsed.error === 'object' &&
          typeof parsed.error.message === 'string'
        ) {
          detail = parsed.error.message
        } else if (typeof parsed.error === 'string') {
          detail = parsed.error
        } else if (typeof parsed.message === 'string') {
          detail = parsed.message
        }
      }
    } catch {
      detail = errText
    }
  }
  const normalized = detail.replace(/\s+/g, ' ').trim()
  if (!normalized) return ''
  return redactProviderText(normalized, key, secrets).slice(0, 200)
}

export function diagnoseLocalMutation400(
  errText: string,
  locallyMutated: boolean,
  key: string,
  secrets: readonly NamedSecret[],
): string | null {
  if (!errText) return null
  const echoesPlaceholder = LOCAL_MUTATION_400_PLACEHOLDER_RE.test(errText)
  const schemaFailureAfterMutation = locallyMutated && LOCAL_MUTATION_400_SCHEMA_RE.test(errText)
  if (!echoesPlaceholder && !schemaFailureAfterMutation) return null
  const detail = extractConciseProviderErrorDetail(errText, key, secrets)
  return detail
    ? `Local provider request mutation caused HTTP 400: ${detail}`
    : 'Local provider request mutation caused HTTP 400 (provider rejected locally modified request payload).'
}

export function isQuotaBody(body: string): boolean {
  const lower = body.toLowerCase()
  if (
    /(?:requests? per minute|tokens? per minute|rpm|tpm|rate.?limit.*retry)/i.test(lower) &&
    !/(?:insufficient|quota|credit|balance|billing|spend.?limit|exceeded your current quota)/i.test(
      lower,
    )
  ) {
    return false
  }
  return /(?:insufficient[_\s]?(?:credits?|quota|balance|funds)|exceeded your current quota|billing|spend.?limit|credit.?limit|out of credits)/i.test(
    lower,
  )
}

/** JSON body or `undefined` when the body is not JSON (only `SyntaxError` is absorbed). */
function parseJsonBody(body: string): unknown {
  try {
    return JSON.parse(body)
  } catch (error) {
    if (error instanceof SyntaxError) return undefined
    throw error
  }
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined
}

/**
 * Machine-readable error tokens (`error.code`, `error.type`, top-level `code`/`type`) of a provider
 * error body; free-form `message` prose is never included. Top-level `type: "error"` is only the
 * Anthropic envelope discriminator, so it carries no classification signal.
 */
function structuredErrorTokens(body: string): string[] {
  return structuredRecordTokens(asRecord(parseJsonBody(body)))
}

function structuredRecordTokens(parsed: Record<string, unknown> | undefined): string[] {
  if (!parsed) return []
  const nested = asRecord(parsed.error)
  const candidates = [
    nested?.code,
    nested?.type,
    parsed.code,
    parsed.type === 'error' ? undefined : parsed.type,
  ]
  const tokens: string[] = []
  for (const value of candidates) {
    if (typeof value === 'string' && value.trim()) tokens.push(value.trim())
    else if (typeof value === 'number' && Number.isFinite(value)) tokens.push(String(value))
  }
  return tokens
}

/**
 * Quota (hard-open 402) vs rate-limit decision for an HTTP 429 body. Structured code/type fields win:
 * numeric `402` is quota, otherwise only the joined non-numeric tokens are scanned (numeric `429`
 * alone is a rate limit). The legacy whole-body scan runs only when no structured field exists.
 */
export function isQuotaResponseBody(body: string): boolean {
  const tokens = structuredErrorTokens(body)
  if (tokens.length === 0) return isQuotaBody(body)
  if (tokens.includes('402')) return true
  const named = tokens.filter(token => !/^\d+$/.test(token))
  return named.length > 0 && isQuotaBody(named.join(' '))
}

/**
 * Provider wire error codes (OpenAI-compatible `error.code` / `error.type`, Anthropic `error.type`) -> the HTTP status
 * they stand for, so a streamed error frame (no HTTP status of its own) classifies through the same status rules.
 */
const WIRE_ERROR_CODE_STATUS: ReadonlyMap<string, number> = new Map([
  ['rate_limit_exceeded', 429],
  ['rate_limit_error', 429],
  ['insufficient_quota', 402],
  ['billing_error', 402],
  ['invalid_api_key', 401],
  ['authentication_error', 401],
  ['permission_error', 403],
  ['not_found_error', 404],
  ['model_not_found', 404],
  ['context_length_exceeded', 400],
  ['server_error', 500],
  ['api_error', 500],
  ['overloaded_error', 529],
])

/** HTTP status a set of structured error tokens denotes: a numeric 4xx/5xx code wins, then the wire-code table. */
function wireStatusOf(tokens: readonly string[]): number | undefined {
  for (const token of tokens) {
    const numeric = /^\d+$/.test(token) ? Number(token) : NaN
    if (numeric >= 400 && numeric <= 599) return numeric
  }
  for (const token of tokens) {
    const status = WIRE_ERROR_CODE_STATUS.get(token)
    if (status !== undefined) return status
  }
  return undefined
}

/**
 * Status + structured body of a streamed provider error frame (`error` / `response.failed`), read from its
 * machine-readable `code` / `type` fields only (never `message` prose); `{}` when the frame carries none.
 */
export function structuredFrameFailure(frame: Record<string, unknown>): {
  status?: number
  body?: string
} {
  const response = asRecord(frame.response)
  const holder = response && asRecord(response.error) ? response : frame
  const status = wireStatusOf(structuredRecordTokens(holder))
  return status === undefined ? {} : { status, body: JSON.stringify(holder) }
}

/** Delivers one usage record; an observer throw is reported (error name only) and never breaks the stream. */
export function notifyUsageObserver(onUsage: UsageCallback | undefined, event: UsageEvent): void {
  if (!onUsage) return
  try {
    onUsage(event)
  } catch (error) {
    console.warn(
      `[provider] usage observer threw; record dropped: ${error instanceof Error ? error.name : typeof error}`,
    )
  }
}

export function parseRetryAfterMs(
  headerValue: string | null | undefined,
  nowMs = Date.now(),
): number | undefined {
  if (!headerValue) return undefined
  const trimmed = headerValue.trim()
  if (!trimmed) return undefined
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const seconds = Number(trimmed)
    return Number.isFinite(seconds) && seconds >= 0 ? Math.round(seconds * 1000) : undefined
  }
  const timestamp = Date.parse(trimmed)
  if (!Number.isFinite(timestamp)) return undefined
  return Math.max(0, timestamp - nowMs)
}

export type FailureContext = {
  emitted: boolean
  profileId?: string
  cause?: Error
  retryAfterMs?: number
}

/** Typed failure for an HTTP status rule from `FAILURE_POLICY` (quota always surfaces as `QuotaExhaustedError`). */
export function failureFromStatusRule(
  rule: FailureStatusRule,
  status: number,
  msg: string,
  ctx: FailureContext,
): ProviderFailureError {
  const message = msg || (rule.message ?? `The model provider returned HTTP ${status}.`)
  if (rule.kind === 'quota')
    return new QuotaExhaustedError(message, {
      emitted: ctx.emitted,
      profileId: ctx.profileId,
      cause: ctx.cause,
    })
  return new ProviderFailureError(message, {
    kind: rule.kind,
    status,
    retryAfterMs: rule.carriesRetryAfter ? ctx.retryAfterMs : undefined,
    emitted: ctx.emitted,
    retryable: rule.retryable,
    hard: rule.hard,
    profileId: ctx.profileId,
    cause: ctx.cause,
  })
}

/** Typed failure for a kind with its `FAILURE_POLICY` default retryability/hardness. */
export function failureFromKind(
  kind: ProviderFailureKind,
  msg: string,
  ctx: FailureContext,
  extra: { status?: number; retryAfterMs?: number } = {},
): ProviderFailureError {
  const { retryable, hard } = failureKindPolicy(kind)
  return new ProviderFailureError(msg, {
    kind,
    status: extra.status,
    retryAfterMs: extra.retryAfterMs,
    emitted: ctx.emitted,
    retryable,
    hard,
    profileId: ctx.profileId,
    cause: ctx.cause,
  })
}

export function withProviderFailureContext(
  failure: ProviderFailureError,
  opts: { emitted?: boolean; profileId?: string },
): ProviderFailureError {
  const nextEmitted = opts.emitted ?? failure.emitted
  const nextProfileId = opts.profileId ?? failure.profileId
  if (nextEmitted === failure.emitted && nextProfileId === failure.profileId) return failure
  if (failure instanceof QuotaExhaustedError || failure.kind === 'quota') {
    return new QuotaExhaustedError(failure.message, {
      retryAfterMs: failure.retryAfterMs,
      emitted: nextEmitted,
      profileId: nextProfileId,
      cause: failure.cause,
    })
  }
  return new ProviderFailureError(failure.message, {
    kind: failure.kind,
    status: failure.status,
    retryAfterMs: failure.retryAfterMs,
    emitted: nextEmitted,
    retryable: failure.retryable,
    hard: failure.hard,
    profileId: nextProfileId,
    cause: failure.cause,
  })
}
