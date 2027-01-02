/**
 * Typed provider failure errors plus the HTTP/body helpers that build them (quota bodies,
 * Retry-After parsing, local request-mutation 400 diagnostics). Classification lives in
 * `provider-failure-classifier.ts`.
 */
import type { ProviderFailureKind, UsageCallback, UsageEvent } from '../../core/ports/llm-judge.ts'
import type { LlmCallOverBudget } from '../../core/ports/llm-spend.ts'
import type { NamedSecret } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import {
  FAILURE_POLICY,
  failureKindPolicy,
  resolveStatusFailureRule,
  type FailureStatusRule,
} from './failure-policy.ts'
import { redactProviderText } from './provider-stream.ts'

/** Which streamed error frame a failure was read from; every field is absent for a failure that no frame reported. */
export interface ErrorFrameProvenance {
  /** The provider sent a parsed `error` / `response.failed` frame, unlike a refused, dropped or stalled stream. */
  readonly fromErrorFrame?: boolean
  /** The frame's error `code` as sent; a JSON number is kept as its decimal text (`429` -> `'429'`). */
  readonly providerErrorCode?: string
  /** The frame's error `type` as sent, else the frame's own `type`. */
  readonly providerErrorType?: string
  /** The HTTP status the frame's codes stand for, kept even when no status rule types it (a bare 400). */
  readonly providerErrorStatus?: number
}

const errorFrameProvenanceOf = (source: ErrorFrameProvenance): ErrorFrameProvenance => ({
  fromErrorFrame: source.fromErrorFrame,
  providerErrorCode: source.providerErrorCode,
  providerErrorType: source.providerErrorType,
  providerErrorStatus: source.providerErrorStatus,
})

export interface ProviderFailureOptions extends ErrorFrameProvenance {
  kind: ProviderFailureKind
  status?: number
  retryAfterMs?: number
  emitted?: boolean
  retryable?: boolean
  hard?: boolean
  profileId?: string
  cause?: unknown
}

/** `error` and its `cause` chain, outermost first (cycle-safe). */
function* causeChain(error: unknown): Generator<Error, void> {
  const seen = new Set<unknown>()
  for (let node = error; node instanceof Error && !seen.has(node); node = node.cause) {
    seen.add(node)
    yield node
  }
}

/** The innermost `code` on a cause chain: the socket error under undici's opaque `TypeError: fetch failed`. */
function innermostCauseCode(cause: unknown): string | undefined {
  let innermost: string | undefined
  for (const node of causeChain(cause)) innermost = stringField(node, 'code') ?? innermost
  return innermost
}

export class ProviderFailureError extends Error {
  readonly kind: ProviderFailureKind
  readonly status?: number
  readonly retryAfterMs?: number
  readonly emitted: boolean
  readonly retryable: boolean
  readonly hard: boolean
  readonly profileId?: string
  readonly fromErrorFrame?: boolean
  readonly providerErrorCode?: string
  readonly providerErrorType?: string
  readonly providerErrorStatus?: number
  /** The innermost error `code` under `cause` (`ECONNRESET`, `UND_ERR_SOCKET`); absent when no cause carries one. */
  readonly errorCauseCode?: string

  constructor(message: string, opts: ProviderFailureOptions) {
    super(message, opts.cause !== undefined ? { cause: opts.cause } : undefined)
    // An empty account keeps the name it has in run reports.
    this.name = opts.kind === 'quota' ? 'QuotaExhaustedError' : 'ProviderFailureError'
    this.kind = opts.kind
    this.status = opts.status
    this.retryAfterMs = opts.retryAfterMs
    this.emitted = Boolean(opts.emitted)
    this.hard = opts.hard ?? failureKindPolicy(opts.kind).hard
    this.retryable = opts.retryable ?? failureKindPolicy(opts.kind).retryable
    this.profileId = opts.profileId
    this.fromErrorFrame = opts.fromErrorFrame
    this.providerErrorCode = opts.providerErrorCode
    this.providerErrorType = opts.providerErrorType
    this.providerErrorStatus = opts.providerErrorStatus
    this.errorCauseCode = innermostCauseCode(opts.cause)
  }
}

export class BudgetExceededError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'BudgetExceededError'
  }
}

/** `LlmCallOverBudget`, thrown where a model call is made through a signature that throws. */
export class LlmCallOverBudgetError extends BudgetExceededError {}

/** Why a model call got no answer. A reply that broke off midway is no such failure: it ends as an error result. */
export type ModelCallFailure =
  /** A provider, the connection, or the request's size; its `kind` says whether the same call may work again. */
  | { readonly kind: 'provider_failed'; readonly failure: ProviderFailureError }
  /** The money of the run does not pay for it. */
  | LlmCallOverBudget
  /** The operation may make no further call (`maxCalls`). */
  | { readonly kind: 'call_limit' }

/** What a signature that throws throws for `failure`. */
export function modelCallErrorOf(failure: ModelCallFailure): Error {
  switch (failure.kind) {
    case 'provider_failed':
      return failure.failure
    case 'over_budget':
      return new LlmCallOverBudgetError(failure.message)
    case 'call_limit':
      return new BudgetExceededError('The model call budget for this operation was reached.')
    default:
      return assertNever(failure, 'ModelCallFailure')
  }
}

const LOCAL_MUTATION_400_PLACEHOLDER_RE = /\[persona:[^\]]+\]|\[redacted(?::[^\]]+)?\]/

/**
 * Canonical messages Kovo itself mints for typed stream failures. They cross `pi-ai`'s string-flattening boundary
 * (`stopReason: 'error'` + `errorMessage`), so a flattened message is decoded by exact identity, never by prose search.
 */
export const KOVO_PROVIDER_FAILURE_MESSAGES = Object.freeze({
  firstEventTimeout: 'The model provider timed out before returning the first event.',
  idleTimeout: 'The model stream timed out while waiting for data.',
  streamDropped: 'The model stream dropped before completion.',
  notStreaming: 'The provider did not return a streaming response.',
  streamFailed: 'The model stream failed before completion.',
  requestSizeLimit: 'The model request exceeded Kovo’s size limit.',
})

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
        detail?: unknown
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
        } else if (typeof parsed.detail === 'string') {
          detail = parsed.detail
        }
      }
    } catch {
      detail = errText
    }
  }
  const normalized = detail.replace(/\s+/g, ' ').trim()
  if (!normalized) return ''
  return redactProviderText(normalized, key, secrets)
}

export function diagnoseLocalMutation400(
  errText: string,
  locallyMutated: boolean,
  key: string,
  secrets: readonly NamedSecret[],
): string | null {
  if (!errText) return null
  const echoesPlaceholder = LOCAL_MUTATION_400_PLACEHOLDER_RE.test(errText)
  const schemaFailureAfterMutation = locallyMutated && isRequestSchemaRejection(errText)
  if (!echoesPlaceholder && !schemaFailureAfterMutation) return null
  const detail = extractConciseProviderErrorDetail(errText, key, secrets)
  return detail
    ? `Local provider request mutation caused HTTP 400: ${detail}`
    : 'Local provider request mutation caused HTTP 400 (provider rejected locally modified request payload).'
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
 * Quota (hard-open 402) vs rate-limit decision for an HTTP 429 body, read only from its structured `code` / `type`
 * fields (numeric `402` or a wire code that stands for 402). Prose `message` text never decides it.
 */
export function isQuotaResponseBody(body: string): boolean {
  return wireStatusOf(structuredErrorTokens(body)) === 402
}

/**
 * HTTP 400 request-schema rejection, from structured fields only: the OpenAI-compatible `error.param` pointer or a
 * schema wire code (`invalid_request_error` is Anthropic's 400 type; `invalid_value` OpenAI's enum rejection).
 */
function isRequestSchemaRejection(body: string): boolean {
  const parsed = asRecord(parseJsonBody(body))
  const nested = asRecord(parsed?.error)
  if (typeof nested?.param === 'string' && nested.param) return true
  return structuredRecordTokens(parsed).some(isRequestSchemaWireCode)
}
type RequestSchemaWireCode = 'invalid_request_error' | 'invalid_value'
const REQUEST_SCHEMA_WIRE_CODES: Readonly<Record<RequestSchemaWireCode, true>> = {
  invalid_request_error: true,
  invalid_value: true,
}
const isRequestSchemaWireCode = (token: string): token is RequestSchemaWireCode =>
  Object.hasOwn(REQUEST_SCHEMA_WIRE_CODES, token)

/**
 * Provider wire error codes (OpenAI-compatible `error.code` / `error.type`, Anthropic `error.type`) -> the HTTP status
 * they stand for, so a streamed error frame (no HTTP status of its own) classifies through the same status rules.
 */
const WIRE_ERROR_CODE_STATUS: ReadonlyMap<string, number> = new Map([
  ['rate_limit_exceeded', 429],
  ['rate_limit_error', 429],
  ['too_many_requests', 429],
  ['insufficient_quota', 402],
  ['insufficient_credits', 402],
  ['billing_error', 402],
  ['invalid_api_key', 401],
  ['authentication_error', 401],
  ['permission_error', 403],
  ['not_found_error', 404],
  ['model_not_found', 404],
  ['context_length_exceeded', 400],
  ['bad_request', 400],
  ['request_too_large', 413],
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
 * What a streamed provider error frame (`error` / `response.failed` / a Chat Completions top-level `error`) says, read
 * from its machine-readable `code` / `type` fields; the `message` prose never decides the arm.
 */
type FrameFailure =
  /** The fields stand for an HTTP status; `body` is the structured error the status rules read. */
  | {
      readonly kind: 'status'
      readonly message: string
      readonly status: number
      readonly body: string
    }
  /** The provider refused the request's shape: sending the same request again is refused again. */
  | {
      readonly kind: 'request_rejected'
      readonly message: string
      readonly code: RequestSchemaWireCode
    }
  /** No known code. */
  | { readonly kind: 'unmapped'; readonly message: string }

/** The record carrying a frame's error: `response` of a `response.failed`, else the frame itself. */
function frameErrorHolder(frame: Record<string, unknown>): Record<string, unknown> {
  const response = asRecord(frame.response)
  return response && asRecord(response.error) ? response : frame
}

function frameProvenance(frame: Record<string, unknown>): ErrorFrameProvenance {
  const holder = frameErrorHolder(frame)
  const error = asRecord(holder.error) ?? {}
  return {
    fromErrorFrame: true,
    providerErrorCode: errorCodeField(error) ?? errorCodeField(frame),
    providerErrorType: stringField(error, 'type') ?? stringField(frame, 'type'),
    providerErrorStatus: wireStatusOf(structuredRecordTokens(holder)),
  }
}

function structuredFrameFailure(frame: Record<string, unknown>): FrameFailure {
  const holder = frameErrorHolder(frame)
  const text = asRecord(holder.error)?.message
  const message = typeof text === 'string' ? text : KOVO_PROVIDER_FAILURE_MESSAGES.streamFailed
  const tokens = structuredRecordTokens(holder)
  const status = wireStatusOf(tokens)
  const code = tokens.find(isRequestSchemaWireCode)
  // A bare 400 next to a schema code adds nothing to it; an overflow code still types the 400 as `context_overflow`.
  const rejected = status === undefined || (status === 400 && !tokens.some(isContextOverflowCode))
  if (code !== undefined && rejected) return { kind: 'request_rejected', message, code }
  if (status === undefined) return { kind: 'unmapped', message }
  return { kind: 'status', message, status, body: JSON.stringify(holder) }
}

/** Typed failure of a streamed provider error frame; one no rule types is a retryable `stream_drop`. */
export function failureFromFrame(
  frame: Record<string, unknown>,
  attemptCtx: FailureContext,
): ProviderFailureError {
  const ctx: FailureContext = { ...attemptCtx, ...frameProvenance(frame) }
  const failure = structuredFrameFailure(frame)
  const { message } = failure
  switch (failure.kind) {
    case 'status':
      return (
        failureFromHttpStatus(failure.status, failure.body, message.trim(), ctx) ??
        failureFromKind('stream_drop', message, ctx)
      )
    case 'request_rejected':
      return failureFromKind(
        'request_rejected',
        `The model provider rejected the request (${failure.code}): ${message}`,
        ctx,
      )
    case 'unmapped':
      return (
        classifyUntypedProviderError(message, message.trim(), ctx) ??
        failureFromKind('stream_drop', message, ctx)
      )
    default:
      return assertNever(failure, 'Unknown provider frame failure')
  }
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

export type FailureContext = ErrorFrameProvenance & {
  emitted: boolean
  profileId?: string
  cause?: Error
  retryAfterMs?: number
}

/** Typed failure for an HTTP status rule from `FAILURE_POLICY` (quota is always 402). */
export function failureFromStatusRule(
  rule: FailureStatusRule,
  status: number,
  msg: string,
  ctx: FailureContext,
): ProviderFailureError {
  const message = msg || (rule.message ?? `The model provider returned HTTP ${status}.`)
  return new ProviderFailureError(message, {
    ...errorFrameProvenanceOf(ctx),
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
    ...errorFrameProvenanceOf(ctx),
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
  return new ProviderFailureError(failure.message, {
    ...errorFrameProvenanceOf(failure),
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

/**
 * Wire codes that make an HTTP 400/413 a prompt-size rejection. HTTP status alone is ambiguous here (400 is also every
 * schema rejection), so this is the one documented vendor enum: OpenAI-compatible `context_length_exceeded` and
 * Anthropic `request_too_large`. A provider that reports overflow only in `message` prose stays an untyped 400.
 */
const CONTEXT_OVERFLOW_WIRE_CODES: Readonly<
  Record<'context_length_exceeded' | 'request_too_large', true>
> = {
  context_length_exceeded: true,
  request_too_large: true,
}
const isContextOverflowCode = (token: string): boolean =>
  Object.hasOwn(CONTEXT_OVERFLOW_WIRE_CODES, token)

/** Typed failure for an upstream HTTP status (+ optional structured error body), or `null` for an untyped status. */
export function failureFromHttpStatus(
  status: number,
  body: string | undefined,
  msg: string,
  ctx: FailureContext,
): ProviderFailureError | null {
  // A failure on a 2xx exchange happened after the status line (in-stream error frame, truncated or unparseable
  // stream): it is a typed `stream_drop`, never an untyped `http_2xx`.
  if (status >= 200 && status < 300) {
    const message = msg || KOVO_PROVIDER_FAILURE_MESSAGES.streamFailed
    return failureFromKind('stream_drop', message, ctx, { status })
  }
  const effectiveStatus = status === 429 && body && isQuotaResponseBody(body) ? 402 : status
  const overflow =
    (effectiveStatus === 400 || effectiveStatus === 413) &&
    (effectiveStatus === 413 || structuredErrorTokens(body ?? '').some(isContextOverflowCode))
  if (overflow) {
    const message = msg || 'The model provider rejected the request due to context length.'
    return failureFromKind('context_overflow', message, ctx, { status: effectiveStatus })
  }
  const rule = resolveStatusFailureRule(effectiveStatus)
  return rule ? failureFromStatusRule(rule, effectiveStatus, msg, ctx) : null
}

/**
 * Node/undici transport error codes -> failure kind. `UND_ERR_*` is undici's own namespace (HTTP client only), so it is
 * trusted wherever it appears; bare errno codes count only as the `cause` of a WHATWG `fetch` `TypeError` envelope,
 * so a local socket/pipe error (container, sandbox, child process) is never mistaken for a provider failure.
 */
const UNDICI_CODE_KIND: ReadonlyMap<string, ProviderFailureKind> = new Map([
  ['UND_ERR_CONNECT_TIMEOUT', 'stall'],
  ['UND_ERR_HEADERS_TIMEOUT', 'stall'],
  ['UND_ERR_BODY_TIMEOUT', 'stall'],
  ['UND_ERR_SOCKET', 'stream_drop'],
  ['UND_ERR_CLOSED', 'stream_drop'],
])
const FETCH_CAUSE_ERRNO_KIND: ReadonlyMap<string, ProviderFailureKind> = new Map([
  ['ECONNRESET', 'stream_drop'],
  ['EPIPE', 'stream_drop'],
  ['ECONNABORTED', 'stream_drop'],
  ['ERR_STREAM_PREMATURE_CLOSE', 'stream_drop'],
  ['ETIMEDOUT', 'server'],
  ['ECONNREFUSED', 'server'],
  ['ENOTFOUND', 'server'],
  ['EAI_AGAIN', 'server'],
  ['EHOSTUNREACH', 'server'],
  ['ENETUNREACH', 'server'],
])

/** The fixed message of a DOM `TimeoutError` raised by `AbortSignal.timeout` once flattened to text by `pi-ai`. */
const DOM_TIMEOUT_MESSAGE = 'The operation was aborted due to timeout'

/** Kovo-minted canonical message -> kind (exact identity; see `KOVO_PROVIDER_FAILURE_MESSAGES`). */
const KOVO_MESSAGE_KIND: ReadonlyMap<string, ProviderFailureKind> = new Map([
  [KOVO_PROVIDER_FAILURE_MESSAGES.firstEventTimeout, 'stall'],
  [KOVO_PROVIDER_FAILURE_MESSAGES.idleTimeout, 'stall'],
  [KOVO_PROVIDER_FAILURE_MESSAGES.streamDropped, 'stream_drop'],
  [KOVO_PROVIDER_FAILURE_MESSAGES.notStreaming, 'stream_drop'],
  [KOVO_PROVIDER_FAILURE_MESSAGES.streamFailed, 'stream_drop'],
  [KOVO_PROVIDER_FAILURE_MESSAGES.requestSizeLimit, 'request_size_limit'],
])

/** Kovo-minted HTTP failure message -> status: every fixed `FAILURE_POLICY` rule message (first listed status). */
const KOVO_STATUS_MESSAGE: ReadonlyMap<string, number> = new Map(
  FAILURE_POLICY.statuses.flatMap(rule =>
    rule.message && rule.statuses?.[0] !== undefined
      ? [[rule.message, rule.statuses[0]] as const]
      : [],
  ),
)

/**
 * Status carried by a flattened HTTP failure message, in the fixed `pi-ai` `formatProviderError` envelope
 * (`"<prefix> (<status>): <body>"` or `"<status>: <body>"`) or Kovo's own `"... returned HTTP <status>[.:]"` template.
 * Only these wire formats are parsed; the trailing body is read for structured `code` / `type` fields, never prose.
 */
const PI_AI_STATUS_ENVELOPE = /^(?:[^\n()]{1,120} \(([45]\d\d)\)|([45]\d\d)): /
const KOVO_HTTP_STATUS_TEMPLATE = /^The model provider returned HTTP ([45]\d\d)(?:\.|: )/

function numericField(record: object, key: string): number | undefined {
  const value: unknown = Reflect.get(record, key)
  return typeof value === 'number' && Number.isInteger(value) && value >= 400 && value <= 599
    ? value
    : undefined
}

function stringField(record: object, key: string): string | undefined {
  const value: unknown = Reflect.get(record, key)
  return typeof value === 'string' && value ? value : undefined
}

/** A provider error record's `code`: some providers send the HTTP status as a JSON number instead of a string. */
function errorCodeField(record: object): string | undefined {
  const value: unknown = Reflect.get(record, 'code')
  return typeof value === 'number' && Number.isFinite(value)
    ? String(value)
    : stringField(record, 'code')
}

function transportKind(error: Error): ProviderFailureKind | undefined {
  for (const node of causeChain(error)) {
    const code = stringField(node, 'code')
    const undici = code ? UNDICI_CODE_KIND.get(code) : undefined
    if (undici) return undici
  }
  if (!(error instanceof TypeError) || !(error.cause instanceof Error)) return undefined
  const causeCode = stringField(error.cause, 'code')
  return (causeCode && FETCH_CAUSE_ERRNO_KIND.get(causeCode)) || 'server'
}

/** Status (+ structured body) of a flattened message string: `pi-ai` envelope, Kovo template, or Kovo rule message. */
function messageStatus(msg: string): { status: number; body?: string } | undefined {
  const envelope = PI_AI_STATUS_ENVELOPE.exec(msg)
  const body = envelope ? msg.slice(envelope[0].length).trim() : msg
  const templated = KOVO_HTTP_STATUS_TEMPLATE.exec(body)
  const ruleStatus = KOVO_STATUS_MESSAGE.get(body)
  if (envelope) return { status: Number(envelope[1] ?? envelope[2]), body }
  if (templated) return { status: Number(templated[1]) }
  return ruleStatus === undefined ? undefined : { status: ruleStatus }
}

/**
 * Classifies an error that is not already a typed `ProviderFailureError`, from structured signals only:
 * 1. an SDK error's numeric `status` / `statusCode` (+ its structured `error` body),
 * 2. a provider wire `code` / `type` on the error object (`WIRE_ERROR_CODE_STATUS`),
 * 3. a DOM `TimeoutError` (stall) / `AbortError` (never a provider failure) name,
 * 4. a Node/undici transport `code` (`UNDICI_CODE_KIND` / `FETCH_CAUSE_ERRNO_KIND`),
 * 5. a flattened string: the `pi-ai` `(<status>): <body>` envelope, Kovo's HTTP template, or an exact Kovo-minted message.
 * Anything else is `null` (not a provider failure); free-form message prose is never searched.
 */
export function classifyUntypedProviderError(
  error: unknown,
  msg: string,
  ctx: FailureContext,
): ProviderFailureError | null {
  if (error instanceof Error) {
    const record: Record<string, unknown> = {
      code: Reflect.get(error, 'code'),
      type: Reflect.get(error, 'type'),
      error: Reflect.get(error, 'error'),
    }
    const status = numericField(error, 'status') ?? numericField(error, 'statusCode')
    const body = asRecord(record.error) ? JSON.stringify({ error: record.error }) : undefined
    if (status !== undefined) return failureFromHttpStatus(status, body, msg, ctx)
    const wireStatus = wireStatusOf(structuredRecordTokens(record))
    if (wireStatus !== undefined)
      return failureFromHttpStatus(wireStatus, JSON.stringify(record), msg, ctx)
    if (error.name === 'TimeoutError') return failureFromKind('stall', msg, ctx)
    if (error.name === 'AbortError') return null
    const kind = transportKind(error)
    if (kind) return failureFromKind(kind, msg, ctx)
  }
  if (!msg) return null
  const kind = KOVO_MESSAGE_KIND.get(msg) ?? (msg === DOM_TIMEOUT_MESSAGE ? 'stall' : undefined)
  if (kind) return failureFromKind(kind, msg, ctx)
  const flattened = messageStatus(msg)
  return flattened ? failureFromHttpStatus(flattened.status, flattened.body, msg, ctx) : null
}
