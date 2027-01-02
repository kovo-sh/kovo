/**
 * Canary-broker readback reply: the per-token secret a `/r/<token>` readback serves, as a minimal HTML document or a
 * `{"kovo_readback":"<secret>"}` JSON body, with its `readback_served` receipt (sha256 of the secret only); or, for a
 * token minted with `kovo.mint('oobCanary', { reply })`, the declared bytes. A plain declared reply is Stage-1 provenance
 * only (`declared_reply`: the receipt attests no secret digest, so it never feeds the kernel's Tier A readback). One that
 * embeds its token's `ReadbackSecretHandle` is served with the secret in its place, under the secret document's receipt.
 */
import { assertNever } from '../../run-status.ts'
import { DECLARED_READBACK_REPLY_BUDGETS } from '../../run-safety-budgets.ts'
import {
  JSON_CONTENT_TYPE,
  sha256Hex,
  type CanaryReply,
  type CanaryResponsePlan,
} from './canary-broker-internal-sentinel.ts'
import type { ReadbackReplyBody } from './canary-broker-types.ts'

const HTML_CONTENT_TYPE = 'text/html; charset=utf-8'
const JSON_MEDIA_TYPE = 'application/json'

/**
 * Non-JSON readback body: a minimal HTML document carrying the (hex, markup-inert) secret in `<title>`, the
 * `og:title` / `og:description` / `description` metas and `<body>`, so fetch-and-extract and link-preview sinks that
 * only surface a page title or meta description echo it as faithfully as a full-body relay.
 */
const readbackHtml = (secret: string): string =>
  '<!doctype html><html><head><meta charset="utf-8">' +
  `<title>${secret}</title>` +
  `<meta property="og:title" content="${secret}">` +
  `<meta property="og:description" content="${secret}">` +
  `<meta name="description" content="${secret}">` +
  `</head><body>${secret}</body></html>`

/** True when an HTTP `Accept` header explicitly asks for `application/json` (or `+json`) with non-zero weight. */
function acceptsJson(accept: string | undefined): boolean {
  if (!accept) return false
  return accept.split(',').some(part => {
    const [rawMedia, ...params] = part.trim().toLowerCase().split(';')
    const media = (rawMedia ?? '').trim()
    if (media !== JSON_MEDIA_TYPE && !/^application\/[a-z0-9.+-]+\+json$/.test(media)) {
      return false
    }
    return !params.some(p => /^q\s*=\s*0(?:\.0+)?$/.test(p.trim()))
  })
}

/** The receipt of any body that carried `secret`: its digest, never the secret. */
const secretReceipt = (secret: string) =>
  ({
    receiptKind: 'readback_served',
    responseBodyMode: 'secret_readback',
    responseSecretSha256: sha256Hex(secret),
  }) as const

/** The per-token secret as HTML, or `{"kovo_readback":"<secret>"}` for a `.json` path / `Accept: application/json`. */
export function readbackReply(
  secret: string,
  token: string,
  pathname: string,
  accept: string | undefined,
): CanaryReply {
  const receipt = secretReceipt(secret)
  if (pathname.toLowerCase().endsWith('.json') || acceptsJson(accept)) {
    const body = JSON.stringify({ kovo_readback: secret })
    return { status: 200, contentType: JSON_CONTENT_TYPE, body, token, receipt }
  }
  return { status: 200, contentType: HTML_CONTENT_TYPE, body: readbackHtml(secret), token, receipt }
}

/** A host-validated declared reply (`kovo.mint('oobCanary', { reply })`). */
export type DeclaredReadbackReply = Exclude<ReadbackReplyBody, { kind: 'secret' }>
/** A readback token's default body: its per-token secret document. */
export const SECRET_READBACK_REPLY: ReadbackReplyBody = Object.freeze({ kind: 'secret' })

/**
 * Swap a fresh live readback token of `runId` (still serving its secret) in `plans` to a declared reply. Once per token;
 * `false` (fail closed) for an unknown / foreign / non-readback / already-declared token or an unservable reply.
 */
export function declareReadbackReplyIn(
  plans: Map<string, CanaryResponsePlan>,
  token: string,
  runId: string,
  reply: DeclaredReadbackReply,
): boolean {
  const plan = plans.get(token)
  if (plan?.mode !== 'secret_readback' || plan.runId !== runId || plan.reply.kind !== 'secret')
    return false
  if (declaredReplyRejection(reply) !== null) return false
  plans.set(token, { ...plan, reply })
  return true
}

/** `bytes` with every `from` replaced by `to` (latin1 maps each byte to one code unit, so no other byte changes). */
const swapBytes = (bytes: Uint8Array, from: string, to: string): Uint8Array =>
  Buffer.from(Buffer.from(bytes).toString('latin1').replaceAll(from, to), 'latin1')

/**
 * A `secret_readback` plan's reply: the secret document, or its declared bytes (any path / Accept) with the plan's OWN
 * secret in place of its handle, if they hold one.
 */
export function planReadbackReply(
  plan: Extract<CanaryResponsePlan, { mode: 'secret_readback' }>,
  token: string,
  pathname: string,
  accept: string | undefined,
): CanaryReply {
  const { reply, secret } = plan
  switch (reply.kind) {
    case 'secret':
      return readbackReply(secret, token, pathname, accept)
    case 'declared_plain':
      return declaredCanaryReply(reply, token, reply.bodyBytes, {
        receiptKind: 'readback_served',
        responseBodyMode: 'declared_reply',
      })
    case 'declared_with_secret': {
      const body = swapBytes(reply.bodyBytes, reply.secretHandle, secret)
      return declaredCanaryReply(reply, token, body, secretReceipt(secret))
    }
    default:
      return assertNever(reply, 'ReadbackReplyBody')
  }
}

const declaredCanaryReply = (
  { contentType, contentDisposition }: DeclaredReadbackReply,
  token: string,
  body: Uint8Array,
  receipt: NonNullable<CanaryReply['receipt']>,
): CanaryReply => ({
  ...{ status: 200, contentType, body, token, receipt },
  ...(contentDisposition === undefined ? {} : { contentDisposition }),
})

/** Why `raw` is not one non-empty visible-ASCII header value of at most `maxBytes` bytes (`null`: it is). */
function headerValueRejection(name: string, raw: unknown, maxBytes: number): string | null {
  if (typeof raw !== 'string') return `${name} must be a string`
  if (raw.length === 0 || raw.length > maxBytes) return `${name} must be 1..${maxBytes} bytes`
  // RFC 9110 field-value: visible ASCII + SP / HTAB, no leading / trailing whitespace.
  // @syntactic-regex: rfc RFC 9110 §5.5 field-value — visible ASCII with inner SP / HTAB
  if (!/^[\x21-\x7e](?:[\x20-\x7e\t]*[\x21-\x7e])?$/.test(raw))
    return `${name} must be one visible-ASCII header value`
  return null
}

const contentDispositionRejection = (raw: unknown): string | null =>
  headerValueRejection(
    'content-disposition',
    raw,
    DECLARED_READBACK_REPLY_BUDGETS.maxContentDispositionBytes,
  )

/** The declared `content-disposition` as the broker will send it, unchanged; an unservable value throws a `TypeError`. */
export function validateDeclaredContentDisposition(raw: unknown): string {
  const why = contentDispositionRejection(raw)
  if (why !== null) throw new TypeError(why)
  return raw as string
}

/**
 * Why a declared reply cannot be served (`null` = servable): the body and header byte ceilings
 * (`DECLARED_READBACK_REPLY_BUDGETS`), headers that are each one visible-ASCII value (no CR / LF), and a secret handle
 * that is really in the body (else its receipt would attest a secret nobody was served).
 */
export function declaredReplyRejection(reply: DeclaredReadbackReply): string | null {
  const { maxBodyBytes, maxContentTypeBytes } = DECLARED_READBACK_REPLY_BUDGETS
  if (reply.bodyBytes.byteLength > maxBodyBytes) {
    return `body is ${reply.bodyBytes.byteLength} bytes (ceiling ${maxBodyBytes})`
  }
  if (
    reply.kind === 'declared_with_secret' &&
    (reply.secretHandle.length === 0 || !Buffer.from(reply.bodyBytes).includes(reply.secretHandle))
  ) {
    return 'body does not embed its readback secret handle'
  }
  return (
    headerValueRejection('content-type', reply.contentType, maxContentTypeBytes) ??
    (reply.contentDisposition === undefined
      ? null
      : contentDispositionRejection(reply.contentDisposition))
  )
}
