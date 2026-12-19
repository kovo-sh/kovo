/**
 * Canary-broker readback reply: the per-token secret a `/r/<token>` readback serves, as a minimal HTML document or a
 * `{"kovo_readback":"<secret>"}` JSON body, with its `readback_served` receipt (sha256 of the secret only).
 */
import {
  JSON_CONTENT_TYPE,
  sha256Hex,
  type CanaryReply,
} from './canary-broker-internal-sentinel.ts'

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

/** The per-token secret as HTML, or `{"kovo_readback":"<secret>"}` for a `.json` path / `Accept: application/json`. */
export function readbackReply(
  secret: string,
  token: string,
  pathname: string,
  accept: string | undefined,
): CanaryReply {
  const receipt = {
    receiptKind: 'readback_served',
    responseBodyMode: 'secret_readback',
    responseSecretSha256: sha256Hex(secret),
  } as const
  if (pathname.toLowerCase().endsWith('.json') || acceptsJson(accept)) {
    const body = JSON.stringify({ kovo_readback: secret })
    return { status: 200, contentType: JSON_CONTENT_TYPE, body, token, receipt }
  }
  return { status: 200, contentType: HTML_CONTENT_TYPE, body: readbackHtml(secret), token, receipt }
}
