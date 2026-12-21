// JSON helpers shared by the service fixes: read Emulate's answer as JSON, and build the replacement a fix hands back.
import { decodedBody } from './proxy.mjs'

/**
 * @typedef {import('./proxy.mjs').FixResponse} FixResponse
 * @typedef {import('./proxy.mjs').ResponseOutcome} ResponseOutcome
 */

/** The media type of a Content-Type value, lower-cased, without parameters. @param {string | null} contentType */
export const mediaType = contentType => (contentType ?? '').split(';')[0].trim().toLowerCase()

/** Whether a Content-Type names JSON. @param {string | null} contentType */
const isJsonType = contentType => {
  const media = mediaType(contentType)
  return media === 'application/json' || media.endsWith('+json')
}

/**
 * A successful (2xx) JSON answer, parsed; null for any other answer, which a shape fix leaves as Emulate sent it.
 * @param {FixResponse} res
 * @returns {Promise<unknown>}
 */
export async function successJson(res) {
  if (res.status < 200 || res.status >= 300 || !isJsonType(res.headers.get('content-type'))) return null
  return JSON.parse(decodedBody(res.headers, await res.body()).toString('utf8'))
}

/**
 * Replace the answer's body with `value` as JSON, keeping its status and headers (minus the content coding, since the
 * new body is plain, and the length the proxy recomputes).
 * @param {FixResponse} res @param {unknown} value @param {string} note
 * @returns {ResponseOutcome}
 */
export function replaceJson(res, value, note) {
  const headers = new Headers(res.headers)
  headers.delete('content-encoding')
  headers.delete('content-length')
  return { kind: 'replace', response: new Response(JSON.stringify(value), { status: res.status, headers }), note }
}

/** Whether a value is a plain JSON object (not null, not an array). @param {unknown} value @returns {value is Record<string, unknown>} */
export const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value)
