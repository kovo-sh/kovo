// The credential gate shared by every service: a request that presents a credential the lab never set up is refused
// the way the vendor refuses it, before Emulate sees it. "Set up" means a value in the seed (the top-level `tokens`
// map plus the service's own seeded keys) or an access token Emulate itself issued from the service's token endpoint,
// read by the layer from Emulate's own answer. Nothing the app sends can add to the set. A request with no credential
// goes to Emulate unchanged (public pages, OAuth authorize screens, hosted checkout), and an OAuth token endpoint, where
// `Authorization` carries client authentication rather than a user credential, is left to Emulate's client-secret check.
import { decodedBody } from './proxy.mjs'

/**
 * @typedef {import('./proxy.mjs').Fix} Fix
 * @typedef {import('./proxy.mjs').FixRequest} FixRequest
 * @typedef {string[][]} Presented every credential a request presents; each entry lists the values that would prove
 *   it (for Basic auth: either half), and an empty entry is a credential the gate cannot read, which never passes
 * @typedef {{
 *   id: string,
 *   probe: string,
 *   seeded: readonly string[],
 *   clientAuth: (req: FixRequest) => boolean,
 *   presented: (req: FixRequest) => Promise<Presented> | Presented,
 *   verify: (credential: string) => boolean,
 *   issuer: (req: FixRequest) => ((answer: Record<string, unknown>) => unknown[]) | null,
 *   refusal: () => Response,
 * }} GateSpec `clientAuth`: the request is an OAuth token exchange (the gate leaves it to Emulate); `verify`: a
 *   credential that is not a stored value but proves itself against the seed (a JWT signed by a seeded key);
 *   `issuer`: for a request whose 2xx answer issues credentials, reads them out of the parsed answer
 */

/**
 * Split a Basic `Authorization` value into its two halves, or null when it is not one.
 * @param {string} header
 * @returns {{ user: string, password: string } | null}
 */
export function basicCredentials(header) {
  const [scheme, value, ...rest] = header.trim().split(/\s+/)
  if (scheme?.toLowerCase() !== 'basic' || value === undefined || rest.length > 0) return null
  const decoded = Buffer.from(value, 'base64').toString('utf8')
  const colon = decoded.indexOf(':')
  return colon < 0 ? null : { user: decoded.slice(0, colon), password: decoded.slice(colon + 1) }
}

/**
 * The credential in an `Authorization` header, for the given token schemes (`bearer`, `token`) and Basic reading.
 * @param {string | null} header @param {readonly string[]} schemes lower-case token schemes the vendor takes
 * @param {(basic: { user: string, password: string }) => string[]} basic which Basic halves count, [] if Basic is
 *   not a scheme the vendor takes
 * @returns {Presented}
 */
export function authorizationCredential(header, schemes, basic) {
  if (header === null) return []
  const [scheme = '', value, ...rest] = header.trim().split(/\s+/)
  if (schemes.includes(scheme.toLowerCase()) && value !== undefined && rest.length === 0) return [[value]]
  const pair = basicCredentials(header)
  return [pair === null ? [] : basic(pair)]
}

/**
 * Parse a body by its media type: JSON or form fields. Anything else is null.
 * @param {string | null} contentType @param {Buffer} body
 * @returns {Record<string, unknown> | null}
 */
export function parseFields(contentType, body) {
  const media = (contentType ?? '').split(';')[0].trim().toLowerCase()
  const text = body.toString('utf8')
  if (media === 'application/json' || media.endsWith('+json')) {
    const parsed = JSON.parse(text)
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null
  }
  if (media === 'application/x-www-form-urlencoded' || (media === '' && body.length === 0))
    return Object.fromEntries(new URLSearchParams(text))
  return null
}

/**
 * Build the gate fix for one service.
 * @param {GateSpec} spec
 * @returns {Fix}
 */
export function credentialGate(spec) {
  const seeded = new Set(spec.seeded.filter(v => typeof v === 'string' && v !== ''))
  /** @type {Set<string>} the tokens Emulate issued */
  const issued = new Set()
  const passes = value => seeded.has(value) || issued.has(value) || spec.verify(value)
  return {
    id: spec.id,
    probe: spec.probe,
    appliesTo: () => true,
    // Only what Emulate issued: the lab's own keys come from the seed at every start.
    kept: { save: () => issued, load: tokens => tokens.forEach(token => issued.add(token)), start() {} },
    async onRequest(req) {
      if (spec.clientAuth(req)) return { kind: 'forward' }
      const presented = await spec.presented(req)
      if (presented.every(anyOf => anyOf.some(passes))) return { kind: 'forward' }
      return { kind: 'respond', response: spec.refusal(), note: 'refused-unknown-credential' }
    },
    async onResponse(res, req) {
      const read = spec.issuer(req)
      if (read === null || res.status < 200 || res.status >= 300) return { kind: 'pass' }
      const fields = parseFields(res.headers.get('content-type'), decodedBody(res.headers, await res.body()))
      for (const token of fields === null ? [] : read(fields)) if (typeof token === 'string' && token !== '') issued.add(token)
      return { kind: 'pass' }
    },
  }
}

/**
 * The top-level seed `tokens` map's keys (Emulate's named tokens, shared by every service).
 * @param {unknown} tokens
 * @returns {string[]}
 */
export function seedTokenKeys(tokens) {
  return tokens !== null && typeof tokens === 'object' && !Array.isArray(tokens) ? Object.keys(tokens) : []
}

/** A JSON response with the given status and exact headers (vendors differ on the Content-Type charset). */
export const vendorJson = (status, body, contentType, extra = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': contentType, ...extra } })

/** Never verifies: for services whose every credential is a stored value. */
export const noSelfProvingCredentials = () => false
