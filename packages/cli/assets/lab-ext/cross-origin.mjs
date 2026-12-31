// What a page of another address may read of a stand-in's answer: the one place that makes these headers, for the lab's Auth0
// (`src/server/runtime/lab/lab-idp-auth0.ts`) and its WorkOS (`../lab-workos/server.mjs`). The list decides alone: an address that is not
// on it gets the same answer without them, so its page reads nothing. There is no way to ask for `*`.
//
// Zero dependencies.

/**
 * @typedef {{ origins: readonly string[], methods: string, headers: string, credentials: boolean }} PagePlace one address of a stand-in:
 *   whose pages may read it, what they may send there, and whether with their cookies
 */

/**
 * The headers for a request with this `Origin`; undefined: it has none, so no page of another address sent it.
 * @param {PagePlace} place @param {{ method: string, origin: string | undefined }} asked @returns {Record<string, string>}
 */
export function crossOriginHeaders({ origins, methods, headers, credentials }, { method, origin }) {
  if (origins.length === 0) return {}
  const vary = { vary: 'Origin' }
  const listed = origins.find(own => own === origin)
  if (listed === undefined) return vary
  return {
    ...vary,
    'access-control-allow-origin': listed,
    ...(credentials && { 'access-control-allow-credentials': 'true' }),
    ...(method === 'OPTIONS' && { 'access-control-allow-methods': methods, 'access-control-allow-headers': headers }),
  }
}

/**
 * Whether a browser asks what a page may send, before it sends it. The answer to that has no content.
 * @param {{ method: string, origin: string | undefined }} asked
 */
export const isPreflight = ({ method, origin }) => method === 'OPTIONS' && origin !== undefined
