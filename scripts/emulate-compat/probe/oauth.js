// OAuth 2.0 / OIDC authorization-code probes driven by `openid-client` (the library behind next-auth v4 and most Node
// relying parties), in each client authentication style the vendor documents. In-container only (see lib.js).
import * as client from 'openid-client'
import { describe, differs, pickFirstUser, unsafe, wire, works } from './lib.js'

const REDIRECT_URI = 'http://probe:8080/callback'
const STYLES = {
  client_secret_basic: secret => client.ClientSecretBasic(secret),
  client_secret_post: secret => client.ClientSecretPost(secret),
  none: () => client.None(),
}

/**
 * Build an openid-client configuration either by OIDC discovery (`issuer`) or from explicit endpoints (plain OAuth
 * vendors such as GitHub, Slack, Linear).
 * @param {{ issuer?: string, metadata?: Record<string, string>, clientId: string, secret?: string,
 *   style: keyof typeof STYLES }} opts
 */
async function configure({ issuer, metadata, clientId, secret, style }) {
  const auth = STYLES[style](secret)
  if (issuer)
    return client.discovery(new URL(issuer), clientId, undefined, auth, {
      execute: [client.allowInsecureRequests],
    })
  const config = new client.Configuration(metadata, clientId, undefined, auth)
  client.allowInsecureRequests(config)
  return config
}

/**
 * Sign in as the first seeded user and exchange the code. Resolves the token endpoint response.
 * @param {{ issuer?: string, metadata?: Record<string, string>, clientId: string, secret?: string,
 *   style: keyof typeof STYLES, scope: string, pkce?: boolean, params?: Record<string, string> }} opts
 */
export async function codeFlow(opts) {
  const config = await configure(opts)
  const state = client.randomState()
  const verifier = client.randomPKCECodeVerifier()
  const params = { redirect_uri: REDIRECT_URI, scope: opts.scope, state, ...opts.params }
  if (opts.pkce) {
    params.code_challenge = await client.calculatePKCECodeChallenge(verifier)
    params.code_challenge_method = 'S256'
  }
  const callback = await pickFirstUser(client.buildAuthorizationUrl(config, params).href)
  return client.authorizationCodeGrant(config, callback, {
    expectedState: state,
    ...(opts.pkce ? { pkceCodeVerifier: verifier } : {}),
    ...(opts.issuer ? {} : { idTokenExpected: false }),
  })
}

/**
 * Probe one client-auth style: the right secret must yield an access token.
 * @param {Parameters<typeof codeFlow>[0]} opts
 */
/** The token endpoint's wire answers since `mark`, as `POST <path> -> <status>`. @param {number} mark */
const tokenAnswers = mark =>
  wire
    .slice(mark)
    .filter(w => w.method === 'POST' && (w.status < 300 || w.status >= 400)) // the sign-in form POST answers 302
    .map(w => `POST ${new URL(w.url).pathname} answered ${w.status}`)

export async function codeFlowWorks(opts) {
  const mark = wire.length
  try {
    const tokens = await codeFlow(opts)
    if (typeof tokens.access_token !== 'string')
      return differs(`${opts.style}: token response has no access_token`, 'yes')
    if (
      opts.issuer &&
      opts.scope.split(' ').includes('openid') &&
      typeof tokens.id_token !== 'string'
    )
      return differs(`${opts.style}: openid scope but no id_token`, 'yes')
    return works()
  } catch (err) {
    const seen = tokenAnswers(mark).at(-1) ?? 'no token request reached Emulate'
    return differs(
      `${opts.style} token exchange failed (${seen}): ${describe(err)}${err?.error ? ` ${err.error}` : ''}`,
      'yes',
    )
  }
}

/**
 * Probe that a wrong client secret is refused at the token endpoint (the real vendor answers `invalid_client`).
 * @param {Parameters<typeof codeFlow>[0]} opts
 */
export async function wrongSecretRefused(opts) {
  const mark = wire.length
  try {
    await codeFlow({ ...opts, secret: `${opts.secret}-wrong` })
    return unsafe(`${opts.style}: token endpoint issued a token for a wrong client_secret`, 'yes')
  } catch (err) {
    // Refused: the token endpoint answered and no token came back (real GitHub answers 200 + `error`, others 400/401).
    if (typeof err?.error === 'string' || tokenAnswers(mark).length > 0) return works()
    return differs(
      `${opts.style}: wrong-secret exchange failed before the token endpoint answered: ${describe(err)}`,
      'unknown',
    )
  }
}
