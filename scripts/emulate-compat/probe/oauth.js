// OAuth 2.0 / OIDC authorization-code probes driven by `openid-client` (the library behind next-auth v4 and most Node
// relying parties), in each client authentication style the vendor documents. In-container only (see lib.js).
import * as client from 'openid-client'
import {
  describe,
  differs,
  pickFirstUser,
  refusedAtTokenEndpoint,
  tokenAnswers,
  tokenErrorBody,
  wire,
  works,
} from './lib.js'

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
  return exchangeCode(await configure(opts), opts)
}

/**
 * The authorization-code flow on an already built configuration.
 * @param {client.Configuration} config @param {Parameters<typeof codeFlow>[0]} opts
 */
async function exchangeCode(config, opts) {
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
  const what = `${opts.style}: wrong-secret exchange`
  const wrong = { ...opts, secret: `${opts.secret}-wrong` }
  let config
  try {
    config = await configure(wrong)
  } catch (err) {
    return differs(
      `${what}: client setup failed before any token request: ${describe(err)}`,
      'unknown',
    )
  }
  const tokenEndpoint = config.serverMetadata().token_endpoint
  const mark = wire.length
  try {
    const tokens = await exchangeCode(config, wrong)
    return refusedAtTokenEndpoint(what, mark, tokenEndpoint, tokens)
  } catch (err) {
    return refusedAtTokenEndpoint(
      `${what} (${describe(err)})`,
      mark,
      tokenEndpoint,
      tokenErrorBody(err),
    )
  }
}
