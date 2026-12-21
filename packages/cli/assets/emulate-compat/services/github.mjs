// GitHub REST API (`@octokit/rest`), GitHub Apps and GitHub OAuth apps.
import { createPublicKey, verify } from 'node:crypto'
import {
  authorizationCredential,
  basicCredentials,
  credentialGate,
  parseFields,
  seedTokenKeys,
  vendorJson,
} from '../credential-gate.mjs'

export const service = 'github'

const TOKEN_PATH = '/login/oauth/access_token'
const isTokenExchange = req => req.method === 'POST' && req.url.pathname === TOKEN_PATH

/** `POST /app/installations/{id}/access_tokens`, which mints an installation token for a valid app JWT. */
const isInstallationToken = req => {
  const parts = req.url.pathname.split('/')
  return req.method === 'POST' && parts.length === 5 && parts[1] === 'app' && parts[2] === 'installations' &&
    parts[3] !== '' && parts[4] === 'access_tokens'
}

/**
 * A GitHub App JWT (RS256, `iss` = app id) is not a stored value: it proves itself with the app's private key. Only
 * apps whose `private_key` is in the seed can be checked; Emulate's own checks (expiry) still run after the gate.
 * @param {unknown} apps the seed's `github.apps`
 * @returns {(credential: string) => boolean}
 */
function appJwtVerifier(apps) {
  const keys = new Map()
  for (const app of Array.isArray(apps) ? apps : []) {
    if (typeof app?.private_key === 'string' && app.private_key !== '' && app.app_id !== undefined)
      keys.set(String(app.app_id), createPublicKey(app.private_key))
  }
  return credential => {
    const [header, payload, signature, ...rest] = credential.split('.')
    if (signature === undefined || rest.length > 0) return false
    let claims
    try {
      if (JSON.parse(Buffer.from(header, 'base64url').toString('utf8'))?.alg !== 'RS256') return false
      claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
    } catch {
      return false // not a JWT: only a stored value could prove it
    }
    const key = keys.get(String(claims?.iss))
    return key !== undefined &&
      verify('sha256', Buffer.from(`${header}.${payload}`), key, Buffer.from(signature, 'base64url'))
  }
}

/** RFC 6749 2.3.1: Basic client credentials are form-encoded before base64. @param {string} value */
const formDecode = value => decodeURIComponent(value.replaceAll('+', ' '))

/**
 * @param {{ seed: Record<string, any>, tokens: unknown }} ctx the `github` seed entry and the seed's top-level tokens
 * @returns {import('../proxy.mjs').Fix[]}
 */
export function fixes({ seed, tokens }) {
  return [
    {
      // Emulate reads client_id / client_secret only from the body and answers 401 to client_secret_basic, the
      // client authentication RFC 6749 says every server must support (and GitHub accepts).
      id: 'github-oauth-basic-to-body',
      probe: 'oauth code exchange (client_secret_basic)',
      appliesTo: req => isTokenExchange(req) && basicCredentials(req.headers.get('authorization') ?? '') !== null,
      async onRequest(req) {
        const pair = basicCredentials(req.headers.get('authorization') ?? '')
        if (pair === null) throw new Error('the Authorization header is no longer Basic')
        const client = { client_id: formDecode(pair.user), client_secret: formDecode(pair.password) }
        const contentType = req.headers.get('content-type')
        const fields = parseFields(contentType, await req.body())
        if (fields === null) throw new Error('the token request body is neither form fields nor JSON')
        for (const [name, value] of Object.entries(client)) {
          if (fields[name] !== undefined && fields[name] !== value)
            throw new Error(`the body's ${name} differs from the one in the Basic Authorization header`)
        }
        const json = (contentType ?? '').toLowerCase().includes('json')
        const merged = { ...fields, ...client }
        const body = Buffer.from(json ? JSON.stringify(merged) : new URLSearchParams(merged).toString())
        const headers = new Headers(req.headers)
        headers.delete('authorization')
        headers.delete('content-length')
        headers.set('content-type', json ? 'application/json' : 'application/x-www-form-urlencoded')
        return { kind: 'rewrite', headers, body, note: 'moved-basic-client-auth-to-body' }
      },
    },
    credentialGate({
      id: 'github-credential-gate',
      probe: 'auth: made-up token refused (strict_scopes)',
      seeded: seedTokenKeys(tokens),
      clientAuth: isTokenExchange,
      presented(req) {
        // Emulate reads `Bearer` and `token`; it has no Basic API auth, so a Basic value here is never a token.
        const out = authorizationCredential(req.headers.get('authorization'), ['bearer', 'token'], () => [])
        const query = req.url.searchParams.get('access_token')
        if (query !== null) out.push([query])
        return out
      },
      verify: appJwtVerifier(seed.apps),
      issuer: req => {
        if (isTokenExchange(req)) return fields => [fields.access_token]
        if (isInstallationToken(req)) return fields => [fields.token]
        return null
      },
      refusal: () =>
        vendorJson(
          401,
          { message: 'Bad credentials', documentation_url: 'https://docs.github.com/rest', status: '401' },
          'application/json; charset=utf-8',
        ),
    }),
  ]
}
