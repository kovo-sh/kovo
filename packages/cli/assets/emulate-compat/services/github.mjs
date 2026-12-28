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
import { isObject, replaceJson, successJson } from '../fix-json.mjs'

export const service = 'github'

/**
 * What a lab's `.kovo/lab.json` `vendors.github.uses` can list, and whether each feature works through this layer
 * (`docs/emulate-compat.md`, "With Kovo layer"); `other` is any call this list does not name. GitHub has no
 * test-mode keys, so `testKey` is null.
 */
export const vendor = {
  label: 'GitHub',
  // API host names the app's SDK calls: with `use: 'fake'` the lab routes them to this fake over HTTPS (transparent
  // mode); with `use: 'test'` the egress gate lets them out to the real vendor.
  hosts: ['api.github.com', 'github.com'],
  // Sign-in with GitHub (`/login/oauth`) is on the same host as git, so only the running lab gets the fake there: an image
  // build still downloads code from the real github.com, when the lab file lists it.
  runtimeOnlyHosts: ['github.com'],
  seedHosts: () => [],
  assetHosts: [],
  testKey: null,
  accountless: false,
  webhookSecret: null,
  fakeKeys: [],
  dataPages: 'the ones that show repositories, issues or pull requests, and those of users who signed in with GitHub',
  features: [
    { id: 'users', fake: 'works' },
    { id: 'repos', fake: 'works' },
    { id: 'issues', fake: 'works' },
    { id: 'pulls', fake: 'works' },
    { id: 'orgs', fake: 'works' },
    { id: 'webhooks', fake: 'works' },
    { id: 'oauth', fake: 'works' },
    { id: 'other', fake: 'lacks', gap: 'not checked against the fake', signIn: false },
  ],
  // Used features the vendor's test mode cannot exercise in the lab (`kovo lab boot` reports them untested).
  testGaps: [],
}

const TOKEN_PATH = '/login/oauth/access_token'
const isTokenExchange = req => req.method === 'POST' && req.url.pathname === TOKEN_PATH
/** Where GitHub's token-endpoint `error_uri` points; each error code has its own anchor. */
const ERROR_DOCS = 'https://docs.github.com/apps/managing-oauth-apps/troubleshooting-oauth-app-access-token-request-errors/'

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

/**
 * Operations whose answer is GitHub's `full-repository` (OpenAPI): get, update, create for the user or an org, fork.
 * @param {import('../proxy.mjs').FixRequest} req
 */
const answersFullRepository = req => {
  const parts = req.url.pathname.split('/').slice(1)
  if (parts.some(part => part === '')) return false
  const [head, a, b, c] = parts
  if (head === 'repos' && parts.length === 3) return req.method === 'GET' || req.method === 'PATCH'
  if (req.method !== 'POST') return false
  if (head === 'repos' && parts.length === 4) return c === 'forks'
  return (head === 'user' && a === 'repos' && parts.length === 2) || (head === 'orgs' && b === 'repos' && parts.length === 3)
}

/** RFC 6749 2.3.1: Basic client credentials are form-encoded before base64. @param {string} value */
const formDecode = value => decodeURIComponent(value.replaceAll('+', ' '))

/** The seed entry Emulate reads: all of it. @param {Record<string, any>} seed */
export const emulateSeed = seed => seed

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
        return { kind: 'rewrite', url: req.url, headers, body, note: 'moved-basic-client-auth-to-body' }
      },
    },
    {
      // GitHub refuses a token exchange (wrong client secret, bad code) with 200 and `error`, `error_description` and
      // `error_uri`, as JSON for `Accept: application/json` and form-encoded otherwise; Emulate always answers JSON
      // and leaves out `error_uri`.
      id: 'github-oauth-error-body',
      probe: 'oauth wrong client_secret refused (client_secret_post)',
      appliesTo: isTokenExchange,
      async onResponse(res, req) {
        const answer = await successJson(res)
        if (!isObject(answer) || typeof answer.error !== 'string' || 'access_token' in answer) return { kind: 'pass' }
        const refusal = {
          error: answer.error,
          error_description: typeof answer.error_description === 'string' ? answer.error_description : answer.error,
          error_uri: `${ERROR_DOCS}#${answer.error.replaceAll('_', '-')}`,
        }
        if ((req.headers.get('accept') ?? '').toLowerCase().includes('application/json')) return replaceJson(res, refusal, 'github-oauth-error-json')
        const headers = new Headers(res.headers)
        headers.delete('content-encoding')
        headers.delete('content-length')
        headers.set('content-type', 'application/x-www-form-urlencoded; charset=utf-8')
        const body = new URLSearchParams(refusal).toString()
        return { kind: 'replace', response: new Response(body, { status: res.status, headers }), note: 'github-oauth-error-form' }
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
    {
      // `full-repository` requires `network_count` and `subscribers_count`; Emulate's repository has neither. Emulate
      // has no watch (subscription) API, so no one can be subscribed: 0. A repository's network is its forks.
      id: 'github-full-repository-counts',
      probe: 'repos.get',
      appliesTo: answersFullRepository,
      async onResponse(res) {
        const repo = await successJson(res)
        if (!isObject(repo) || typeof repo.full_name !== 'string') return { kind: 'pass' }
        if ('network_count' in repo && 'subscribers_count' in repo) return { kind: 'pass' }
        if (typeof repo.forks_count !== 'number') throw new Error('the repository answer has no forks_count')
        const filled = { network_count: repo.forks_count, subscribers_count: 0, ...repo }
        return replaceJson(res, filled, 'filled-network-and-subscribers-count')
      },
    },
  ]
}
