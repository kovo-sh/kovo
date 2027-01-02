// Slack Web API (`@slack/web-api`). A token comes as a Bearer header, a `token` query parameter, or a `token` field
// in a form or JSON body; every one present must be a seeded or Emulate-issued token. Slack refuses with HTTP 200.
import {
  authorizationCredential,
  credentialGate,
  noSelfProvingCredentials,
  parseFields,
  seedTokenKeys,
  vendorJson,
} from '../credential-gate.mjs'

export const service = 'slack'

/**
 * What a lab's `.kovo/lab.json` `vendors.slack.uses` can list, and whether each feature works through this layer
 * (`docs/emulate-compat.md`, "With Kovo layer"); `other` is any call this list does not name. Slack has no test-mode
 * keys, so `testKey` is null.
 */
export const vendor = {
  label: 'Slack',
  // API host names the app's SDK calls: with `use: 'fake'` the lab routes them to this fake over HTTPS (transparent
  // mode); with `use: 'test'` the egress gate lets them out to the real vendor.
  hosts: ['slack.com'],
  runtimeOnlyHosts: [],
  seedHosts: () => [],
  assetHosts: [],
  testKey: null,
  accountless: false,
  webhookSecret: null,
  fakeKeys: [],
  dataPages: 'the ones that read channels or messages, and those of users who signed in with Slack',
  features: [
    { id: 'chat', fake: 'works' },
    { id: 'conversations', fake: 'works' },
    { id: 'users', fake: 'works' },
    { id: 'oauth', fake: 'works' },
    { id: 'events_api', fake: 'lacks', gap: 'no Events API delivery to a request URL', signIn: false },
    { id: 'other', fake: 'lacks', gap: 'not checked against the fake', signIn: false },
  ],
  // Used features the vendor's test mode cannot exercise in the lab (`kovo lab boot` reports them untested).
  testGaps: [],
}

/** Web API methods whose `Authorization` is OAuth client authentication and whose answer issues tokens. */
const TOKEN_METHODS = new Set(['/api/oauth.v2.access', '/api/oauth.access', '/api/openid.connect.token'])

/** The seed entry Emulate reads: all of it. @param {Record<string, any>} seed */
export const emulateSeed = seed => seed

/**
 * @param {{ seed: Record<string, any>, tokens: unknown }} ctx the `slack` seed entry and the seed's top-level tokens
 * @returns {import('../proxy.mjs').Fix[]}
 */
export function fixes({ seed, tokens }) {
  const seededTokens = (Array.isArray(seed.tokens) ? seed.tokens : []).map(t => t?.token)
  const isTokenMethod = req => req.method === 'POST' && TOKEN_METHODS.has(req.url.pathname)
  return [
    credentialGate({
      id: 'slack-credential-gate',
      probe: 'auth: made-up bot token refused (strict_scopes)',
      seeded: [...seededTokens, ...seedTokenKeys(tokens)],
      clientAuth: isTokenMethod,
      async presented(req) {
        const out = authorizationCredential(req.headers.get('authorization'), ['bearer'], () => [])
        const query = req.url.searchParams.get('token')
        if (query !== null) out.push([query])
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          const body = await req.body()
          const fields = parseFields(req.headers.get('content-type'), body)
          if (fields === null) {
            // A body the gate cannot read (multipart uploads) might carry a token: it needs a header credential.
            if (out.length === 0) out.push([])
          } else if (fields.token !== undefined) out.push(typeof fields.token === 'string' ? [fields.token] : [])
        }
        return out
      },
      verify: noSelfProvingCredentials,
      issuer: req =>
        isTokenMethod(req)
          ? fields => [fields.access_token, /** @type {any} */ (fields.authed_user)?.access_token]
          : null,
      refusal: () => vendorJson(200, { ok: false, error: 'invalid_auth' }, 'application/json; charset=utf-8'),
    }),
  ]
}
