// Sign in with Apple, driven by `openid-client`. Apple's documented client authentication is `client_secret_post`
// with an ES256 JWT client secret signed by the developer's key; a made-up secret must be refused.
import { codeFlowWorks, wrongSecretRefused } from '../oauth.js'
import { emulateUrl, probe } from '../lib.js'

export const service = 'apple'

/** @param {{ seed: any }} ctx */
export async function run({ seed }) {
  const issuer = emulateUrl(seed.port)
  const app = seed.oauth_clients[0]
  // Not a signed JWT: Apple refuses it with `invalid_client`.
  const oauth = {
    issuer,
    clientId: app.client_id,
    secret: 'not-a-signed-es256-client-secret-jwt',
    scope: 'openid email name',
  }
  const p = (call, fn) => probe(service, call, fn)
  return [
    await p('oidc code exchange (client_secret_post)', () =>
      codeFlowWorks({ ...oauth, style: 'client_secret_post', params: { response_mode: 'query' } }),
    ),
    await p('made-up client_secret JWT refused (client_secret_post)', () =>
      wrongSecretRefused({
        ...oauth,
        style: 'client_secret_post',
        params: { response_mode: 'query' },
      }),
    ),
    await p('oidc code exchange with PKCE', () =>
      codeFlowWorks({
        ...oauth,
        style: 'client_secret_post',
        pkce: true,
        params: { response_mode: 'query' },
      }),
    ),
  ]
}
