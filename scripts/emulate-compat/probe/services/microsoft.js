// Microsoft Entra ID, driven by `openid-client` (authorization code in both client-auth styles, client credentials)
// and Microsoft Graph `/v1.0/me` with plain fetch (the Graph SDK is a thin fetch wrapper over the same route).
import * as client from 'openid-client'
import { codeFlow, codeFlowWorks, wrongSecretRefused } from '../oauth.js'
import {
  bogus,
  describe,
  differs,
  emulateUrl,
  expectOk,
  expectRefused,
  probe,
  refusedAtTokenEndpoint,
  tokenErrorBody,
  wire,
  works,
} from '../lib.js'

export const service = 'microsoft'

/** @param {{ seed: any }} ctx */
export async function run({ seed }) {
  const base = emulateUrl(seed.port)
  const app = seed.oauth_clients[0]
  // Apps configure their tenant's issuer; read the emulated tenant from the root discovery document.
  const tenantIssuer = (await (await fetch(`${base}/.well-known/openid-configuration`)).json())
    .issuer
  const oauth = {
    issuer: tenantIssuer,
    clientId: app.client_id,
    secret: app.client_secret,
    scope: 'openid profile email User.Read',
  }
  const p = (call, fn) => probe(service, call, fn)
  const out = []
  for (const style of ['client_secret_post', 'client_secret_basic']) {
    out.push(await p(`oidc code exchange (${style})`, () => codeFlowWorks({ ...oauth, style })))
    out.push(
      await p(`oauth wrong client_secret refused (${style})`, () =>
        wrongSecretRefused({ ...oauth, style }),
      ),
    )
  }
  out.push(
    await p('client_credentials grant (daemon apps)', async () => {
      try {
        const config = await client.discovery(
          new URL(oauth.issuer),
          app.client_id,
          undefined,
          client.ClientSecretPost(app.client_secret),
          {
            execute: [client.allowInsecureRequests],
          },
        )
        const t = await client.clientCredentialsGrant(config, {
          scope: 'https://graph.microsoft.com/.default',
        })
        return typeof t.access_token === 'string' ? works() : differs('no access_token', 'yes')
      } catch (err) {
        return differs(`client_credentials failed: ${describe(err)}`, 'unknown')
      }
    }),
  )
  out.push(
    await p('client_credentials with wrong secret refused', async () => {
      const what = 'client_credentials with a wrong client_secret'
      let config
      try {
        config = await client.discovery(
          new URL(oauth.issuer),
          app.client_id,
          undefined,
          client.ClientSecretPost('wrong'),
          { execute: [client.allowInsecureRequests] },
        )
      } catch (err) {
        return differs(
          `${what}: discovery failed before any token request: ${describe(err)}`,
          'unknown',
        )
      }
      const tokenEndpoint = config.serverMetadata().token_endpoint
      const mark = wire.length
      try {
        const tokens = await client.clientCredentialsGrant(config, {
          scope: 'https://graph.microsoft.com/.default',
        })
        return refusedAtTokenEndpoint(what, mark, tokenEndpoint, tokens)
      } catch (err) {
        return refusedAtTokenEndpoint(
          `${what} (${describe(err)})`,
          mark,
          tokenEndpoint,
          tokenErrorBody(err),
        )
      }
    }),
  )
  out.push(
    await p('auth: made-up bearer refused on Graph /v1.0/me', () =>
      expectRefused('GET /v1.0/me', async () => {
        const r = await fetch(`${base}/v1.0/me`, {
          headers: { authorization: `Bearer ${bogus('eyJ0eXAiOiJKV1Qi.')}` },
        })
        if (!r.ok) throw Object.assign(new Error(`HTTP ${r.status}`), { status: r.status })
        return r.json()
      }),
    ),
  )
  out.push(
    await p('Graph /v1.0/me with issued token', () =>
      expectOk(
        'GET /v1.0/me',
        async () => {
          const { access_token } = await codeFlow({ ...oauth, style: 'client_secret_post' })
          return (
            await fetch(`${base}/v1.0/me`, { headers: { authorization: `Bearer ${access_token}` } })
          ).json()
        },
        me =>
          typeof me.id === 'string' && typeof me.userPrincipalName === 'string'
            ? works()
            : differs(`me=${Object.keys(me)}`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('Graph /v1.0/users list ($top + @odata.nextLink)', () =>
      expectOk(
        'GET /v1.0/users',
        async () => {
          const { access_token } = await codeFlow({ ...oauth, style: 'client_secret_post' })
          const r = await fetch(`${base}/v1.0/users?$top=1`, {
            headers: { authorization: `Bearer ${access_token}` },
          })
          if (!r.ok) throw Object.assign(new Error(`HTTP ${r.status}`), { status: r.status })
          return r.json()
        },
        page => {
          // Graph pages `$top=1` to one user and links the next page while more users exist.
          const more = seed.users.length > 1
          if (!Array.isArray(page.value) || page.value.length !== 1)
            return differs(`$top=1 returned value=${JSON.stringify(page.value?.length)}`, 'yes')
          if (more !== (typeof page['@odata.nextLink'] === 'string'))
            return differs(
              `${seed.users.length} seeded users, @odata.nextLink=${page['@odata.nextLink']}`,
              'yes',
            )
          return typeof page.value[0].id === 'string'
            ? works()
            : differs('listed user has no id', 'yes')
        },
      ),
    ),
  )
  return out
}
