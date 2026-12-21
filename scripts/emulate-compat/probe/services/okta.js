// Okta, driven by the official `@okta/okta-sdk-nodejs` Management API client (SSWS API token) and `openid-client`
// against the `default` custom authorization server.
import okta from '@okta/okta-sdk-nodejs'
import { codeFlowWorks, wrongSecretRefused } from '../oauth.js'
import { bogus, differs, emulateUrl, expectOk, expectRefused, probe, works } from '../lib.js'

export const service = 'okta'

/** @param {{ seed: any, tokens: Record<string, any> }} ctx */
export async function run({ seed, tokens }) {
  const orgUrl = emulateUrl(seed.port)
  const token = Object.keys(tokens).find(t => t.startsWith('okta_'))
  const mgmt = t => new okta.Client({ orgUrl, token: t, testing: { disableHttpsCheck: true } })
  const p = (call, fn) => probe(service, call, fn)
  const out = []
  out.push(
    await p('auth: made-up SSWS API token refused', () =>
      expectRefused('GET /api/v1/users', async () => {
        const users = []
        for await (const u of await mgmt(bogus('00')).userApi.listUsers()) users.push(u)
        return users
      }),
    ),
  )
  out.push(
    await p('userApi.createUser + getUser', () =>
      expectOk(
        'POST /api/v1/users',
        async () => {
          const u = await mgmt(token).userApi.createUser({
            body: {
              profile: {
                firstName: 'A',
                lastName: 'B',
                email: 'ab@okta.local',
                login: 'ab@okta.local',
              },
            },
            activate: true,
          })
          if (typeof u.id !== 'string') return { createdWithoutId: Object.keys(u) }
          return mgmt(token).userApi.getUser({ userId: u.id })
        },
        u =>
          u.createdWithoutId
            ? differs(
                `createUser response deserialized without an id (keys: ${u.createdWithoutId.join(', ') || 'none'})`,
                'yes',
              )
            : u.profile?.login === 'ab@okta.local'
              ? works()
              : differs(`getUser profile=${JSON.stringify(u.profile)}`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('userApi.listUsers pagination (limit + Link after)', () =>
      expectOk(
        'GET /api/v1/users?limit=1',
        async () => {
          const users = []
          for await (const u of await mgmt(token).userApi.listUsers({ limit: 1 })) users.push(u)
          return users
        },
        users =>
          users.length >= 2 && new Set(users.map(u => u.id)).size === users.length
            ? works()
            : differs(`collection walked ${users.length} users with limit=1`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('groupApi.listGroups', () =>
      expectOk(
        'GET /api/v1/groups',
        async () => {
          const groups = []
          for await (const g of await mgmt(token).groupApi.listGroups()) groups.push(g)
          return groups
        },
        () => works(),
      ),
    ),
  )
  const app = seed.oauth_clients[0]
  const oauth = {
    issuer: `${orgUrl}/oauth2/default`,
    clientId: app.client_id,
    secret: app.client_secret,
    scope: 'openid profile email',
  }
  for (const style of ['client_secret_basic', 'client_secret_post']) {
    out.push(await p(`oidc code exchange (${style})`, () => codeFlowWorks({ ...oauth, style })))
    out.push(
      await p(`oauth wrong client_secret refused (${style})`, () =>
        wrongSecretRefused({ ...oauth, style }),
      ),
    )
  }
  out.push(
    await p('event hooks (webhooks) registration', () =>
      expectOk(
        'POST /api/v1/eventHooks',
        () =>
          fetch(`${orgUrl}/api/v1/eventHooks`, {
            method: 'POST',
            headers: { authorization: `SSWS ${token}`, 'content-type': 'application/json' },
            body: '{}',
          }).then(r => {
            if (!r.ok) throw Object.assign(new Error(`HTTP ${r.status}`), { status: r.status })
          }),
        () => works(),
      ),
    ),
  )
  return out
}
