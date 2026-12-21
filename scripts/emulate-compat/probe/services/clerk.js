// Clerk, driven by the official `@clerk/backend` client (Backend API, session tokens) and `openid-client` (Clerk as an
// OAuth/OIDC provider). Browser widgets talk to Clerk's Frontend API, probed with plain fetch on its documented paths.
import { createClerkClient, verifyToken } from '@clerk/backend'
import { codeFlowWorks, wrongSecretRefused } from '../oauth.js'
import {
  bogus,
  differs,
  emulateUrl,
  expectOk,
  expectRefused,
  missing,
  probe,
  works,
} from '../lib.js'

export const service = 'clerk'

/** @param {{ seed: any, tokens: Record<string, any> }} ctx */
export async function run({ seed, tokens }) {
  const apiUrl = emulateUrl(seed.port)
  const secretKey = Object.keys(tokens).find(t => t.startsWith('sk_test_'))
  const clerk = createClerkClient({ secretKey, apiUrl })
  const p = (call, fn) => probe(service, call, fn)
  const out = []

  out.push(
    await p('auth: made-up secret key refused', () =>
      expectRefused('GET /v1/users', () =>
        createClerkClient({ secretKey: bogus('sk_test_'), apiUrl }).users.getUserList(),
      ),
    ),
  )
  out.push(
    await p('response Content-Type parsed as JSON by @clerk/backend', async () => {
      const res = await fetch(`${apiUrl}/v1/users?limit=1`, {
        headers: { authorization: `Bearer ${secretKey}` },
      })
      const type = res.headers.get('content-type')
      return type === 'application/json'
        ? works()
        : differs(
            `Content-Type is "${type}"; @clerk/backend parses JSON only on exactly "application/json", so every SDK call below gets raw text`,
            'yes',
          )
    }),
  )
  out.push(
    await p('users.getUserList pagination (limit + offset + totalCount)', () =>
      expectOk(
        'GET /v1/users?limit=2',
        () => clerk.users.getUserList({ limit: 2 }),
        async page1 => {
          if (!Array.isArray(page1.data))
            return differs(
              `@clerk/backend getUserList got data as ${typeof page1.data} and totalCount=${JSON.stringify(page1.totalCount)}: Emulate's {data,total_count} list envelope is not what the SDK deserializes`,
              'yes',
            )
          if (page1.data.length !== 2)
            return differs(`limit=2 returned ${page1.data.length} users`, 'yes')
          if (page1.totalCount !== seed.users.length)
            return differs(`totalCount=${page1.totalCount}, seeded ${seed.users.length}`, 'yes')
          const page2 = await clerk.users.getUserList({ limit: 2, offset: 2 })
          return page2.data.length === 1 && !page1.data.some(u => u.id === page2.data[0].id)
            ? works()
            : differs(`offset=2 returned ${page2.data.length} users`, 'yes')
        },
      ),
    ),
  )
  /** Raw Backend API read, used to pick ids so each probe stays independent of the SDK's deserializer. */
  const raw = async path =>
    (await fetch(`${apiUrl}${path}`, { headers: { authorization: `Bearer ${secretKey}` } })).json()
  // Clerk answers GET /v1/users with a bare array; Emulate alone wraps it in {data,total_count}.
  const someUserId = async () => {
    const list = await raw('/v1/users?limit=1')
    return (Array.isArray(list) ? list : list.data)[0].id
  }
  out.push(
    await p('users.createUser', () =>
      expectOk(
        'POST /v1/users',
        () =>
          clerk.users.createUser({
            emailAddress: ['new@example.com'],
            firstName: 'New',
            skipPasswordRequirement: true,
          }),
        u => {
          if (typeof u.id !== 'string')
            return differs('@clerk/backend deserialized the created user without an id', 'yes')
          return u.emailAddresses?.[0]?.emailAddress === 'new@example.com'
            ? works()
            : differs('created user has no email address', 'yes')
        },
      ),
    ),
  )
  out.push(
    await p('users.updateUserMetadata', () =>
      expectOk(
        'PATCH /v1/users/:id/metadata',
        async () =>
          clerk.users.updateUserMetadata(await someUserId(), { publicMetadata: { role: 'admin' } }),
        u =>
          u.publicMetadata?.role === 'admin'
            ? works()
            : differs(`publicMetadata=${JSON.stringify(u.publicMetadata)}`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('users.deleteUser', () =>
      expectOk(
        'DELETE /v1/users/:id',
        async () => {
          const created = await (
            await fetch(`${apiUrl}/v1/users`, {
              method: 'POST',
              headers: { authorization: `Bearer ${secretKey}`, 'content-type': 'application/json' },
              body: JSON.stringify({ email_address: ['gone@example.com'] }),
            })
          ).json()
          return clerk.users.deleteUser(created.id)
        },
        r => (r.deleted ? works() : differs('no deleted flag', 'yes')),
      ),
    ),
  )
  out.push(
    await p('organizations list + memberships', () =>
      expectOk(
        'GET /v1/organizations/:id/memberships',
        async () => {
          const orgs = await clerk.organizations.getOrganizationList()
          if (!Array.isArray(orgs.data)) return { data: orgs.data }
          return clerk.organizations.getOrganizationMembershipList({
            organizationId: orgs.data[0].id,
          })
        },
        m =>
          !Array.isArray(m.data)
            ? differs(`@clerk/backend list returned data as ${typeof m.data}`, 'yes')
            : m.data.length === 1 && m.data[0].role.endsWith('admin')
              ? works()
              : differs(`memberships=${JSON.stringify(m.data?.map(x => x.role))}`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('sessions: mint session token and verifyToken (JWKS)', () =>
      expectOk(
        'POST /v1/sessions/:id/tokens + GET /v1/jwks',
        async () => {
          const session = await clerk.sessions.createSession({ userId: await someUserId() })
          const { jwt } = await clerk.sessions.getToken(session.id)
          return verifyToken(jwt, { secretKey, apiUrl })
        },
        claims =>
          typeof claims.sub === 'string' ? works() : differs('verified token has no sub', 'yes'),
      ),
    ),
  )
  for (const path of ['/v1/environment', '/v1/client']) {
    out.push(
      await p(`Frontend API ${path} (browser widgets)`, async () => {
        const res = await fetch(`${apiUrl}${path}?_clerk_js_version=5`)
        return res.status === 404
          ? missing(`GET ${path} (Frontend API)`, 'no')
          : res.ok
            ? works()
            : differs(`GET ${path} answered ${res.status}`, 'unknown')
      }),
    )
  }
  out.push(
    // Clerk webhooks are configured in the dashboard, not through an API, so there is no call to drive: this row is
    // read from emulate@0.15.0's Clerk sources, which register no webhook dispatch and accept no webhook seed key.
    await p('webhooks (Svix) for user.created', async () =>
      missing(
        'Svix webhook delivery (source: no webhook dispatch or seed key in the Clerk emulator)',
        'no',
      ),
    ),
  )

  const app = seed.oauth_applications[0]
  const oauth = {
    issuer: apiUrl,
    clientId: app.client_id,
    secret: app.client_secret,
    scope: 'openid profile email',
  }
  for (const style of ['client_secret_basic', 'client_secret_post']) {
    out.push(
      await p(`oauth/oidc code exchange (${style})`, () => codeFlowWorks({ ...oauth, style })),
    )
    out.push(
      await p(`oauth wrong client_secret refused (${style})`, () =>
        wrongSecretRefused({ ...oauth, style }),
      ),
    )
  }
  out.push(
    await p('oauth code exchange with PKCE', () =>
      codeFlowWorks({ ...oauth, style: 'client_secret_basic', pkce: true }),
    ),
  )
  return out
}
