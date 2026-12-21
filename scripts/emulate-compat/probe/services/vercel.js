// Vercel, driven by the official `@vercel/sdk` REST client (`serverURL` pointed at Emulate) and `openid-client` for
// the integration OAuth flow.
import { Vercel } from '@vercel/sdk'
import { codeFlowWorks, wrongSecretRefused } from '../oauth.js'
import { bogus, differs, emulateUrl, expectOk, expectRefused, probe, works } from '../lib.js'

export const service = 'vercel'

/** @param {{ seed: any, tokens: Record<string, any> }} ctx */
export async function run({ seed, tokens }) {
  const serverURL = emulateUrl(seed.port)
  const token = Object.keys(tokens).find(t => t.startsWith('vercel_'))
  const client = bearerToken =>
    new Vercel({ bearerToken, serverURL, retryConfig: { strategy: 'none' } })
  const vercel = client(token)
  const slug = seed.teams[0].slug
  const p = (call, fn) => probe(service, call, fn)
  const out = []
  out.push(
    await p('auth: made-up access token refused', () =>
      expectRefused('GET /v2/user', () => client(bogus()).user.getAuthUser()),
    ),
  )
  out.push(
    await p('user.getAuthUser', () =>
      expectOk(
        'GET /v2/user',
        () => vercel.user.getAuthUser(),
        r => (r.user?.username ? works() : differs('no user.username', 'yes')),
      ),
    ),
  )
  out.push(
    await p('projects.getProjects pagination (limit + until cursor)', () =>
      expectOk(
        'GET /v10/projects?limit=1',
        async () => {
          const first = await vercel.projects.getProjects({ slug, limit: '1' })
          const next = first.pagination?.next
          const second = next
            ? await vercel.projects.getProjects({ slug, limit: '1', until: String(next) })
            : null
          return { first, second }
        },
        r => {
          const a = r.first.projects?.[0]?.id
          const b = r.second?.projects?.[0]?.id
          return a && b && a !== b
            ? works()
            : differs(`limit=1: next cursor=${r.first.pagination?.next}, page2=${b}`, 'yes')
        },
      ),
    ),
  )
  out.push(
    await p('projects.createProjectEnv + filterProjectEnvs', () =>
      expectOk(
        'POST /v10/projects/:id/env',
        async () => {
          await vercel.projects.createProjectEnv({
            idOrName: seed.projects[0].name,
            slug,
            requestBody: { key: 'PROBE', value: 'v', type: 'encrypted', target: ['production'] },
          })
          return vercel.projects.filterProjectEnvs({ idOrName: seed.projects[0].name, slug })
        },
        r =>
          JSON.stringify(r).includes('PROBE')
            ? works()
            : differs('created env var not listed', 'yes'),
      ),
    ),
  )
  out.push(
    await p('deployments.createDeployment + getDeployment', () =>
      expectOk(
        'POST /v13/deployments',
        async () => {
          const d = await vercel.deployments.createDeployment({
            slug,
            requestBody: { name: seed.projects[0].name, files: [], project: seed.projects[0].name },
          })
          return vercel.deployments.getDeployment({ idOrUrl: d.id, slug })
        },
        d =>
          d.readyState === 'READY' || d.status === 'READY'
            ? works()
            : differs(`deployment state=${d.readyState ?? d.status}`, 'yes'),
      ),
    ),
  )
  const app = seed.integrations[0]
  const oauth = {
    metadata: {
      issuer: serverURL,
      authorization_endpoint: `${serverURL}/oauth/authorize`,
      token_endpoint: `${serverURL}/login/oauth/token`,
    },
    clientId: app.client_id,
    secret: app.client_secret,
    scope: 'openid email',
  }
  for (const style of ['client_secret_post', 'client_secret_basic']) {
    out.push(
      await p(`integration oauth code exchange (${style})`, () =>
        codeFlowWorks({ ...oauth, style }),
      ),
    )
    out.push(
      await p(`oauth wrong client_secret refused (${style})`, () =>
        wrongSecretRefused({ ...oauth, style }),
      ),
    )
  }
  return out
}
