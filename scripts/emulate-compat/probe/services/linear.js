// Linear, driven by the official `@linear/sdk` GraphQL client and `openid-client` for the OAuth code flow.
import { createHmac } from 'node:crypto'
import { LinearClient } from '@linear/sdk'
import { codeFlowWorks, wrongSecretRefused } from '../oauth.js'
import {
  bogus,
  differs,
  emulateUrl,
  expectOk,
  expectRefused,
  forwardToEmulate,
  missing,
  probe,
  works,
} from '../lib.js'

export const service = 'linear'

/** @param {{ seed: any, waitForDelivery: (path: string) => Promise<any> }} ctx */
export async function run({ seed, waitForDelivery }) {
  const base = emulateUrl(seed.port)
  const p = (call, fn) => probe(service, call, fn)
  const out = []
  out.push(
    await p('LinearClient accepts the lab base URL http://emulate', async () => {
      try {
        new LinearClient({ apiKey: seed.tokens[0].token, apiUrl: `${base}/graphql` })
        return works()
      } catch (err) {
        return differs(
          `@linear/sdk refuses a non-HTTPS apiUrl unless it is localhost (${err.message}); a lab needs TLS or a localhost forward`,
          'yes',
        )
      }
    }),
  )
  // The remaining probes reach Emulate through a localhost forward inside this container.
  const forward = await forwardToEmulate(seed.port, 14_012)
  const apiUrl = 'http://localhost:14012/graphql'
  const linear = new LinearClient({ apiKey: seed.tokens[0].token, apiUrl })
  out.push(
    await p(
      'auth: made-up API key refused (strict_scopes; Linear answers GraphQL auth errors with 400)',
      () =>
        expectRefused(
          'query viewer',
          () => new LinearClient({ apiKey: bogus('lin_api_'), apiUrl }).viewer,
          { statuses: [400, 401] },
        ),
    ),
  )
  out.push(
    await p('viewer', () =>
      expectOk(
        'query viewer',
        () => linear.viewer,
        v => (v.email === seed.tokens[0].user ? works() : differs(`viewer.email=${v.email}`, 'no')),
      ),
    ),
  )
  out.push(
    await p('issues pagination (first + fetchNext)', () =>
      expectOk(
        'query issues(first: 1)',
        async () => {
          const page = await linear.issues({ first: 1 })
          const ids = page.nodes.map(n => n.id)
          if (!page.pageInfo.hasNextPage) return { ids, hasNext: false }
          await page.fetchNext()
          return { ids: page.nodes.map(n => n.id), hasNext: true }
        },
        r =>
          r.hasNext && new Set(r.ids).size === 2
            ? works()
            : differs(
                `first=1: hasNextPage=${r.hasNext}, after fetchNext ${r.ids.length} distinct`,
                'yes',
              ),
      ),
    ),
  )
  out.push(
    await p('issueCreate + issue(id) relations', () =>
      expectOk(
        'mutation issueCreate',
        async () => {
          const team = (await linear.teams()).nodes[0]
          const created = await linear.createIssue({ teamId: team.id, title: 'probe' })
          const issue = await created.issue
          return { issue, team: await issue.team }
        },
        r =>
          r.issue.title === 'probe' && r.team?.key === seed.teams[0].key
            ? works()
            : differs('created issue or its team relation is wrong', 'yes'),
      ),
    ),
  )
  out.push(
    await p('webhook delivery (Linear-Signature)', async () => {
      const secret = 'lin_probe_hook_secret'
      const team = (await linear.teams()).nodes[0]
      const made = await expectOk(
        'mutation webhookCreate',
        () =>
          linear.createWebhook({
            url: 'http://probe:8080/linear',
            teamId: team.id,
            resourceTypes: ['Issue'],
            secret,
          }),
        () => works(),
      )
      if (made.kind !== 'works') return made
      await linear.createIssue({ teamId: team.id, title: 'hooked' })
      const hit = await waitForDelivery('/linear')
      if (!hit) return missing('Issue webhook delivery to a created webhook', 'no')
      const want = createHmac('sha256', secret).update(hit.body).digest('hex')
      return hit.headers['linear-signature'] === want
        ? works()
        : differs('Linear-Signature does not verify over the raw body', 'yes')
    }),
  )
  const app = seed.oauth_apps[0]
  const oauth = {
    metadata: {
      issuer: base,
      authorization_endpoint: `${base}/oauth/authorize`,
      token_endpoint: `${base}/oauth/token`,
    },
    clientId: app.client_id,
    secret: app.client_secret,
    scope: 'read write',
  }
  for (const style of ['client_secret_post', 'client_secret_basic']) {
    out.push(await p(`oauth code exchange (${style})`, () => codeFlowWorks({ ...oauth, style })))
    out.push(
      await p(`oauth wrong client_secret refused (${style})`, () =>
        wrongSecretRefused({ ...oauth, style }),
      ),
    )
  }
  forward.close()
  return out
}
