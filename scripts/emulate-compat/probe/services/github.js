// GitHub, driven by the official `@octokit/rest` client and `openid-client` for the OAuth web flow.
import { createHmac, timingSafeEqual } from 'node:crypto'
import { Octokit } from '@octokit/rest'
import { codeFlowWorks, wrongSecretRefused } from '../oauth.js'
import {
  bogus,
  differs,
  emulateUrl,
  expectOk,
  expectRefused,
  missing,
  probe,
  shapeResult,
  works,
} from '../lib.js'

export const service = 'github'

/** @param {{ seed: any, tokens: Record<string, any>, waitForDelivery: (path: string) => Promise<any> }} ctx */
export async function run({ seed, tokens, waitForDelivery }) {
  const baseUrl = emulateUrl(seed.port)
  const token = Object.keys(tokens).find(t => t.startsWith('ghp_'))
  const gh = new Octokit({ auth: token, baseUrl, request: { retries: 0 } })
  const p = (call, fn) => probe(service, call, fn)
  const owner = seed.repos[0].owner
  const out = []

  out.push(
    await p('auth: made-up token refused (strict_scopes)', () =>
      expectRefused('GET /user', () =>
        new Octokit({ auth: bogus('ghp_'), baseUrl }).users.getAuthenticated(),
      ),
    ),
  )
  out.push(
    await p('users.getAuthenticated', () =>
      expectOk(
        'GET /user',
        () => gh.users.getAuthenticated(),
        r => shapeResult('github', 'users/get-authenticated', r.data, 'GET /user'),
      ),
    ),
  )
  out.push(
    await p('repos.get', () =>
      expectOk(
        `GET /repos/{owner}/{repo}`,
        () => gh.repos.get({ owner, repo: seed.repos[0].name }),
        r => shapeResult('github', 'repos/get', r.data, 'GET /repos/{owner}/{repo}'),
      ),
    ),
  )
  out.push(
    await p('repos.listForAuthenticatedUser pagination (per_page + Link)', () =>
      expectOk(
        'GET /user/repos?per_page=1',
        () => gh.repos.listForAuthenticatedUser({ per_page: 1 }),
        async first => {
          if (first.data.length !== 1)
            return differs(`per_page=1 returned ${first.data.length} repos`, 'yes')
          if (!/rel="next"/.test(first.headers.link ?? ''))
            return differs('no Link rel="next" header on page 1', 'yes')
          const all = await gh.paginate(gh.repos.listForAuthenticatedUser, { per_page: 1 })
          const ids = new Set(all.map(r => r.id))
          if (ids.size !== all.length || all.length < seed.repos.length)
            return differs(
              `octokit.paginate walked ${all.length} repos (${ids.size} distinct), seeded ${seed.repos.length}`,
              'yes',
            )
          return shapeResult('github', 'repos/list-for-authenticated-user', all, 'GET /user/repos')
        },
      ),
    ),
  )
  let issue
  out.push(
    await p('issues.create', () =>
      expectOk(
        'POST /repos/{owner}/{repo}/issues',
        () => gh.issues.create({ owner, repo: seed.repos[0].name, title: 'probe' }),
        r => {
          issue = r.data
          return shapeResult('github', 'issues/create', r.data, 'POST issues')
        },
      ),
    ),
  )
  out.push(
    await p('issues.update (close)', () =>
      expectOk(
        'PATCH /repos/{owner}/{repo}/issues/{n}',
        () =>
          gh.issues.update({
            owner,
            repo: seed.repos[0].name,
            issue_number: issue.number,
            state: 'closed',
          }),
        r =>
          r.data.state === 'closed' ? works() : differs(`state=${r.data.state} after close`, 'no'),
      ),
    ),
  )
  out.push(
    await p('issues.listForRepo state filter', () =>
      expectOk(
        'GET /repos/{owner}/{repo}/issues?state=closed',
        () => gh.issues.listForRepo({ owner, repo: seed.repos[0].name, state: 'closed' }),
        r =>
          r.data.length > 0 && r.data.every(i => i.state === 'closed')
            ? works()
            : differs(`state=closed returned ${r.data.map(i => i.state)}`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('pulls.list', () =>
      expectOk(
        'GET /repos/{owner}/{repo}/pulls',
        () => gh.pulls.list({ owner, repo: seed.repos[0].name }),
        r => shapeResult('github', 'pulls/list', r.data, 'GET pulls'),
      ),
    ),
  )
  out.push(
    await p('orgs.listMembers', () =>
      expectOk(
        'GET /orgs/{org}/members',
        () => gh.orgs.listMembers({ org: seed.orgs[0].login }),
        r =>
          r.data.some(m => m.login === owner)
            ? shapeResult('github', 'orgs/list-members', r.data, 'GET org members')
            : differs('seeded admin not listed', 'no'),
      ),
    ),
  )
  out.push(
    await p('repo webhook delivery (X-Hub-Signature-256)', async () => {
      const secret = 'gh_probe_hook_secret'
      const created = await expectOk(
        'POST /repos/{owner}/{repo}/hooks',
        () =>
          gh.repos.createWebhook({
            owner,
            repo: seed.repos[1].name,
            config: { url: 'http://probe:8080/github', content_type: 'json', secret },
            events: ['issues'],
          }),
        () => works(),
      )
      if (created.kind !== 'works') return created
      await gh.issues.create({ owner, repo: seed.repos[1].name, title: 'hook' })
      const hit = await waitForDelivery('/github')
      if (!hit) return missing('issues webhook delivery to a created repo hook', 'no')
      const want = `sha256=${createHmac('sha256', secret).update(hit.body).digest('hex')}`
      const got = String(hit.headers['x-hub-signature-256'] ?? '')
      if (got.length !== want.length || !timingSafeEqual(Buffer.from(got), Buffer.from(want)))
        return differs('X-Hub-Signature-256 does not verify over the raw body', 'yes')
      return hit.headers['x-github-event'] === 'issues'
        ? works()
        : differs(`X-GitHub-Event=${hit.headers['x-github-event']}`, 'yes')
    }),
  )

  const app = seed.oauth_apps[0]
  const oauth = {
    metadata: {
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/login/oauth/authorize`,
      token_endpoint: `${baseUrl}/login/oauth/access_token`,
    },
    clientId: app.client_id,
    secret: app.client_secret,
    scope: 'read:user user:email',
  }
  for (const style of ['client_secret_post', 'client_secret_basic']) {
    out.push(await p(`oauth code exchange (${style})`, () => codeFlowWorks({ ...oauth, style })))
    out.push(
      await p(`oauth wrong client_secret refused (${style})`, () =>
        wrongSecretRefused({ ...oauth, style }),
      ),
    )
  }
  return out
}
