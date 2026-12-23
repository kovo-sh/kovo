/**
 * Which sign-in-issued headers the app's own answers prove to be a session (`proveSessionHeaders`), against an
 * in-process app: a tenant selector is never one, however a vulnerable app's answer names the other account.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { proveSessionHeaders } from '../src/server/boundary/auth/issued-session-header-proof.ts'

const ORIGIN = 'https://app-a.test'
const ADA = 'ada@app-a.test'
const BEA = 'bea@app-a.test'

type Headers = Readonly<Record<string, string>>
type App = (headers: Headers, path: string) => { status: number; body?: unknown }

async function prove(
  app: App,
  own: Headers,
  peer: Headers | null,
  paths: readonly string[] = ['/api/me'],
) {
  const replays: string[] = []
  const proof = await proveSessionHeaders({
    deps: {
      assertCredentialTarget: async url => ({ url: new URL(url), addresses: [] }) as never,
      credentialFetch: async (url, init) => {
        const { pathname } = new URL(url)
        replays.push(pathname)
        const { status, body } = app(init.headers as Headers, pathname)
        return new Response(JSON.stringify(body ?? {}), { status })
      },
    },
    candidates: {
      headers: new Map(Object.entries(own)),
      witnesses: paths.map(path => ORIGIN + path),
    },
    identifier: ADA,
    peers: peer === null ? [] : [{ account: BEA, headers: new Map(Object.entries(peer)) }],
    verifyUrl: null,
    scope: { allowlist: [ORIGIN], plaintext: 'https_only' },
    signal: undefined,
    tenantId: null,
  })
  return {
    replays,
    headers: proof.kind === 'proven' ? Object.fromEntries(proof.headers) : proof.reason,
    context: [...proof.context],
  }
}

const TOKENS: Headers = { 'tk-ada-5Hq2': ADA, 'tk-bea-8Wn4': BEA }
const OWNERS: Headers = { 'org-7f3a': ADA, 'org-9c1e': BEA }
const OWN = { 'x-session': 'tk-ada-5Hq2', 'x-org-id': 'org-7f3a' }
const PEER = { 'x-session': 'tk-bea-8Wn4', 'x-org-id': 'org-9c1e' }

/** Any signed-in account reads any org (the flaw); `/api/me` answers for the caller. */
const vulnerable =
  (describe: (org: string, owner: string) => unknown): App =>
  (headers, path) => {
    const caller = TOKENS[headers['x-session'] ?? '']
    const org = headers['x-org-id'] ?? ''
    const owner = OWNERS[org]
    if (caller === undefined || owner === undefined) return { status: 401 }
    return {
      status: 200,
      body: path === '/api/me' ? { user: { email: caller }, org } : describe(org, owner),
    }
  }

const ORG_PAGES: Record<string, (org: string, owner: string) => unknown> = {
  'members list': (_org, owner) => ({ members: [{ email: owner }] }),
  'plain member emails': (_org, owner) => ({ data: { members: [owner] } }),
  'owner beside the org name': (org, owner) => ({
    name: `Org ${OWNERS[org]?.slice(0, 3)}`,
    owner: { email: owner },
  }),
  'owner beside the org id': (org, owner) => ({ org: { id: org }, owner: { email: owner } }),
  'flat record with the org id': (org, owner) => ({ id: org, ownerEmail: owner }),
  'org id inside a link': (org, owner) => ({ owner, logo: { href: `/orgs/${org}/logo.png` } }),
  'org id as a key': (org, owner) => ({ owner, plans: { [org]: 'free' } }),
}

test('a vulnerable X-Org-Id swap whose answer names the other account is never a credential', async () => {
  for (const [name, describe] of Object.entries(ORG_PAGES)) {
    const app = vulnerable(describe)
    const org = await prove(app, OWN, PEER, ['/api/org'])
    assert.equal(org.headers, 'identity_unread', name)
    assert.deepEqual(org.context, [], `${name}: the org page says nothing about the session either`)
    // The page that answers for the caller still decides, after the org page.
    const both = await prove(app, OWN, PEER, ['/api/org', '/api/me'])
    assert.deepEqual(both.headers, { 'x-session': OWN['x-session'] }, name)
    assert.deepEqual(both.context, ['x-org-id'], name)
    // The selector as the only header the sign-in issued.
    const lone: App = (headers, path) => app({ ...headers, 'x-session': 'tk-ada-5Hq2' }, path)
    const [own, peer] = [{ 'x-org-id': 'org-7f3a' }, { 'x-org-id': 'org-9c1e' }]
    assert.equal((await prove(lone, own, peer, ['/api/org'])).headers, 'identity_unread', name)
  }
})

test("a session token is proven on the shapes an account's own record comes in", async () => {
  const shapes: Array<(email: string) => unknown> = [
    email => ({ email }),
    email => ({ id: email.length, name: email.slice(0, 3), email, username: email }),
    email => ({ ok: true, data: { user: { name: email.slice(0, 3), email } } }),
    email => ({ email, name: email.slice(0, 3), profile: { email } }),
  ]
  for (const shape of shapes) {
    const app: App = headers => {
      const email = TOKENS[headers['x-session'] ?? '']
      return email === undefined ? { status: 401 } : { status: 200, body: shape(email) }
    }
    const { headers } = await prove(
      app,
      { 'x-session': 'tk-ada-5Hq2' },
      { 'x-session': 'tk-bea-8Wn4' },
    )
    assert.deepEqual(headers, { 'x-session': 'tk-ada-5Hq2' }, JSON.stringify(shape(ADA)))
  }
})

const bundle = (name: string, uid: string) => ({
  'access-token': `at-${name}-3Kd8`,
  client: `cl-${name}-6Vx1`,
  uid,
})

/** Accepts only one account's complete bundle: a missing or foreign part is `401`. */
const bundleApp: App = headers => {
  const user = [bundle('ada', ADA), bundle('bea', BEA)].find(issued =>
    Object.entries(issued).every(([name, value]) => headers[name] === value),
  )
  return user
    ? { status: 200, body: { data: { email: user.uid, uid: user.uid } } }
    : { status: 401 }
}

test('a bundle of three correlated headers is proven whole, without a selector beside it', async () => {
  const own = bundle('ada', ADA)
  const peer = bundle('bea', BEA)
  assert.deepEqual((await prove(bundleApp, own, peer)).headers, own)
  const beside = await prove(
    bundleApp,
    { ...own, 'x-org-id': 'org-7f3a' },
    { ...peer, 'x-org-id': 'org-9c1e' },
  )
  assert.deepEqual(beside.headers, own)
})

test('headers refused in every mix stay unproven when none is the account identifier', async () => {
  const app: App = headers => {
    const caller = TOKENS[headers['x-session'] ?? '']
    return caller !== undefined && OWNERS[headers['x-org-id'] ?? ''] === caller
      ? { status: 200, body: { email: caller } }
      : { status: 401 }
  }
  assert.equal((await prove(app, OWN, PEER)).headers, 'identity_unread')
})

test('without another account issued the same header nothing is replayed or admitted', async () => {
  const app = vulnerable(() => ({}))
  for (const peer of [null, { 'x-other': 'v' }]) {
    const { headers, replays } = await prove(app, OWN, peer, ['/api/org', '/api/me'])
    assert.equal(headers, 'no_peer')
    assert.deepEqual(replays, [])
  }
})

test('a witness that does not name the account costs one replay', async () => {
  const app = vulnerable(() => ({ plans: ['free'] }))
  const { headers, replays } = await prove(app, OWN, PEER, ['/api/plans'])
  assert.equal(headers, 'identity_unread')
  assert.deepEqual(replays, ['/api/plans'])
})
