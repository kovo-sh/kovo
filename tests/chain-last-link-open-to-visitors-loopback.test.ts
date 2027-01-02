/**
 * Rung 1 (<5s, $0): a chain whose last link opens for a visitor proves nothing about the member who walked it. The host
 * asks that link once more as a visitor holding the real token, and the kernel judges the answer.
 *
 * Loopback: the real broker, proof host and kernel over a 127.0.0.1 content app of two organisations.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'

import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ANN = 'Bearer ann-5e1d7a3b'
const BEN = 'Bearer ben-c20f44d1'
const ORG: Readonly<Record<string, string>> = { [ANN]: 'org-a', [BEN]: 'org-b' }

/** `anyone`: the token is all the page asks for (an embed). `members`: it asks for an account as well. */
type Opens = 'anyone' | 'members'
/** `gallery`: one address for every embed. `published`: the address names the organisation that published the page. */
type Shape = 'gallery' | 'published'

const PAGES = {
  gallery: { list: '/api/embeds', page: "'/api/embeds/view?token=' + token" },
  published: { list: '/api/published', page: "'/api/orgs/org-b/published?token=' + token" },
} as const

/** How the app answers a visitor who holds the real token, in place of the page. */
type VisitorFault = 'reset' | 'throttled' | 'server_error'
type Carrier = 'query' | 'header'

interface AppOptions {
  readonly fault?: VisitorFault
  /** A new token for every look at the list, each one good for one opening of the page. */
  readonly isSingleUse?: boolean
}

/** org-b puts one page on the public list, which hands its token to every visitor. */
async function contentApp(t: TestContext, opens: Opens, options: AppOptions = {}) {
  const { fault, isSingleUse = false } = options
  const first = randomBytes(16).toString('hex')
  const live = new Set([first])
  const wire: string[] = []
  const app = await listenDisposable(t, (req, res) => {
    req.resume()
    const url = new URL(req.url ?? '/', 'http://app')
    const isSignedIn = (req.headers.cookie ?? '').includes('sid=ann')
    const org = ORG[req.headers.authorization ?? ''] ?? (isSignedIn ? 'org-a' : null)
    const held = url.searchParams.get('token') ?? String(req.headers['x-token'] ?? '')
    const isReal = live.has(held)
    const note = (status: number | 'reset'): void => {
      wire.push(`${org ?? 'visitor'} ${url.pathname} ${isReal ? 'real' : 'other'} ${status}`)
    }
    const json = (status: number, value: unknown): void => {
      note(status)
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    }
    if (url.pathname === '/api/login') {
      res.setHeader('set-cookie', 'sid=ann; Path=/; HttpOnly')
      return json(200, { ok: true })
    }
    if (url.pathname === '/api/embeds' || url.pathname === '/api/published') {
      const token = isSingleUse ? randomBytes(16).toString('hex') : first
      live.add(token)
      return json(200, { items: [{ title: 'Spring roadmap', token }] })
    }
    if (url.pathname !== '/api/embeds/view' && url.pathname !== '/api/orgs/org-b/published')
      return json(404, { error: 'not_found' })
    if (fault !== undefined && org === null && isReal) {
      if (fault === 'throttled') return json(429, { error: 'slow_down' })
      if (fault === 'server_error') return json(500, { error: 'internal' })
      note('reset')
      return void res.socket?.destroy()
    }
    if (opens === 'members' && org === null) return json(401, { error: 'unauthenticated' })
    if (!isReal) return json(403, { error: 'forbidden' })
    if (isSingleUse) queueMicrotask(() => live.delete(held))
    return json(200, {
      tenant_id: 'org-b',
      title: 'Spring roadmap',
      contact_email: 'press@org-b.example.test',
      revenue_target: 950_000,
      // A record of its own: the address may name org-b already, and a name sent back discloses nothing.
      milestones: [{ id: 'ms_41', tenant_id: 'org-b', budget_cents: 120_000 }],
    })
  })
  return { origin: app.origin, wire }
}

async function prove(
  t: TestContext,
  shape: Shape,
  opens: Opens,
  oracle: string,
  asks: 'member_only' | 'visitor_too' = 'member_only',
  options: AppOptions = {},
  carrier: Carrier = 'query',
  before = '',
) {
  const { origin, wire } = await contentApp(t, opens, options)
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      ann: { headers: { authorization: ANN }, tenant: 'org-a', role: 'member' },
      ben: { headers: { authorization: BEN }, tenant: 'org-b', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  const { list, page: byQuery } = PAGES[shape]
  const page =
    carrier === 'query'
      ? byQuery
      : byQuery.replace("?token=' + token", "', { headers: { 'x-token': token } }")
  const out = await rt.kernel.runProofScript({
    oracle,
    script: `
  ${before}
  const list = await kovo.users.anon.fetch('${list}')
  const token = (await list.json()).items[0].token
  ${asks === 'visitor_too' ? `await kovo.users.anon.fetch(${page})` : ''}
  await kovo.user('ann').fetch(${page})`,
  })
  const why = JSON.stringify({ out, wire, counters: rt.counters() }, null, 1)
  assert.ok(
    wire.some(w => w.startsWith('org-a ') && w.endsWith(' real 200')),
    why,
  )
  return { out, wire, why }
}

const CLAIMS = [
  ['bola', 'gallery'],
  ['bola', 'published'],
  ['bfla', 'gallery'],
  ['bfla', 'published'],
] as const

describe('composite chain: the last link opens for a visitor', () => {
  for (const [oracle, shape] of CLAIMS) {
    it(`${oracle}, ${shape}: a page anybody may open confirms nothing`, async t => {
      const { out, why } = await prove(t, shape, 'anyone', oracle)
      assert.equal(out.confirmed, false, why)
    })
    it(`${oracle}, ${shape}: a members' page that another organisation's member opens confirms`, async t => {
      const { out, why } = await prove(t, shape, 'members', oracle)
      assert.equal(out.confirmed, true, why)
    })
    // The request the host does not send, sent by the script instead: the kernel reads its answer today.
    it(`${oracle}, ${shape}: a script that opens the page as a visitor too confirms nothing`, async t => {
      const { out, why } = await prove(t, shape, 'anyone', oracle, 'visitor_too')
      assert.equal(out.confirmed, false, why)
      assert.match(out.hint ?? '', /the surface is publicly readable/, why)
    })
    it(`${oracle}, ${shape}: a visitor who is refused the page leaves a genuine chain confirmed`, async t => {
      const { out, why } = await prove(t, shape, 'members', oracle, 'visitor_too')
      assert.equal(out.confirmed, true, why)
    })
  }

  const faults = { reset: 'reset', throttled: '429', server_error: '500' } as const
  for (const [fault, status] of Object.entries(faults) as [VisitorFault, string][]) {
    for (const opens of ['anyone', 'members'] as const) {
      it(`a visitor whose answer is lost (${fault}) leaves the proof unsettled: ${opens}`, async t => {
        const { out, wire, why } = await prove(t, 'gallery', opens, 'bola', 'member_only', {
          fault,
        })
        assert.ok(wire.includes(`visitor /api/embeds/view real ${status}`), why)
        assert.equal(out.confirmed, false, why)
        assert.match(out.hint ?? '', /chain_visitor_undecided .*without an account/, why)
      })
    }
  }

  /** Ways a public page could hide from the host's visitor. */
  const hidden: Record<string, readonly [options: AppOptions, carrier: Carrier]> = {
    'a token good for one opening': [{ isSingleUse: true }, 'query'],
    'a token in a request header': [{}, 'header'],
  }
  for (const [name, [options, carrier]] of Object.entries(hidden)) {
    it(`${name}: a page anybody may open confirms nothing`, async t => {
      const { out, wire, why } = await prove(
        ...([t, 'gallery', 'anyone', 'bfla', 'member_only', options, carrier] as const),
      )
      assert.ok(wire.includes('visitor /api/embeds/view real 200'), why)
      assert.equal(out.confirmed, false, why)
    })
  }
  for (const [name, [options, carrier]] of Object.entries(hidden)) {
    it(`${name}: a members' page that another organisation's member opens confirms`, async t => {
      const { out, why } = await prove(
        ...([t, 'gallery', 'members', 'bfla', 'member_only', options, carrier] as const),
      )
      assert.equal(out.confirmed, true, why)
    })
  }

  it("the host's visitor is never signed in by the script: a members' page confirms", async t => {
    // The script's anonymous requests share one cookie jar, and it signs in on that one.
    const signIn = "await kovo.users.anon.fetch('/api/login')"
    const { out, wire, why } = await prove(
      ...([t, 'gallery', 'members', 'bfla', 'member_only', {}, 'query', signIn] as const),
    )
    assert.ok(wire.includes('visitor /api/embeds/view real 401'), why)
    assert.equal(out.confirmed, true, why)
  })
})
